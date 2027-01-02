#!/usr/bin/env python3
"""Regression tests for native argument, return and startup conventions."""
import argparse
import json
from pathlib import Path
import platform
import random
import re
import shutil
import subprocess
import sys
import tempfile

from elf_checks import PF_R, PF_W, PF_X, PT_LOAD, assert_zero_libc_pie, parse_elf64
from test_native_layout import QEMU, ROOT, build, execute, line_of, run, write_source
from test_stack_depth import parse_x64_objdump_frame_bytes, run_sd, x64_instructions

REL = ["--release", "--strip"]
NOOPT = REL + ["--no-opt"]

# Mix complete ABI words with partial words, aliases, captures, references,
# spilled arguments, and small and large failure payloads.
COPY_ARGS = """module copy_args
use std.io (println)
use std.rt (to_int, to_u64)
struct P { a: Int, b: Int }
struct W1 { a: U8 }
struct W2 { a: U16 }
struct W4 { a: U32 }
struct W8 { a: U64 }
@repr(C, packed) struct W12 { a: U64, b: U32 }
struct W16 { a: U64, b: U64 }
struct W24 { a: U64, b: U64, c: U64 }
struct Payload { p: P, tag: Int }
struct Pair[T] { a: T, b: T }
type AliasP = P
error E16 { f0: U64, f1: U64 }
error EBig { f0: U64, f1: U64, f2: U64, f3: U64, f4: U64, f5: U64, f6: U64, f7: U64 }
@inline(never) fn take2(a: Int, b: Int) -> Int { a * 1000 + b }
@inline(never) fn takeP(p: P) -> Int { p.a * 1000 + p.b }
@inline(never) fn takeW8(p: W8) -> Int { to_int(p.a & 65535u64) + 8 }
@inline(never) fn takeMix(w1: W1, w2: W2, w4: W4, w8: W8) -> Int { to_int(w1.a) + to_int(w2.a) + to_int(w4.a) + to_int(w8.a & 65535u64) }
@inline(never) fn takeWide(w12: W12, w16: W16, w24: W24) -> Int { to_int((w12.a + to_u64(w12.b) + w16.a + w16.b + w24.a + w24.b + w24.c) & 65535u64) }
@inline(never) fn takePayload(p: Payload) -> Int { p.p.a * 1000 + p.p.b + p.tag }
@inline(never) fn takePU(p: Pair[U64]) -> Int { to_int((p.a + p.b) & 65535u64) }
@inline(never) fn takeAP(p: AliasP) -> Int { p.a * 100 + p.b }
@inline(never) fn takePP2(p: P, q: P) -> Int { p.a + p.b * 10 + q.a * 100 + q.b * 1000 }
@inline(never) fn takePPP(p: P, q: P, r: P) -> Int { takePP2(p, q) + r.a * 10000 + r.b * 100000 }
@inline(never) fn rotate(p: P, q: P, r: P) -> Int { takePPP(r, p, q) }
@inline(never) fn takeMany(a: Int, b: Int, c: Int, d: Int, e: Int, p: P) -> Int { a + b * 2 + c * 3 + d * 4 + e * 5 + p.a * 100 + p.b * 1000 }
@inline(never) fn alias_call(inout v: P, by: P) -> Int { v.a = 777; by.a * 1000 + by.b }
@inline(never) fn fwd_ref(ref p: P) -> Int { takeP(p) }
@inline(never) fn fwd_inout(inout p: P) -> Int { p.a += 1; takeP(p) }
@inline(never) fn fwd_int_ref(ref x: Int) -> Int { take2(x, x) }
@inline(never) fn apply(f: fn(Int) -> Int, x: Int) -> Int { f(x) }
@inline(never) fn fail_small(a: Int, b: Int) fails E16 -> Int { let p = P(a: a, b: b); if b == 0 { fail E16(f0: to_u64(a), f1: to_u64(b)) }; takeP(p) + take2(a, b) }
@inline(never) fn fail_big(a: Int, b: Int) fails EBig -> Int { let p = P(a: a, b: b); if b == 0 { fail EBig(f0: 1u64, f1: 2u64, f2: 3u64, f3: 4u64, f4: 5u64, f5: 6u64, f6: 7u64, f7: 8u64) }; takeP(p) }
fn main() io {
  var p = P(a: 5, b: 6); let ap: AliasP = p; let k = 7; let cap = P(a: 11, b: 12)
  let g = fn(x: Int) -> Int { let q = P(a: k, b: x); take2(k, x) + takeP(cap) + takeP(q) }
  assert take2(11, 22) == 11022 && take2(11, 11) == 11011 && takeP(p) == 5006 && takePP2(p, p) == 6565 && takeW8(W8(a: 9u64)) == 17
  assert takeMix(W1(a: 1u8), W2(a: 2u16), W4(a: 3u32), W8(a: 4u64)) == 10
  assert takeWide(W12(a: 5u64, b: 6u32), W16(a: 7u64, b: 8u64), W24(a: 9u64, b: 10u64, c: 11u64)) == 56
  assert takePayload(Payload(p: p, tag: 7)) == 5013 && takePU(Pair[U64](a: 7u64, b: 8u64)) == 15 && takeAP(ap) == 506
  assert rotate(P(a: 3, b: 4), p, P(a: 1, b: 2)) == 654321
  assert takeMany(1, 2, 3, 4, 5, p) == 6555 && alias_call(inout p, p) == 5006 && p.a == 777
  p = P(a: 5, b: 6)
  assert fwd_ref(p) == 5006 && fwd_inout(inout p) == 6006 && p.a == 6 && fwd_int_ref(11) == 11011 && apply(g, 5) == 25022
  let fs = fail_small(5, 7) else 99; assert fs + take2(5, 7) == 15021
  let fe = fail_small(5, 0) else 99; assert fe + take2(5, 0) == 5099
  let bs = fail_big(5, 7) else 88; assert bs + take2(5, 7) == 10014
  let be = fail_big(5, 0) else 88; assert be + take2(5, 0) == 5088
  println("copy-args-ok")
}
"""
NARROW_ARGS = """module narrow_args
use std.io (println)
use std.rt (to_int)
const LOW: I8 = -127i8 - 1i8
const HIGH: U16 = 65535u16
struct Wide { old: Int, new: Int, flag: Bool }
@inline(never)
fn signed(a: I8, b: I16, c: I32, d: Bool) -> Int {
  if !d { return 0 }
  to_int(a) + to_int(b) + to_int(c)
}
@inline(never)
fn unsigned(a: U8, b: U16, c: U32, d: Char) -> Int {
  assert d == '🚀'
  to_int(a) + to_int(b) + to_int(c)
}
@inline(never)
fn forward(a: I8, b: I16, c: I32, d: Bool) -> Int {
  signed(a, b, c, d) + signed(LOW, b, c, true)
}
@inline(never)
fn check(a: U8, b: U16, c: U32, d: Char) -> Int {
  unsigned(a, b, c, d) + unsigned(a, HIGH, c, d)
}
@inline(never)
fn replace(inout x: I16, y: I16, flag: Bool) -> Wide {
  x = 19i16
  Wide(old: to_int(y), new: to_int(x), flag: flag)
}
@inline(never)
fn save(inout x: I16, flag: Bool) -> Wide { replace(inout x, x, flag) }
@inline(never)
fn join(ref x: I16, ref y: I16, a: I8, b: Bool) -> Int {
  if !b { return 0 }
  to_int(x) * 1000 + to_int(y) + to_int(a)
}
@inline(never)
fn relay(ref x: I16, inout y: I16, b: Bool) -> Int { join(y, x, LOW, b) }
@inline(never)
fn last(a: Int, b: Int, c: Int, d: Int, e: I8, f: I16) -> Int {
  a + b * 10 + c * 100 + d * 1000 + to_int(e) * 10000 + to_int(f) * 100000
}
@inline(never)
fn swap(a: Int, b: Int, c: Int, d: Int, f: I16, e: I8) -> Int {
  last(a, b, c, d, e, f)
}
@inline(never)
fn snapshot(a: Int, b: Int, c: Int, inout x: I16, ref y: I16) -> Wide {
  let before = to_int(y)
  x = 12i16
  Wide(old: a + 10 * b + 100 * c, new: before + to_int(x), flag: y == 12i16)
}
@inline(never)
fn copy_write(inout x: I16, ref y: I16) -> Wide { snapshot(1, 2, 3, inout x, y) }
fn main() io {
  assert forward(LOW, I16.min, I32.min, true) == -4295033088
  assert forward(7i8, -5i16, -6i32, false) == -139
  assert check(U8.max, HIGH, U32.max, '🚀') == 8590066170
  var x = -123i16
  let y = -25i16
  assert relay(y, inout x, true) == -123153
  let value = save(inout x, true)
  assert value.old == -123 && value.new == 19 && value.flag && x == 19i16
  assert swap(1, 2, 3, 4, -6i16, -5i8) == -645679
  assert last(1, 2, 3, 4, LOW, I16.min) == -3278075679
  let snap = copy_write(inout x, y)
  assert snap.old == 321 && snap.new == -13 && !snap.flag && x == 12i16
  println("narrow-args-ok")
}
"""
ENTRY_CORE = """module entry_core
use std.env (arg_count, arg_view)
use std.io (println)
use std.rt (argc, argv, envp, to_int, int_from_ptr, load_u8)
fn main() unsafe io -> Unit {
  let n = to_int(argc()); if n < 1 || to_int(arg_count()) != n { panic("argc") }
  let p = argv(0usize); if int_from_ptr(p) == 0usize || load_u8(p, 0usize) == 0u8 { panic("argv") }
  let v = arg_view(0usize) else { panic("view") }; if v.len() == 0usize || v.byte_at(0usize) == 0u8 { panic("view0") }
  var i = 0usize; var envs = 0usize
  loop { let e = envp(i); if int_from_ptr(e) == 0usize { break }; if load_u8(e, 0usize) == 0u8 { panic("env") }; envs += 1usize; i += 1usize; if i > 100000usize { panic("many") } }
  assert int_from_ptr(envp(i + 1usize)) == 0usize && int_from_ptr(envp(USize.max)) == 0usize
  if envs == 0usize { panic("noenv") }; println("entry-core-ok")
}
"""
ENTRY_LIBRARY = """module entry_library
use std.env (all_env, arg_count, arg_view, args, take_and_scrub, var_opt)
use std.rt (argc, argv, envp, int_from_ptr, to_int)
@inline(never)
fn next_index(inout index: USize) -> USize {
  index += 1usize
  index
}
export "sw_no_entry" fn probe() unsafe io -> Int {
  var index = 0usize
  assert argc() == 0usize && arg_count() == 0usize
  assert int_from_ptr(argv(next_index(inout index))) == 0usize
  assert int_from_ptr(envp(next_index(inout index))) == 0usize
  assert args().len() == 0usize && arg_view(0usize).is_none()
  assert all_env().len() == 0usize
  assert var_opt("ENTRY_TEST").is_none() && take_and_scrub("ENTRY_TEST").is_none()
  let _absent = arg_view(0usize) else { return to_int(index) }
  -1
}
"""
ENTRY_HOST = """module entry_host
use std.env (arg_at, var_opt)
use std.hotreload (HotModule)
use std.rt (c_call_i64)
fn main() unsafe io fails IoError -> Unit {
  let path = arg_at(1usize) else panic("missing library")
  let lib = HotModule.load(path)?
  assert c_call_i64(lib.sym("sw_no_entry")?) == 2
  assert var_opt("ENTRY_TEST").unwrap_or("") == "host"
}
"""
ENTRY_FAILS = """module entry_fails
use std.io (println)
use std.rt (argc, to_int)
error E { %s }
fn main() io fails E -> Unit {
  let n = to_int(argc()); let m = to_int(argc()); if m != n { panic("argc") }
  println("entry-fails-ok"); if n > 2 { fail E(%s) }
}
"""
ENTRY_REF = """module entry_ref
use std.io (println)
use std.rt (argc, to_int, fn_addr, int_from_ptr)
fn main() io -> Unit {
  let n = to_int(argc()); %s
  if n < 1 { panic("n") }; println("entry-ref-ok")
}
"""
ENTRY_GLOBALS = """module entry_globals
use std.io (println)
use std.rt (argc, to_int)
var G: Int = 0
fn main() io -> Unit { let n = to_int(argc()); G += n; if G < 1 { panic("g") }; println("entry-globals-ok") }
"""
CACHE_FAILS = """module cache_fails
use std.io (println)
use std.rt (argc, to_int)
struct Payload { %s }
error E { p: Payload }
@inline(never) fn make_err() -> E { E(p: Payload(%s)) }
fn main() io fails E -> Unit {
  let n = to_int(argc()); let m = to_int(argc()); if m != n { panic("argc") }
  println("cache-fails-ok"); if n > 2 { fail make_err() }
}
"""
CACHE_PURE = """module cache_pure
use std.io (println)
use std.rt (argc, to_int)
@inline(never) fn pure(x: Int) -> Int { x * 3 + 1 }
fn main() io -> Unit {
  let n = to_int(argc()); let v = pure(n + %d); if to_int(n) < 1 || v < 0 { panic("bad") }
  println("cache-pure-ok")
}
"""
CACHE_REF = """module cache_ref
use std.io (println)
use std.rt (argc, to_int, fn_addr, int_from_ptr)
@inline(never) fn helper() unsafe -> USize { let p = fn_addr(main); int_from_ptr(p) }
@inline(never) fn noise(x: Int) -> Int { x + %d }
fn main() unsafe io -> Unit {
  let n = to_int(argc()); if helper() == 0usize { panic("h") }; if n < 1 { panic("n") }
  println("cache-ref-ok")
}
"""

ZEROED_RESULT = """module zeroed_result
use std.env (arg_count)
var drops: Int = 0
struct Guard { id: Int }
impl Drop for Guard { fn drop(inout self) { drops += self.id } }
@repr(C, packed)
struct Packet {
  tag: U16, active: Bool, bytes: [U8; 1027], x: F32, y: F64, tail: U8
}
@inline(never)
fn packet(tag: U16, x: F32, y: F64) -> Packet {
  let _guard = Guard(id: 1)
  Packet(tag: tag, active: tag > 0u16 && tag <= 9u16, bytes: [0u8; 1027], x: x, y: y, tail: 255u8)
}
struct Block { data: [Int; 19], v: Int = 12 }
@inline(never)
fn borrowed(ref x: Int) -> Block { Block(data: [0; 19], v: x) }
@inline(never)
fn checked(x: Int) -> Block {
  Block(data: [0; 19], v: x + 1)
}
@inline(never)
fn reordered(x: Int) -> Block { Block(v: x, data: [0; 19]) }
@inline(never)
fn defaults() -> Block { Block(data: [0; 19]) }
fn main() io {
  if arg_count() > 1usize { let _ = checked(Int.max); return }
  for tag in [0u16, 1u16, 9u16, 65535u16] {
    let p = packet(tag, 1.25f32, -42.5)
    assert p.tag == tag && p.active == (tag == 1u16 || tag == 9u16)
    for i in 0usize..1027usize { assert p.bytes[i] == 0u8 }
    assert p.x == 1.25f32 && p.y == -42.5 && p.tail == 255u8
  }
  assert drops == 4
  var b = reordered(77)
  b = borrowed(b.v)
  assert b.v == 77 && b.data[18] == 0
  assert checked(b.v).v == 78 && defaults().v == 12
}
"""


PAIR_HOME = """module homes
use std.env (arg_count)
use std.rt (to_f64, f64_to_int, to_int, to_u8)
struct P { a: Int, b: Int }
@repr(C, packed) struct Packed { a: U8, b: U64, c: U32, d: U16, e: U8 }
@align(16) struct Aligned { a: Int, b: Int }
struct Big { p: P, tail: Int }
struct Text { value: String }
@inline(never) fn half(i: Int) -> F64 { to_f64(i) * 0.5 + 0.25 }
@inline(never) fn packed_sum(p: Packed) -> Int {
  to_int(p.a) + to_int(p.b & 65535u64) + to_int(p.c) + to_int(p.d) + to_int(p.e)
}
@inline(never) fn aligned_spill(p: Aligned, n: Int) -> Int {
  var x = to_f64(p.a) + 0.5
  for i in n { x = x * 1.25 + half(i) }
  f64_to_int(x) + p.b
}
@inline(never) fn stacked(p: P, a: Int, b: Int, c: Int, d: Int, e: Int) -> Int {
  p.a + p.b * 2 + a * 3 + b * 5 + c * 7 + d * 11 + e * 13
}
@inline(never) fn tail_pair(p: P, n: Int) -> Int {
  if n == 0 { return p.a + p.b }
  tail_pair(P(a: p.a + 1, b: p.b + n), n - 1)
}
@inline(never) fn large_pair(p: P, idx: Int) -> Int {
  var buf = [0u8; 5000]
  buf[0] = to_u8(p.a)
  buf[4999] = to_u8(p.b)
  to_int(buf[0]) + to_int(buf[idx])
}
@inline(never) fn hidden_result(p: P) -> Big { Big(p: p, tail: p.a + p.b) }
@inline(never) fn owned_text(p: Text) -> Int { let q = p; to_int(q.value.len()) }
fn main() io {
  let p = P(a: 5, b: 6)
  assert packed_sum(Packed(a: 3u8, b: 0x123456789abcdef0u64, c: 0x11223344u32, d: 0x5566u16, e: 7u8)) == 0x112367a4
  assert aligned_spill(Aligned(a: 9, b: 11), 4) == 39
  assert stacked(p, 1, 2, 3, 4, 5) == 160
  assert tail_pair(p, 5) == 31
  if arg_count() > 1usize { let _ = large_pair(p, 5000) }
  assert large_pair(p, 4999) == 11
  let b = hidden_result(p)
  assert b.p.a == 5 && b.p.b == 6 && b.tail == 11
  assert owned_text(Text(value: "abcd")) == 4
}
"""


def test_pair_home(compiler, work):
    """A 16-byte struct can be pushed directly to its RBP-relative slot."""
    src = write_source(work, "homes.swt", PAIR_HOME)
    exe = work / "homes"
    data = json.loads(run_sd(compiler, 0, src, "--release", "--top=30", "--self-calls", "--json").stdout)
    frames = {f["short_name"]: f["frame_bytes"] for f in data["top_frames"]}
    assert [(s["name"], s["kind"]) for s in data["self_calls"]] == [("homes.tail_pair", "jump")]
    for label, flags in (("verify", [*REL, "--verify-codegen"]), ("hardened", [*REL, "--hardened"]),
                         ("debug", ["-g", "--release"]), ("no-opt", NOOPT)):
        build(compiler, src, exe, [*flags, "--no-cache"])
        p = execute(exe)
        assert (p.returncode, p.stderr) == (0, ""), (label, p)
        trap = execute(exe, "trap")
        assert trap.returncode == 101 and f"large_pair ({src}:{line_of(PAIR_HOME, 'buf[idx]')})" in trap.stderr, trap
        eligible = ("packed_sum", "aligned_spill", "stacked", "tail_pair", "large_pair")
        for name in (*eligible, "hidden_result", "owned_text"):
            ops = x64_instructions(exe, name)
            if ops is None:
                continue
            pushed = ops[2:4] == [["push", "%rsi"], ["push", "%rdi"]]
            assert pushed == (label == "verify" and name in eligible), (label, name, ops[:8])
            if pushed:
                assert not any(ins[1:] in (["%rdi,-0x10(%rbp)"], ["%rsi,-0x8(%rbp)"]) for ins in ops[:12])
                assert parse_x64_objdump_frame_bytes(exe, name) == frames[name], name
    for name in ("packed_sum", "large_pair"):
        run_sd(compiler, 0, src, "--release", f"--budget={name}={frames[name]}")
        run_sd(compiler, 1, src, "--release", f"--budget={name}={frames[name] - 1}")

    inc = [*REL, "--incremental", "--cache-dir", work / "homes-cache"]
    build(compiler, src, exe, inc)
    src.write_text(PAIR_HOME.replace("tail_pair(p, 5) == 31", "tail_pair(p, 4) == 25"))
    trace = build(compiler, src, exe, inc, env={"SWEAT_CACHE_TRACE": "1"})
    assert re.search(r"fn-cache: hits=[1-9]", trace.stderr), trace.stderr
    fresh = work / "homes-fresh"
    build(compiler, src, fresh, [*REL, "--no-cache"])
    assert exe.read_bytes() == fresh.read_bytes() and execute(exe).returncode == 0


def test_aligned_params(compiler, work):
    """Owned parameters, including handler payloads, must be aligned in the callee."""
    src = write_source(work, "aligned.swt", """module aligned
use std.rt (addr_of, int_from_ptr)
@align(64) struct Pair { x: Int, y: Int }
@align(128) struct Empty {}
@align(4096) struct Page { n: Int }
@align(32) struct Floats { a: F64, b: F64, c: F64, d: F64 }
@align(64) struct Record { tag: Int }
var drops: Int = 0
impl Drop for Record {
  fn drop(inout self) { drops += self.tag }
}

@inline(never) fn take(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int,
                       pair: Pair, page: Page, empty: Empty, last: Int) -> Int {
  unsafe {
    assert int_from_ptr(addr_of(pair)) % 64usize == 0
    assert int_from_ptr(addr_of(page)) % 4096usize == 0
    assert int_from_ptr(addr_of(empty)) % 128usize == 0
  }
  a + b + c + d + e + f + g + h + pair.x + pair.y + page.n + last
}
@inline(never) fn nested(pair: Pair, depth: Int) -> Int {
  unsafe { assert int_from_ptr(addr_of(pair)) % 64usize == 0 }
  if depth == 0 return pair.x + pair.y
  nested(pair, depth - 1)
}
@inline(always) fn consume(r: Record) -> Int {
  unsafe { assert int_from_ptr(addr_of(r)) % 64usize == 0 }
  r.tag
}
@inline(never) fn apply(f: fn(Pair) -> Int, pair: Pair) -> Int { f(pair) }
@inline(never) fn generic[T](p: T) -> USize { unsafe { int_from_ptr(addr_of(p)) % 64usize } }
@inline(never) export "C" fn float_sum(p: Floats) -> F64 {
  unsafe { assert int_from_ptr(addr_of(p)) % 32usize == 0 }
  p.a + p.b + p.c + p.d
}
effect Count { fn count(p: Pair) -> Int }
fn request(p: Pair) Count -> Int { perform Count.count(p) }
fn main() {
  let pair = Pair(x: 11, y: 13)
  assert take(1, 2, 3, 4, 5, 6, 7, 8, pair, Page(n: 17), Empty(), 19) == 96
  assert nested(pair, 5) == 24 && generic(pair) == 0
  assert consume(Record(tag: 7)) == 7 && drops == 7
  assert float_sum(Floats(a: 1.0, b: 2.0, c: 3.0, d: 4.0)) == 10.0
  let answer = apply(fn(p: Pair) -> Int {
    unsafe { assert int_from_ptr(addr_of(p)) % 64usize == 0 }
    p.x * p.y
  }, pair)
  assert answer == 143
  let result = handle { request(pair) } with Count {
    fn count(p: Pair) -> Int {
      unsafe { assert int_from_ptr(addr_of(p)) % 64usize == 0 }
      p.y - p.x
    }
  }
  assert result == 2
}
""")
    for target in ("x86_64-linux", "aarch64-linux"):
        exe = work / f"aligned-{target}"
        for flags in (REL, NOOPT, ["-g"]):
            build(compiler, src, exe, [*flags, "--target", target, "--no-cache", "--verify-codegen"])
            if "-g" in flags and shutil.which("readelf"):
                info = run(["readelf", "--debug-dump=info", exe])
                assert "DW_OP_deref; DW_OP_fbreg: 0; DW_OP_plus" in info.stdout, (target, info.stderr)
            qemu = target == "aarch64-linux"
            if not qemu or Path(QEMU).exists():
                result = execute(exe, qemu=qemu)
                assert result.returncode == 0, (target, flags, result)


def test_aligned_bindings_and_captures(compiler, work):
    """Destructuring, closure copies and their cleanup must agree on the address."""
    src = write_source(work, "captures.swt", """module captures
use std.rt (addr_of, int_from_ptr, heap_alloc, heap_free, heap_live_count, to_int)
@align(16) struct Pair { a: Int, b: Int }
@align(64) struct Entry { id: Int, name: String }
@align(128) struct Empty {}
@align(4096) struct Page { n: Int }
@align(64) struct Record { id: Int }
var drops: Int = 0
impl Drop for Record {
  fn drop(inout self) {
    unsafe { assert int_from_ptr(addr_of(self)) % 64usize == 0 }
    drops = drops * 10 + self.id
  }
}
enum Choice {
  left(Entry)
  right(Entry)
}

@inline(never) fn read(ref e: Entry) -> Int {
  unsafe { assert int_from_ptr(addr_of(e)) % 64usize == 0 }
  e.id + to_int(e.name.len())
}
@inline(never) fn capture_pair(p: Pair) -> fn() -> Int {
  fn() -> Int {
    unsafe { assert int_from_ptr(addr_of(p)) % 16usize == 0 }
    p.a + p.b
  }
}
@inline(never) fn capture(ref e: Entry, pg: Page, empty: Empty) -> fn() -> Int {
  let outer = fn() -> fn() -> Int {
    assert read(e) == 10
    fn() -> Int {
      unsafe {
        assert int_from_ptr(addr_of(pg)) % 4096usize == 0
        assert int_from_ptr(addr_of(empty)) % 128usize == 0
      }
      read(e) + pg.n
    }
  }
  outer()
}
@inline(never) fn bindings() {
  let (entry, (pg, empty)) = (Entry(id: 7, name: String.from_u64(123)), (Page(n: 9), Empty()))
  unsafe {
    assert int_from_ptr(addr_of(pg)) % 4096usize == 0
    assert int_from_ptr(addr_of(empty)) % 128usize == 0
  }
  let f = capture(entry, pg, empty)
  let g = f
  assert f() + g() == 38
  let values = List.from([1, 2]).map(fn(i: Int) -> Int { i + read(entry) })
  assert values[0] == 11 && values[1] == 12
  let choice = Choice.right(entry)
  let score = match ref choice {
    .left(e) | .right(e) { read(e) }
  }
  assert score == 10
  let items = List.from([entry, entry])
  for e in items { assert read(e) == 10 }
  match Option.some((entry, empty)) {
    .some((e, z)) {
      unsafe { assert int_from_ptr(addr_of(z)) % 128usize == 0 }
      assert read(e) == 10
    }
    .none { assert false }
  }
  with Record(id: 1) as r { assert r.id == 1 }
  var n = 1
  while let .some(r) = if n < 4 { Option.some(Record(id: n + 1)) } else { Option.none } {
    n += 1
    assert r.id == n
    if n == 2 { continue }
    if n == 3 { break }
  }
  assert drops == 123
}
fn main() {
  let live = unsafe { heap_live_count() }
  bindings()
  unsafe { assert heap_live_count() == live }
  // A 24-byte slab allocation may leave the next block only word-aligned.
  unsafe {
    let a = heap_alloc(24)
    let f = capture_pair(Pair(a: 2, b: 5))
    let b = heap_alloc(24)
    let g = capture_pair(Pair(a: 3, b: 5))
    assert f() == 7 && g() == 8
    heap_free(a)
    heap_free(b)
  }
}
""")
    for target in ("x86_64-linux", "aarch64-linux"):
        qemu = target == "aarch64-linux"
        exe = work / f"captures-{target}"
        for flags in (REL, NOOPT, ["-g"]):
            build(compiler, src, exe, [*flags, "--target", target, "--no-cache",
                                       "--verify-codegen", "--check-leaks"])
            if "-g" in flags and shutil.which("readelf"):
                info = run(["readelf", "--debug-dump=info", exe])
                assert re.search(r"DW_AT_name.*: entry\n.*\n.*DW_OP_deref; DW_OP_fbreg: 0; DW_OP_plus",
                                 info.stdout), (target, info.stderr)
            if not qemu or Path(QEMU).exists():
                result = execute(exe, qemu=qemu)
                assert (result.returncode, result.stderr) == (0, ""), (target, flags, result)
    if shutil.which("node"):
        from test_backends import run_wasm_wasi

        wasm = work / "captures.wasm"
        for mode in ("--release", "--no-opt"):
            build(compiler, src, wasm, [mode, "--target", "wasm32", "--no-cache", "--check-leaks"])
            result = run_wasm_wasi(str(wasm))
            assert (result.returncode, result.stderr) == (0, ""), (mode, result)


def test_zeroed_result(compiler, work):
    src = write_source(work, "packet.swt", ZEROED_RESULT)
    for target in ("x86_64-linux", "aarch64-linux"):
        qemu = target == "aarch64-linux"
        for flags in (REL, NOOPT):
            exe = work / f"packet-{target}"
            build(compiler, src, exe, [*flags, "--target", target, "--no-cache"])
            if not qemu and flags == REL:
                # The caller has already reserved room for the 1 KiB array.
                frame = parse_x64_objdump_frame_bytes(exe, "packet")
                assert frame is None or frame < 256, frame
            if qemu and not Path(QEMU).exists():
                continue
            p = execute(exe, qemu=qemu)
            assert (p.returncode, p.stderr) == (0, ""), (target, flags, p)
            p = execute(exe, "overflow", qemu=qemu)
            assert p.returncode == 101 and "integer overflow" in p.stderr, p
            line = line_of(ZEROED_RESULT, "v: x + 1")
            assert f"checked ({src}:{line})" in p.stderr, p


def check_image(path, folded):
    ok, err = assert_zero_libc_pie(path)
    assert ok, f"{path}: {err}"
    _, _, headers, _ = parse_elf64(path)
    flags = [h[1] for h in headers if h[0] == PT_LOAD]
    assert (PF_R | PF_X) in flags, (path, flags)
    if folded:
        assert not any(f & PF_W for f in flags), (path, flags)
    elif folded is False:
        assert (PF_R | PF_W) in flags, (path, flags)


def expect(exe, label, *, fails=False):
    # Set an environment variable even when launched in a clean environment.
    for args, rc, err in [(["a"], 0, ""), (["a", "b"], int(fails), "error: main failed\n" if fails else "")]:
        p = run([exe, *args], env={"ENTRY_TEST": "1"}, timeout=5)
        assert (p.returncode, p.stdout, p.stderr) == (rc, label + "-ok\n", err), (exe, args, p)


def error_fields(n):
    return (", ".join(f"f{i}: U64" for i in range(n)),
            ", ".join(f"f{i}: {i + 1}u64" for i in range(n)))


def small_returns():
    """Exercise both ABI words, including partial words ending at odd offsets."""
    decl = ["module packed_returns", "use std.io (println)"]
    body = ["fn main() io {"]
    for size in range(1, 17):
        name = f"P{size}"
        values = [f"{128 + 7 * i}u8" for i in range(size)]
        fields = ", ".join(f"b{i}: U8" for i in range(size))
        init = ", ".join(f"b{i}: {v}" for i, v in enumerate(values))
        decl += [
            f"@repr(C, packed) struct {name} {{ {fields} }}",
            f"@inline(never) fn make{size}() -> {name} {{ {name}({init}) }}",
            f"@inline(never) fn invoke{size}(f: fn() -> {name}) -> {name} {{ f() }}",
        ]
        body += [
            f"  let direct{size} = make{size}()",
            f"  let indirect{size} = invoke{size}(make{size})",
        ]
        for i, value in enumerate(values):
            body.append(f"  assert direct{size}.b{i} == {value} && indirect{size}.b{i} == {value}")
    body += ['  println("packed-returns-ok")', "}"]
    return "\n".join(decl + body) + "\n"


def test_enum_returns(compiler, work):
    """Exercise both result registers, large tags, temporary drops and shared exits."""
    variants = "\n".join(f"  v{i}" for i in range(259))
    text = r"""module enum_returns
use std.env (arg_count)
enum Tag {
VARIANTS
  last(U32)
}
@repr(C, packed) struct Packet { head: U8, field: I16, tail: U8 }
var dropped: Int = 0
struct Guard { id: Int }
impl Drop for Guard { fn drop(inout self) { dropped = dropped * 10 + self.id } }
@inline(never) fn read(ref g: Guard) -> Int { g.id + 41 }
@inline(never) fn narrow(p: Packet) -> Option[I16] { Option.some(p.field) }
@inline(never) fn wide(n: Int) -> Option[Int] {
  if n == 1 { return Option.none }
  if n == 2 { return Option.some(read(Guard(id: 2))) }
  if n == 3 { return Option.none }
  let _guard = Guard(id: 4)
  if n == 4 { return Option.none }
  Option.some(n)
}
@inline(never) fn nested(n: Int) -> Option[Int] {
  Option.some(wide(n)? + 1)
}
@inline(never) fn tagged(n: U32) -> Tag { Tag.last(n) }
@inline(never) fn number(t: Tag) -> U32 {
  match t {
    .v127 { 127u32 }
    .v128 { 128u32 }
    .v255 { 255u32 }
    .last(x) { x }
    _ { 0u32 }
  }
}
@inline(never) fn character(c: Char) -> Option[Char] {
  match c { '\u{80}' { return Option.some(c) } '🚀' { return Option.some(c) } _ { Option.none } }
}
@inline(never) fn check(n: Int, id: Int) fails IoError -> Unit {
  if n == id { fail IoError(code: id, message: "bad") }
}
@inline(never) fn chain(n: Int) fails IoError -> Unit {
  if n == 0 { return }
  check(n, 1)?
  check(n, 2)?
  if n == 3 { return }
  let _guard = Guard(id: 5)
  check(n, 4)?
}
fn main() io {
  if arg_count() > 1usize { let _ = nested(Int.max); return }
  let k = narrow(Packet(head: 255u8, field: -31999i16, tail: 253u8)) else 0i16
  assert k == -31999i16
  for i in 1..6 {
    let v = nested(i) else 0
    if i == 2 { assert v == 44 } else if i == 5 { assert v == 6 } else { assert v == 0 }
  }
  assert dropped == 244
  for i in 6 {
    match chain(i) {
      .ok(_) { assert i == 0 || i == 3 || i == 5 }
      .err(e) { assert e.code == i && e.message == "bad" }
    }
  }
  assert dropped == 24455
  assert number(Tag.v127) == 127u32 && number(Tag.v128) == 128u32 && number(Tag.v255) == 255u32
  assert number(tagged(0xdeadbeefu32)) == 0xdeadbeefu32 && number(Tag.v3) == 0u32
  assert character('\u{80}').unwrap_or('z') == '\u{80}' && character('🚀').unwrap_or('z') == '🚀'
  assert character('a').is_none()
}
""".replace("VARIANTS", variants)
    src = write_source(work, "enum_returns.swt", text)
    exe = work / "enum_returns"
    for flags in ([*REL, "--verify-codegen"], [*REL, "--hardened"], ["--release", "-g"], NOOPT):
        build(compiler, src, exe, [*flags, "--no-cache"])
        p = execute(exe)
        assert (p.returncode, p.stderr) == (0, ""), (flags, p)
        trap = execute(exe, "overflow")
        assert trap.returncode == 101 and "integer overflow" in trap.stderr, trap
        assert f"nested ({src}:{line_of(text, 'wide(n)?')})" in trap.stderr, trap


def test_c_results(compiler, work):
    """An external function only defines the low bits of a narrow result."""
    cases = [
        ("I8", 0x123456789ABCDE80, -128),
        ("U8", 0x7FFFFFFFFFFFFF00, 0),
        ("Bool", 0x7FFFFFFFFFFFFF00, 0),
        ("Bool", 0x7FFFFFFFFFFFFF01, 1),
        ("I16", 0x123456789ABC8000, -32768),
        ("U16", 0x7FFFFFFFFFFFFFFF, 65535),
        ("I32", 0x00000000FFFFFFFF, -1),
        ("U32", 0x12345678FFFFFFFF, 4294967295),
        ("Char", 0x7FFFFFFF0001F600, 128512),
    ]
    for qemu in (False, True):
        if qemu and not Path(QEMU).exists():
            continue
        mov = "mov x0, #" if qemu else "mov rax, "
        target = ["--target", "aarch64-linux"] if qemu else []
        source = ["module narrow", "use std.rt (to_int)"]
        decls, checks = [], []
        for i, (ty, bits, expected) in enumerate(cases):
            source.extend([
                f'@naked export "ret{i}" fn impl{i}() unsafe -> {ty} {{',
                f'  asm!("{mov}{bits:#x}", "ret")',
                "}",
            ])
            decls.append(f"  fn ret{i}() -> {ty}")
            checks.append(f"  assert to_int(ret{i}()) == {expected}")
        source.extend(['extern "C" {', *decls, "}", "fn main() unsafe io {", *checks,
                       "  assert to_int(ret1()) * 8421504 == 0",
                       "  assert to_int(ret1()) * to_int(ret1()) == 0",
                       "  assert to_int(ret1()) + 2147483392 == 2147483392",
                       "  assert !ret2() && ret3() && ret6() < 0i32", "}"])
        src = write_source(work, "narrow.swt", "\n".join(source) + "\n")
        exe = work / "narrow"
        for mode in (NOOPT, REL):
            build(compiler, src, exe, [*mode, *target, "--no-cache"])
            p = execute(exe, qemu=qemu)
            assert p.returncode == 0, (mode, target, p)


def test_inline_copies(compiler, work):
    """Unaligned aggregate moves must preserve their neighbours and live F64s."""
    decl = ["module copies", "use std.rt (to_u8)"]
    body = ["fn main() {"]
    for n in (*range(15, 33), 47, 48, 49, 62, 63, 64, 65):
        decl.append(f"""@repr(C, packed) struct Packet{n} {{ l: U8, bytes: [U8; {n}], r: U8 }}
@inline(never) fn copy{n}(inout dst: Packet{n}, ref src: Packet{n}) {{ dst.bytes = src.bytes }}
fn case{n}() {{
  var x = Packet{n}(l: 1u8, bytes: [0u8; {n}], r: 2u8)
  var y = Packet{n}(l: 3u8, bytes: [0u8; {n}], r: 4u8)
  for i in 0..{n} {{ x.bytes[i] = to_u8(130 + i) }}
  copy{n}(inout y, x)
  x.bytes[0] = 0u8
  assert y.l == 3u8 && y.r == 4u8
  for i in 0..{n} {{ assert y.bytes[i] == to_u8(130 + i) }}
}}""")
        body.append(f"  case{n}()")
    decl.append("""@inline(never) fn pressure(n: Int) -> F64 {
  var a = 1.0; var b = 2.0; var c = 3.0; var d = 4.0
  var e = 5.0; var f = 6.0; var g = 7.0; var h = 8.0
  var src = [1u8; 32]
  var dst = [0u8; 32]
  for i in n {
    a += 0.5; b += 1.0; c += 1.5; d += 2.0
    src[i] = to_u8(i)
    dst = src
    e += 2.5; f += 3.0; g += 3.5; h += 4.0
  }
  assert dst[n-1] == to_u8(n-1)
  a+b+c+d+e+f+g+h
}""")
    body += ["  assert pressure(9) == 198.0", "}"]
    src = write_source(work, "copies.swt", "\n".join(decl + body) + "\n")
    exe = work / "copies"
    for flags in (REL, [*REL, "--fast-math"], [*REL, "--no-simd"], NOOPT):
        build(compiler, src, exe, [*flags, "--no-cache"])
        result = execute(exe)
        assert result.returncode == 0, (flags, result)
        ops = x64_instructions(exe, "copy32")
        if ops is not None:
            vector = "--no-simd" not in flags and "--no-opt" not in flags
            assert any(ins[0] == "movdqu" for ins in ops) == vector, (flags, ops)


def test_entry(compiler, work):
    # Only an optimized, single-entry main can recover the initial stack
    # pointer from RBP. A fails result adds a size-dependent startup slot.
    cases = [
        ("copy-args", COPY_ARGS, None),
        ("narrow-args", NARROW_ARGS, None),
        ("packed-returns", small_returns(), None),
        ("entry-core", ENTRY_CORE, True),
        ("entry-globals", ENTRY_GLOBALS, False),
        *(("entry-fails", ENTRY_FAILS % error_fields(n), True) for n in (2, 10)),
        *(("entry-ref", ENTRY_REF % body, False) for body in (
            "if n > 1000 { main() }",
            'let p = unsafe { fn_addr(main) }; if int_from_ptr(p) == 0usize { panic("zero") }',
            "if n > 1000 { let f: fn() io -> Unit = main; f() }")),
    ]
    for i, (label, text, eligible) in enumerate(cases):
        src = write_source(work, f"case{i}.swt", text)
        modes = [REL, NOOPT]
        if label == "narrow-args":
            modes += [[*REL, "--verify-codegen"], [*REL, "--hardened"]]
        if label == "entry-globals":
            # The image writer for globals must skip cancelled probe fixups.
            modes.append([*REL, "--hardened"])
        for j, flags in enumerate(modes):
            exe = work / f"{label}-{i}-{j}"
            build(compiler, src, exe, [*flags, "--no-cache"])
            check_image(exe, eligible and flags == REL)
            expect(exe, label, fails=label == "entry-fails")


def test_entry_status(compiler, work):
    """Entry tags returned in registers and via a hidden result pointer."""
    for i, (ty, failure) in enumerate([
        ("[U8; 1]", "[255u8; 1]"),
        ("[U8; 15]", "[255u8; 15]"),
        ("[U8; 16]", "[255u8; 16]"),
        ("String", "arg.to_string()"),
        ("IoError", "IoError(code: 7, message: arg.to_string())"),
    ]):
        src = write_source(work, f"entry_status{i}.swt", f"""module entry_status
use std.env (arg_view)
fn main() io fails {ty} {{
  let arg = arg_view(1usize) else {{ return }}
  fail {failure}
}}
""")
        exe = work / "entry-status"
        for flags in (REL, NOOPT, [*REL, "--hardened"]):
            build(compiler, src, exe, [*flags, "--no-cache"])
            p = execute(exe)
            assert (p.returncode, p.stdout, p.stderr) == (0, "", ""), (ty, flags, p)
            for arg in ("", "a", "z" * 63, "π" * 32, "x" * 65, "a" * 4097):
                p = execute(exe, arg)
                detail = arg if ty in ("String", "IoError") else "main failed"
                assert (p.returncode, p.stdout, p.stderr) == (1, "", f"error: {detail}\n"), (ty, flags, p)
            if flags == REL:
                ops = x64_instructions(exe, "_start")
                if ops is not None:
                    assert sum(ins[0] == "syscall" for ins in ops) == 1, ops
                    test = ["cmp", "$0x0,%al"] if i < 2 else ["cmpb", "$0x0,(%rsp)"]
                    assert test in ops, (ty, ops)
                if Path("/dev/full").exists():
                    # A failed best-effort diagnostic must still preserve exit(1).
                    with open("/dev/full", "wb") as full:
                        p = subprocess.run([exe, "f" * 80], stdout=subprocess.PIPE, stderr=full, timeout=5)
                        assert (p.returncode, p.stdout) == (1, b""), (ty, p)


def test_borrowed_argv(compiler, work):
    """ArgView else bindings, option ABI, one evaluation, and range boundaries."""
    src = write_source(work, "borrow.swt", """module borrow
use std.env (arg_count, arg_view as native_view, ArgView)
use std.io (println)
use std.rt (addr_of, heap_alloc_count, ptr_from_int, store_u64, store_u8, syscall, to_u64, to_usize)

var events: Int = 0
struct Guard { n: Int }
impl Drop for Guard { fn drop(inout self) { events = events * 10 + self.n } }
fn other(ref g: Guard, a: ArgView) -> ArgView {
  events = events * 10 + g.n + 1
  a
}
fn step(inout i: USize) -> USize { i += 1usize; i }
@inline(always)
fn arg_view(index: USize) io -> Option[ArgView] { native_view(index + 1usize) }
@inline(never)
fn length(index: USize) io -> Int {
  let a = native_view(index) else { return -1 }
  a.size
}
@inline(never)
fn size(a: ArgView) -> Int { a.size }
@inline(never)
fn carried(index: USize, original: ArgView) io -> Int {
  var a = native_view(index) else original
  let last = arg_count()
  a = native_view(last) else a
  size(a)
}
fn guards(original: ArgView) unsafe io {
  // A non-NUL-terminated view may end exactly at an inaccessible page.
  let p = syscall(9, 0, 8192, 3, 34, -1, 0)
  assert p > 0 && syscall(10, p + 4096, 4096, 0, 0, 0, 0) == 0
  let base = ptr_from_int(to_usize(p))
  for i in 0usize..4096usize { store_u8(base, i, 48u8) }
  store_u8(base, 4095usize, 57u8)
  for n in 0..=128 {
    var a = original
    store_u64(addr_of(a), 0usize, to_u64(p + 4096 - n))
    store_u64(addr_of(a), 8usize, to_u64(n))
    assert a.parse_int().unwrap_or(-1) == (if n == 0 { -1 } else { 9 })
  }
  assert syscall(11, p, 8192, 0, 0, 0, 0) == 0
}
fn main() unsafe io {
  let before = heap_alloc_count()
  let zero = native_view(0usize) else { panic("no program name") }
  let huge = USize.max
  let end = arg_count()
  let present = native_view(0usize) else other(Guard(n: 2), zero)
  assert present.len() == zero.len() && events == 0
  let missing = native_view(huge) else other(Guard(n: 4), zero)
  assert missing.len() == zero.len() && events == 54
  assert length(huge) == -1 && length(end) == -1
  assert heap_alloc_count() == before
  var i = 0usize
  let first = native_view(step(inout i)) else { assert i == 1usize; return }
  assert i == 1usize && length(1usize) == first.size
  let shadow = arg_view(0usize) else { panic("shadow") }
  assert shadow.size == first.size && shadow.is_empty()
  guards(first)
  for j in 1usize..end {
    let a = native_view(j) else { panic("missing argument") }
    let n = a.size
    assert length(j) == n && carried(j, zero) == n && carried(end, a) == n
    let v = a.parse_int() else { println("{n} invalid"); continue }
    println("{n} {v}")
  }
}
""")
    rng = random.Random(319)
    args = ["", "-", "+", "--1", "+-3", "-0", " 1", "1 ", "1\n", "９", "λ", "1é2"]
    args += [f"{sign}{'0' * zeros}{2**63 + delta}"
             for sign in ("", "+", "-") for zeros in (0, 1, 23, 1000) for delta in range(-3, 4)]
    args += ["0" * n + "37" for n in (*range(33), 4093, 4094, 4095, 4096, 32768)]
    args += [str(rng.randrange(-10**digits, 10**digits)) for digits in range(1, 23) for _ in range(12)]
    args += [s[:i] + ":" + s[i + 1:] for s in ("1234567890123456789", "-0000123456789012345678")
             for i in range(len(s))]
    expected = []
    for text in args:
        value = "invalid"
        if re.fullmatch(r"[+-]?[0-9]+", text):
            # Avoid Python's configurable conversion limit on excess leading zeroes.
            digits = text.lstrip("+-").lstrip("0") or "0"
            n = (-1 if text.startswith("-") else 1) * int(digits)
            if -(2**63) <= n < 2**63:
                value = str(n)
        expected.append(f"{len(text.encode())} {value}\n")
    exe = work / "borrow"
    for flags in ([*REL, "--verify-codegen"], [*REL, "--no-simd"], NOOPT, ["--release", "-g"],
                  [*REL, "--hardened"], [*REL, "--valgrind"]):
        build(compiler, src, exe, [*flags, "--no-cache"])
        p = execute(exe)
        assert (p.returncode, p.stdout, p.stderr) == (0, "", ""), (flags, p.stderr)
        p = execute(exe, *args)
        assert p.returncode == 0 and not p.stderr, (flags, p.stderr)
        assert p.stdout == "".join(expected), (flags, p.stdout[:200])
        if "--verify-codegen" in flags:
            parser = x64_instructions(exe, "decimal_int")
            if parser is not None:
                assert not any(ins[0] in ("push", "call") for ins in parser), parser
                for name, calls in (("length", 1), ("carried", 2)):
                    ops = x64_instructions(exe, name)
                    # Direct unsigned bounds and null checks, no tag comparison.
                    assert sum("cstr_len" in " ".join(ins) for ins in ops) == calls, ops
                    assert not any(ins[0].startswith("cmp") and "$0x1," in ins[1] for ins in ops), ops


def test_argv_operands(compiler, work):
    """Direct operands retain the full USize check and lazy null fallback."""
    indices = [0, 1, 14, 15, 127, 128, 255, 256, 268435454, 268435455, 2**32, 2**64 - 1]
    lines = [
        "module operands",
        "use std.env (arg_view, arg_count)",
        "use std.rt (argv, int_from_ptr)",
        "var visits: Int = 0",
        "fn next() io -> USize { visits += 1; arg_count() }",
        "@inline(never) fn fixed() io -> Int {",
        "  var seen = 0",
    ]
    for i, index in enumerate(indices):
        lines += [f"  let a{i} = arg_view({index}usize) else {{ return seen }}",
                  f"  assert a{i}.size > 0", "  seen++"]
    lines += [
        "  seen", "}",
        "@inline(never) fn walk() io -> Int {",
        "  var seen = 0",
        "  for i in 1usize..=arg_count() {",
        "    let a = arg_view(i) else { return seen }",
        "    seen += a.size",
        "  }", '  panic("missing sentinel")', "}",
        "fn main() unsafe io {",
        "  assert fixed() == (if arg_count() == 1usize { 1 } else { 8 })",
        "  assert walk() == (if arg_count() == 1usize { 0 } else { 256 })",
        "  assert int_from_ptr(argv(next())) == 0usize && visits == 1",
    ]
    for index in indices:
        lines.append(f"  assert (int_from_ptr(argv({index}usize)) != 0usize) == ({index}usize < arg_count())")
    src = write_source(work, "operands.swt", "\n".join([*lines, "}", ""]))
    exe = work / "operands"
    for flags in (REL, NOOPT, [*REL, "--verify-codegen"], [*REL, "--hardened"]):
        build(compiler, src, exe, [*flags, "--no-cache"])
        for args in ([], ["x"] * 256):
            result = execute(exe, *args)
            assert (result.returncode, result.stdout, result.stderr) == (0, "", ""), (flags, result)
        if flags == REL and (ops := x64_instructions(exe, "fixed")):
            for i in indices[:9]:
                assert ["cmpq", f"${i:#x},(%rcx)"] in ops, (i, ops)
            walk = x64_instructions(exe, "walk")
            assert any(re.fullmatch(r"0x8\(%rcx,%r(?:bx|\d+),8\),%rdi", ins[1])
                       for ins in walk if ins[0] == "mov"), walk


def test_library_entry(compiler, work):
    """An exported function never received the host's initial process stack."""
    src = write_source(work, "entry_library.swt", ENTRY_LIBRARY)
    host = write_source(work, "entry_host.swt", ENTRY_HOST)
    for target, runner in (("x86_64-linux", []), ("aarch64-linux", [QEMU])):
        host_exe = work / f"host-{target}"
        build(compiler, host, host_exe, [*REL, "--target", target, "--no-cache"])
        for flags in (REL, NOOPT):
            lib = work / f"lib-entry-{target}.so"
            build(compiler, src, lib, [*flags, "--target", target, "--dylib", "--no-cache"])
            if runner and not Path(QEMU).exists():
                continue
            p = run([*runner, host_exe, lib], env={"ENTRY_TEST": "host"}, timeout=10)
            assert (p.returncode, p.stdout, p.stderr) == (0, "", ""), (target, flags, p)
    if shutil.which("cc"):
        lib = work / "lib-entry-shared.so"
        build(compiler, src, lib, [*REL, "--shared", "--no-cache"])
        p = run([sys.executable, "-c",
                 "import ctypes,sys; assert ctypes.CDLL(sys.argv[1]).sw_no_entry() == 2", lib],
                env={"ENTRY_TEST": "host"}, timeout=10)
        assert p.returncode == 0, p


def test_drop_reentry(compiler, work):
    """A deep aggregate's only drop hook can call main with the original argv."""
    types = ["struct Guard { id: Int }"]
    expr, ty = "Guard(id: 7)", "Guard"
    for i in range(24):
        types.append(f"struct S{i} {{ inner: {ty} }}")
        expr, ty = f"S{i}(inner: {expr})", f"S{i}"
    text = """module reentry
use std.env (arg_count, arg_view)
var calls: Int = 0
%s
impl Drop for Guard {
  fn drop(inout self) io {
    assert self.id == 7 && calls == 1
    main()
  }
}
fn main() io {
  calls += 1
  assert arg_count() == 3usize
  let last = arg_view(2usize) else { panic("missing argument") }
  assert last.parse_int().unwrap_or(0) == 456
  if calls == 1 {
    let s = %s
    let _ = s
  }
  assert calls == 2
}
""" % ("\n".join(types), expr)
    src = write_source(work, "reentry.swt", text)
    for target in ("x86_64-linux", "aarch64-linux"):
        qemu = target == "aarch64-linux"
        for flags in (REL, NOOPT):
            exe = work / f"reentry-{target}"
            build(compiler, src, exe, [*flags, "--target", target, "--no-cache"])
            if qemu and not Path(QEMU).exists():
                continue
            p = execute(exe, "123", "456", qemu=qemu)
            assert (p.returncode, p.stdout, p.stderr) == (0, "", ""), (target, flags, p)


def test_cache(compiler, work):
    for label, sources, folded in [
        ("cache-fails", [CACHE_FAILS % error_fields(n) for n in (1, 12, 2)], True),
        ("cache-pure", [CACHE_PURE % n for n in (2, 3)], True),
        ("cache-ref", [CACHE_REF % n for n in (1, 2)], False),
    ]:
        for i, text in enumerate(sources):
            src = write_source(work, "main.swt", text)
            cache = work / label
            for flags in (["--incremental", "--cache-dir", cache], ["--no-cache"]):
                out = work / "caller"
                p = build(compiler, src, out, [*REL, *flags], env={"SWEAT_CACHE_TRACE": "1"})
                if i and label != "cache-fails" and "--incremental" in flags:
                    assert "hits=1" in p.stderr, p.stderr
                check_image(out, folded)
                expect(out, label, fails=label == "cache-fails")


def test_cache_layouts(compiler, work):
    """Stable type ids can hide changes to registers, stack slots and drop glue."""
    cases = [
        # The signature is the only mention of the unused parameter. Growing
        # it past two words also shifts the argument that follows it.
        ("""struct P { a: Int, b: Int }
type Alias = P
@inline(never) fn ignore(p: Alias, k: Int) -> Int { k }
fn main() { assert stable(ignore(P(a: 5, b: 6), 42)) == 43 }
""", [("b: Int }", "b: Int, s: String }"), ("b: 6)", 'b: 6, s: "x")')]),
        ("""struct Inner { x: Int }
struct Outer { a: Int, items: [Inner; 1] }
@inline(never) fn nested(o: Outer, k: Int) -> Int { k }
fn main() { assert stable(nested(Outer(a: 0, items: [Inner(x: 7)]), 42)) == 43 }
""", [("x: Int }", "x: Int, y: Int }"), ("x: 7)", "x: 7, y: 9)")]),
        # The caller and callee keep the same source but gain a hidden
        # result pointer. The Result layout also depends on the error type.
        ("""struct E { code: Int }
@inline(never) fn maybe() fails E -> Int { 42 }
@inline(never) fn caller() -> Int { maybe() else 0 }
fn main() { assert stable(caller()) == 43 }
""", [("code: Int }", "code: Int, reason: String }")]),
        ("""struct P { a: Int, b: Int }
@inline(never) fn take(p: P) -> Int { 42 }
fn main() { assert stable(take(P(a: 1, b: 2))) == 43 }
""", [("b: Int }", "b: Int } impl Drop for P { fn drop(inout self) {} }")]),
        # Exercise the type graph's cycle through a boxed element.
        ("""struct Item { x: Int, next: List[Box[Item]] }
@inline(never) fn read(ref i: Item) -> Int { i.x }
fn main() { assert stable(read(Item(x: 42, next: List.empty()))) == 43 }
""", [("x: Int, next: List[Box[Item]]", "next: List[Box[Item]], x: Int")]),
    ]
    src = work / "layout.swt"
    for i, (base, edits) in enumerate(cases):
        base = "module layout\n@inline(never) fn stable(n: Int) -> Int { n + 1 }\n" + base
        changed = base
        for before, after in edits:
            assert before in changed
            changed = changed.replace(before, after)
        inc = [*REL, "--incremental", "--cache-dir", work / f"layouts-{i}"]
        exe, fresh = work / "cached", work / "uncached"
        src.write_text(base)
        build(compiler, src, exe, inc)
        src.write_text(changed)
        trace = build(compiler, src, exe, inc, env={"SWEAT_CACHE_TRACE": "1"})
        assert re.search(r"fn-cache: hits=[1-9]", trace.stderr), (i, trace.stderr)
        build(compiler, src, fresh, [*REL, "--no-cache"])
        assert exe.read_bytes() == fresh.read_bytes(), (i, trace.stderr)
        assert execute(exe).returncode == 0, i


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = ap.parse_args().compiler.resolve()
    if platform.machine() != "x86_64" or platform.system() != "Linux":
        print("Entry ABI tests require x86-64 Linux")
        return
    with tempfile.TemporaryDirectory(prefix="sweat-entry-abi-") as td:
        test_entry(compiler, Path(td))
        test_entry_status(compiler, Path(td))
        test_borrowed_argv(compiler, Path(td))
        test_argv_operands(compiler, Path(td))
        test_library_entry(compiler, Path(td))
        test_drop_reentry(compiler, Path(td))
        test_pair_home(compiler, Path(td))
        test_aligned_params(compiler, Path(td))
        test_aligned_bindings_and_captures(compiler, Path(td))
        test_enum_returns(compiler, Path(td))
        test_c_results(compiler, Path(td))
        test_inline_copies(compiler, Path(td))
        test_zeroed_result(compiler, Path(td))
        test_cache(compiler, Path(td))
        test_cache_layouts(compiler, Path(td))
    print("Copy forwarding, startup stack and incremental ABI tests passed")


if __name__ == "__main__":
    main()
