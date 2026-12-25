#!/usr/bin/env python3
"""Exhaust the byte inputs to guarded counts, searches and while scans,
and pin down trap order, receiver/temporary forms, live registers and
page-end boundaries around those plans."""
import argparse
from collections import Counter
import json
import platform
import re
import subprocess
import tempfile
from pathlib import Path

from test_native_layout import OBJDUMP, ROOT


# The independent predicates check the emitted program and its optimizer
# evidence. In particular a flipped empty set represents the full domain.
CASES = {
    "digit": ("48 <= c && c < 58", lambda c: 48 <= c < 58),
    "control": ("c <= 31 || c == 127", lambda c: c <= 31 or c == 127),
    "high": ("!(128 > c)", lambda c: c >= 128),
    "cnf": ("(c <= 65 || c >= 128) && c != 0", lambda c: 0 < c <= 65 or c >= 128),
    "letter": ("(c >= 97 && c <= 122 || 65 <= c && 90 >= c) && !(c == 103)",
               lambda c: (97 <= c <= 122 or 65 <= c <= 90) and c != 103),
    "negative": ("!(c < 48 || c > 57) || c > 250", lambda c: 48 <= c <= 57 or c > 250),
    "edges": ("c == 0 || c == 255 || 63 <= c && c <= 129", lambda c: c in (0, 255) or 63 <= c <= 129),
    "empty": ("c == 97 && c != 97", lambda _: False),
    "full": ("c < 63 || 63 <= c", lambda _: True),
    "nested": ("!!(c > 200 && true) || false", lambda c: c > 200),
    "eight": (" || ".join(f"c == {i}" for i in range(3, 27, 3)), lambda c: c in range(3, 27, 3)),
    "nine": (" || ".join(f"c == {i}" for i in (*range(3, 24, 3), 129, 131)), lambda c: c in (*range(3, 24, 3), 129, 131)),
    "budget": ("!" * 64 + "(c >= 127)", lambda c: c >= 127),
    "helper": ("letter(c)", lambda c: 65 <= c <= 90 or 97 <= c <= 122),
    "compose": ("letter(c) || digit(to_u8(c)) || c == 95",
                lambda c: 65 <= c <= 90 or 97 <= c <= 122 or 48 <= c <= 57 or c == 95),
    "inverted": ("!control(to_u8(c))", lambda c: c > 31 and c != 127),
    "constant": ("always(c)", lambda _: True),
    "nested_helper": ("nested(c)", lambda c: c in (48, 95)),
    "by_ref": ("borrowed(c)", lambda c: c == 48),
    "global": ("uses_global(c)", lambda c: c == 48),
    "effect": ("effectful(c)", lambda c: c == 48),
    "extra": ("two(c, 48)", lambda c: c == 48),
    "contract": ("post(c)", lambda c: c == 48),
    "hidden": ("c == 0 || arithmetic(c)", lambda c: c in (0, 48)),
    "helper_budget": ("large(c) && large(c)", lambda c: c == 48),
}
DECLINED = {"nine", "budget", "nested_helper", "by_ref", "global", "effect", "extra",
            "contract", "hidden", "helper_budget"}
HELPERS = {"helper": 1, "compose": 2, "inverted": 1, "constant": 1}


def generate():
    code = ["""module domains
use std.io (println)
use std.rt (to_u8, to_int)

var limit: Int = 48
@inline(never)
fn letter(b: Int) -> Bool { 65 <= b && b <= 90 || b >= 97 && b <= 122 }
fn digit(b: U8) -> Bool { return 48u8 <= b && b < 58u8 }
fn control(b: U8) -> Bool { to_int(b) < 32 || b == 127u8 }
fn always(b: Int) -> Bool { true }
fn equal(b: Int) -> Bool { b == 48 }
fn nested(b: Int) -> Bool { equal(b) || b == 95 }
fn borrowed(ref b: Int) -> Bool { b == 48 }
fn uses_global(b: Int) -> Bool { b == limit }
fn effectful(b: Int) io -> Bool { b == 48 }
fn two(b: Int, v: Int) -> Bool { b == v }
fn post(b: Int) -> Bool {
  ensures result || b != 48
  b == 48
}
fn arithmetic(b: Int) -> Bool { b + 1 == 49 }
fn large(b: Int) -> Bool { """ + "!" * 32 + "(b == 48) }"]
    calls = []
    for name, (test, _) in CASES.items():
        read = "to_int(s.byte_at(i))"
        direct = re.sub(r"\bc\b", read, test)
        # A conversion of a directly indexed byte has just one wrapper.
        direct = direct.replace(f"to_u8({read})", "s.byte_at(i)")
        effects = " io" if name == "effect" else ""
        code.append(f"""
@inline(never)
fn count_{name}(s: String){effects} -> Int {{
  var total = -5
  for i in s.len() {{
    let c = {read}
    if {test} {{ total += 3 }}
  }}
  total
}}
@inline(never)
fn search_{name}(s: String){effects} -> Int {{
  for i in s.len() {{
    let c = {read}
    if {test} {{ return to_int(i) }}
  }}
  -1
}}
@inline(never)
fn skip_{name}(s: String){effects} -> Int {{
  var i = 0usize
  while i < s.len() && ({direct}) {{ i++ }}
  to_int(i)
}}""")
        calls.append(f'  println("{{count_{name}(s)}} {{search_{name}(s)}} {{skip_{name}(s)}}")')
    code.extend(["fn sample(s: String) io {", *calls, "}", """
fn main() io {
  sample("")
  var ascending = ""
  for k in 0..256 {
    let byte = String.from_byte(to_u8(k))
    ascending = ascending + byte
    var text = ""
    for _ in 33 { text = text + byte }
    sample(text)
  }
  sample(ascending)
  sample("0123456789abcdef0123456789abcdef0")
}
"""])
    return "\n".join(code)


def expected():
    for data in [b"", *(bytes([k]) * 33 for k in range(256)), bytes(range(256)), b"0123456789abcdef" * 2 + b"0"]:
        for name, (_, test) in CASES.items():
            hits = [test(c) for c in data]
            count = 3 * sum(hits) - 5
            first = hits.index(True) if any(hits) else -1
            skip = len(hits) if all(hits) else hits.index(False)
            yield name, data[:4], f"{count} {first} {skip}"


def check_notes(source, exe, output, simd):
    rows = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    notes = [r for r in rows if r.get("pass") == "byte-domain"]
    applied = {r["fn"] for r in notes}
    want = {f"{kind}_{name}" for kind in ("count", "search", "skip") for name in CASES if name not in DECLINED}
    assert applied == (want if simd else set()), (want - applied, applied - want, notes[:1])
    assert len(notes) == len(applied)
    for row in notes:
        kind, name = row["fn"].split("_", 1)
        assert row["status"] == "applied" and row["reason"] == "verified_intervals"
        evidence = row["evidence"]
        assert evidence["helpers"] == HELPERS.get(name, 0), row
        line = source.splitlines()[evidence["line"] - 1].strip()
        assert evidence["consumer"] == kind and line.startswith("while " if kind == "skip" else "if "), row
        intervals = evidence["intervals"]
        assert len(intervals) <= 8 and all(0 <= a <= b < 256 for a, b in intervals), row
        for c in range(256):
            actual = any(lo <= c <= hi for lo, hi in intervals) != evidence["complement"]
            assert actual == CASES[name][1](c), (row, c)
    asm = subprocess.check_output([OBJDUMP, "-d", exe], text=True)
    for fn in sorted(want | {f"{kind}_{name}" for kind in ("count", "search", "skip") for name in DECLINED}):
        match = re.search(rf"^[\da-f]+ <\S*{len(fn)}{fn}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)
        assert match, fn
        body = match[1]
        if fn.startswith("count_"):
            has_simd = "psadbw" in body or ("pmovmskb" in body and "popcnt" in body)
        else:
            has_simd = "pmovmskb" in body
        assert has_simd == (simd and fn in want), (fn, body)
        if simd and fn.endswith("_digit"):
            assert "psubb" in body and "pmaxub" in body, body
        if simd and fn.endswith("_high"):
            assert "pminub" in body and "psubb" not in body, body


EDGE_SOURCE = r'''module byte_domain_edges
use std.core (StringView)
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (addr_of, load_u64, ptr_from_int, store_u8, store_u64, syscall, to_f64, to_i32, to_int, to_u32, to_u64, to_usize)

// --- applied: aliasing, temporaries, conversions, views ---
@inline(never)
fn count_alias(s: ArgView) -> Int {
  let t = s
  var c = 0
  for i in s.size { if t[i] >= 48 && t[i] <= 57 { c++ } }
  c
}
@inline(never)
fn first_alias(s: ArgView) -> Int {
  let t = s
  for i in s.size { if t[i] >= 128 { return i } }
  -1
}
@inline(never)
fn count_var_temp(s: ArgView) -> Int {
  var c = 0
  for i in s.size {
    var b = s[i]
    if b >= 48 && b <= 57 { c++ }
  }
  c
}
@inline(never)
fn count_av_temp(s: ArgView) -> Int {
  var c = 0
  for i in s.size {
    let b = s.byte_at(to_usize(i))
    if b >= 48u8 && b <= 57u8 { c++ }
  }
  c
}
@inline(never)
fn count_conv_result(s: ArgView) -> Int {
  var c = 0
  for i in s.size { if to_u32(s[i]) >= 48u32 && to_u32(s[i]) <= 57u32 { c++ } }
  c
}
@inline(never)
fn str_temp_conv(t: String) -> Int {
  var c = 0
  for i in 0..to_int(t.len()) {
    let b = t.byte_at(to_usize(i))
    if b >= 48u8 && b <= 57u8 { c++ }
  }
  c
}
@inline(never)
fn is_digit(c: Int) -> Bool { c >= 48 && c <= 57 }
@inline(never)
fn count_helper(s: ArgView, n: Int) -> Int {
  var c = 0
  for i in 0..n { if is_digit(s[i]) { c++ } }
  c
}
@inline(never)
fn guarded_digit(c: Int) -> Bool {
  requires c != 49
  c >= 48 && c <= 57
}
@inline(never)
fn count_contract(s: ArgView) -> Int {
  var c = 0
  for i in s.size { if guarded_digit(s[i]) { c++ } }
  c
}
@inline(never)
fn view_count(v: StringView) -> Int {
  var c = 0
  for i in 0..v.size { if v[i] >= 48 && v[i] <= 57 { c++ } }
  c
}
@inline(never)
fn view_count_conv(v: StringView) -> Int {
  var c = 0
  for i in 0usize..v.len() { if v[to_int(i)] >= 48 && v[to_int(i)] <= 57 { c++ } }
  c
}
@inline(never)
fn nested_live(s: ArgView, x: Int) -> Int {
  var a1 = x + 1
  var a2 = x + 2
  var a3 = x + 3
  var a4 = x + 4
  var a5 = x + 5
  var f1 = to_f64(x) * 1.5 + 2.25
  var f2 = to_f64(a3) * 0.5 - 1.0
  var total = 0
  for j in 0..3 {
    var c = 0
    for i in s.size { if s[i] >= 48 && s[i] <= 57 { c++ } }
    var k = 0
    while k < s.size && s[k] >= 48 && s[k] <= 57 { k++ }
    total += c * 100 + k * 10 + j
    if j < s.size { total += s[j] }
    a1 += c
    a2 += k
  }
  if f1 > 0.0 { total += 7 }
  if f2 < 0.0 { total += 11 }
  total + a1 + a2 + a3 + a4 + a5
}
// --- applied: explicit ranges, range-end side effects, immediates ---
@inline(never)
fn count_range(s: ArgView, lo: Int, hi: Int) -> Int {
  var c = 0
  for i in lo..hi { if s[i] >= 48 && s[i] <= 57 { c++ } }
  c
}
@inline(never)
fn first_range(s: ArgView, lo: Int, hi: Int) -> Int {
  for i in lo..hi { if s[i] >= 128 { return i } }
  -1
}
@inline(never)
fn span_from(s: ArgView, start: Int) -> Int {
  var i = start
  while i < s.size && s[i] >= 48 && s[i] <= 57 { i++ }
  i
}
@inline(never)
fn str_count_range(t: String, lo: Int) -> Int {
  var c = 0
  for i in lo..to_int(t.len()) { if t.byte_at(to_usize(i)) >= 48u8 && t.byte_at(to_usize(i)) <= 57u8 { c++ } }
  c
}
@inline(never)
fn first_hi(s: ArgView, hi: Int) -> Int {
  for i in 0..hi { if s[i] >= 128 { return i } }
  -1
}
@inline(never)
fn view_count_range(v: StringView, hi: Int) -> Int {
  var c = 0
  for i in 0..hi { if v[i] >= 48 && v[i] <= 57 { c++ } }
  c
}
@inline(never)
fn count_imm(s: ArgView) -> Int {
  var c = 0
  for i in 0..40 { if s[i] >= 48 && s[i] <= 57 { c++ } }
  c
}
@inline(never)
fn first_imm(s: ArgView) -> Int {
  for i in 0..45 { if s[i] >= 128 { return i } }
  -1
}
fn swap_str(inout s: String, repl: String) -> USize {
  let n = s.len()
  s = repl
  n
}
@inline(never)
fn count_end_swap(orig: String, repl: String) -> Int {
  var s = orig
  var c = 0
  for i in 0usize..swap_str(inout s, repl) { if s.byte_at(i) >= 48u8 && s.byte_at(i) <= 57u8 { c++ } }
  c
}
fn shorten_str(inout s: String) -> USize {
  let n = s.len()
  s = "ZZ"
  n
}
@inline(never)
fn count_end_shorten(orig: String) -> Int {
  var s = orig
  var c = 0
  for i in 0usize..shorten_str(inout s) { if s.byte_at(i) >= 48u8 && s.byte_at(i) <= 57u8 { c++ } }
  c
}
// --- applied: return-from-hit expressions replay on the scalar body ---
@inline(never)
fn first_expr(s: ArgView, x: Int) -> Int {
  for i in s.size { if s[i] >= 128 { return i * 3 + x } }
  -1
}
@inline(never)
fn first_overflow(s: ArgView, x: Int) -> Int {
  for i in s.size { if s[i] >= 128 { return i + x } }
  -1
}
@inline(never)
fn first_div(s: ArgView) -> Int {
  for i in s.size { if s[i] == 58 { return 100 / (i - 16) } }
  -1
}
// --- decline-agnostic: output must match scalar whatever the plan ---
@inline(never)
fn count_opt_get(s: ArgView) -> Int {
  var c = 0
  for i in s.size {
    let b = s.get(to_usize(i)) else { return -99 }
    if b >= 48u8 && b <= 57u8 { c++ }
  }
  c
}
@inline(never)
fn at_opt(s: ArgView, i: Int) -> Option[Int] {
  if i >= 0 && i < s.size { Option.some(s[i]) } else { Option.none }
}
@inline(never)
fn first_opt_fn(s: ArgView) -> Int {
  for i in s.size {
    let b = at_opt(s, i) else { return -7 }
    if b >= 128 { return i }
  }
  -1
}
@inline(never)
fn count_fresh_body(s: ArgView) -> Int {
  var c = 0
  for i in s.size {
    let t = s
    if t[i] >= 48 && t[i] <= 57 { c++ }
  }
  c
}
@inline(never)
fn while_alias_short(s: ArgView) -> Int {
  let t = s.subslice(0usize, 3usize)
  var i = 0
  while i < s.size && t[i] >= 48 && t[i] <= 57 { i++ }
  i
}
@inline(never)
fn while_byte_first(s: ArgView) -> Int {
  var i = 0
  while s[i] >= 48 && s[i] <= 57 && i < s.size { i++ }
  i
}
@inline(never)
fn view_first(v: StringView) -> Int {
  for i in 0..v.size {
    let b = v[i]
    if b >= 128 { return i }
  }
  -1
}
@inline(never)
fn view_span(v: StringView) -> Int {
  var i = 0
  while i < v.size && v[i] >= 48 && v[i] <= 57 { i++ }
  i
}
@inline(never)
fn count_ref_view(ref v: StringView) -> Int {
  var c = 0
  for i in 0..v.size { if v[i] >= 48 && v[i] <= 57 { c++ } }
  c
}
@inline(never)
fn count_inout_view(inout v: StringView) -> Int {
  var c = 0
  for i in 0..v.size { if v[i] >= 48 && v[i] <= 57 { c++ } }
  c
}
@inline(never)
fn count_ref_str(ref t: String) -> Int {
  var c = 0
  for i in 0usize..t.len() { if t.byte_at(i) >= 48u8 && t.byte_at(i) <= 57u8 { c++ } }
  c
}
@inline(never)
fn count_assign_form(s: ArgView) -> Int {
  var c = 0
  for i in s.size { if s[i] >= 48 && s[i] <= 57 { c = c + 1 } }
  c
}
@inline(never)
fn count_charlit(s: ArgView) -> Int {
  var c = 0
  for i in s.size { if s[i] >= to_int('0') && s[i] <= to_int('9') { c++ } }
  c
}
@inline(never)
fn i32_count(t: String) -> Int {
  var c = 0
  let n = to_i32(t.len())
  for i in 0i32..n { if t.byte_at(to_usize(i)) >= 48u8 && t.byte_at(to_usize(i)) <= 57u8 { c++ } }
  c
}
@inline(never)
fn count_u8_index(t: String) -> Int {
  var c = 0
  for i in 0u8..50u8 { if t.byte_at(to_usize(i)) >= 48u8 && t.byte_at(to_usize(i)) <= 57u8 { c++ } }
  c
}
// --- boundary: last byte immediately before an unmapped page ---
fn page_end_view(orig: StringView) unsafe io {
  let page = syscall(9, 0, 12288, 3, 34, -1, 0)
  assert page > 0
  assert syscall(10, page, 4096, 0, 0, 0, 0) == 0
  assert syscall(10, page + 8192, 4096, 0, 0, 0, 0) == 0
  let base = page + 8192 - 96
  let ptr = ptr_from_int(to_usize(base))
  // Fake String header before the payload, as a header+bytes allocation has.
  store_u64(ptr_from_int(to_usize(base - 16)), 0usize, 0xffffffff40000000u64)
  store_u64(ptr_from_int(to_usize(base - 16)), 8usize, 0u64)
  for n in 0..=96 {
    for i in 0usize..96usize { store_u8(ptr, i, 48u8) }
    var v = orig
    store_u64(addr_of(v), 0usize, to_u64(base))
    store_u64(addr_of(v), 8usize, to_u64(96))
    store_u64(addr_of(v), 16usize, to_u64(96 - n))
    store_u64(addr_of(v), 24usize, to_u64(n))
    assert v.size == n
    assert view_count(v) == n
    assert view_count_conv(v) == n
    assert view_span(v) == n
    assert view_first(v) == -1
    if n > 0 {
      store_u8(ptr_from_int(to_usize(base + 96 - n)), to_usize(n - 1), 58u8)
      assert view_count(v) == n - 1
      assert view_span(v) == n - 1
    }
  }
  assert syscall(11, page, 12288, 0, 0, 0, 0) == 0
}
fn page_end_arg(original: ArgView) unsafe io {
  let page = syscall(9, 0, 12288, 3, 34, -1, 0)
  assert page > 0
  assert syscall(10, page, 4096, 0, 0, 0, 0) == 0
  assert syscall(10, page + 8192, 4096, 0, 0, 0, 0) == 0
  let base = page + 8192 - 96
  let ptr = ptr_from_int(to_usize(base))
  for n in 0..=96 {
    for i in 0usize..96usize { store_u8(ptr, i, 48u8) }
    var view = original
    store_u64(addr_of(view), 0usize, to_u64(base + 96 - n))
    store_u64(addr_of(view), 8usize, to_u64(n))
    assert view.size == n
    assert count_alias(view) == n
    assert count_var_temp(view) == n
    assert count_helper(view, n) == n
    assert first_alias(view) == -1
    assert span_from(view, 0) == n
    if n > 0 {
      store_u8(ptr_from_int(to_usize(base + 96 - n)), to_usize(n - 1), 200u8)
      assert count_alias(view) == n - 1
      assert first_alias(view) == n - 1
      assert nested_live(view, 2) > 0
    }
  }
  assert syscall(11, page, 12288, 0, 0, 0, 0) == 0
}
fn parse_i(idx: USize) io -> Int { match arg_view(idx) { .some(v) { v.parse_int().unwrap_or(0) } .none { 0 } } }
fn main() io {
  let mode = parse_i(1usize)
  let a = parse_i(2usize)
  let av = arg_view(3usize) else { return }
  if mode == -1 { let tt = av.to_string(); unsafe { page_end_view(tt.view(0usize, 0usize)) }; println("ok"); return }
  if mode == -2 { unsafe { page_end_arg(av) }; println("ok"); return }
  if mode == 3 {
    let n = av.size
    var repl = ""
    for _ in 0..n { repl = repl + "5" }
    println("{count_end_swap(av.to_string(), repl)}")
    return
  }
  if mode == 30 { println("{first_div(av)}"); return }
  if mode == 31 { println("{first_overflow(av, a)}"); return }
  if mode == 32 { println("{while_byte_first(av)}"); return }
  if mode == 33 { println("{while_alias_short(av)}"); return }
  if mode == 34 { println("{count_end_shorten(av.to_string())}"); return }
  if mode == 35 { println("{count_range(av, 0, av.size + 5)}"); return }
  if mode == 36 { println("{count_range(av, a, av.size)}"); return }
  if mode == 37 { println("{span_from(av, a)}"); return }
  if mode == 38 { println("{str_count_range(av.to_string(), a)}"); return }
  if mode == 39 { println("{first_range(av, a, av.size)}"); return }
  if mode == 42 { println("{first_hi(av, a)}"); return }
  if mode == 43 { let tt = av.to_string(); println("{view_count_range(tt.view(1usize, tt.len()), a)}"); return }
  if mode == 44 {
    let tt = av.to_string()
    var v = tt.view(0usize, 0usize)
    unsafe {
      store_u64(addr_of(v), 0usize, load_u64(addr_of(tt), 0usize))
      store_u64(addr_of(v), 8usize, to_u64(tt.len()))
      store_u64(addr_of(v), 16usize, 0xfffffffffffffffbu64)
      store_u64(addr_of(v), 24usize, to_u64(tt.len()))
    }
    println("{view_count(v)}")
    return
  }
  if mode == 45 { println("{first_imm(av)}"); return }
  if mode == 46 { println("{count_imm(av)}"); return }
  if mode == 47 { println("{count_helper(av, a)}"); return }
  if mode == 48 { println("{count_contract(av)}"); return }
  let t = av.to_string()
  let vshort = if av.len() >= 2usize { t.view(1usize, av.len() - 1usize) } else { t.view(0usize, 0usize) }
  let vtouch = if av.len() >= 1usize { t.view(0usize, av.len()) } else { t.view(0usize, 0usize) }
  println("{count_alias(av)} {first_alias(av)} {count_var_temp(av)} {count_av_temp(av)} {count_conv_result(av)} {str_temp_conv(t)}")
  println("{view_count(vshort)} {view_count_conv(vshort)} {view_first(vshort)} {view_span(vshort)} {view_count(vtouch)} {count_ref_str(t)}")
  var vmut = vtouch
  println("{count_ref_view(vtouch)} {count_inout_view(inout vmut)} {count_fresh_body(av)} {count_opt_get(av)} {first_opt_fn(av)}")
  var u8c = 0
  if t.len() >= 50usize { u8c = count_u8_index(t) }
  println("{count_assign_form(av)} {count_charlit(av)} {i32_count(t)} {u8c} {nested_live(av, a)} {first_expr(av, a)}")
  println("{count_range(av, 0, av.size)} {first_range(av, 0, av.size)} {span_from(av, 0)} {str_count_range(t, 0)}")
}
'''

# Edge regressions beyond the truth tables above. The domain plans in
# EDGE_APPLIED must be taken (notes + emitted SIMD below); the remaining
# shapes are only checked for scalar-identical output and traps, so a
# future matcher may legitimately start applying the domain to them.
# Trap order is the point: a guard may skip vector blocks, but it must
# never skip, reorder or pre-empt the scalar trap, hit replay or bounds
# read that the unoptimized program would perform.
BUILD_MODES = (("--release", "--strip"), ("--release", "--strip", "--no-simd"), ("-g",), ("--no-opt",))
EDGE_APPLIED = (
    "count_alias", "first_alias", "count_var_temp", "count_av_temp", "count_conv_result",
    "str_temp_conv", "view_count", "view_count_conv", "count_range", "first_range",
    "span_from", "str_count_range", "first_hi", "view_count_range", "count_imm",
    "first_imm", "count_end_swap", "count_end_shorten", "first_expr", "first_overflow",
    "nested_live", "count_helper",
)
EDGE_ASM = {
    "count_alias": "psadbw", "view_count": "psadbw", "count_range": "psadbw",
    "nested_live": "psadbw", "first_alias": "pmovmskb", "first_range": "pmovmskb",
    "span_from": "pmovmskb",
    "count_helper": "psadbw",
}
IMAX = 2**63 - 1
EDGE_BATTERY = (
    b"", b"x", b"0" * 15, b"0" * 16, b"0" * 17, b"0123abc\x80\xff9" * 4,
    b"9" * 32 + b"\x01" + b"9" * 16, b"x" * 16 + b"\x80" + b"x" * 32,
    b"5" * 64, b"ab12 _\t\x7f\x80" * 6,
)
# (mode, arg, argv bytes) -> exact stdout. Hits that return before an
# over-long bound, empty ranges at the end, and lane-0 checks with no
# overflow are the non-trapping side of the trap-order cases below.
EDGE_OK = (
    ((3, 0, b"a" * 40), b"40\n"), ((3, 0, b""), b"0\n"),
    ((30, 0, b"0" * 15 + b":" + b"0" * 40), b"-100\n"),
    ((30, 0, b":" + b"0" * 40), b"-6\n"), ((30, 0, b"0" * 50), b"-1\n"),
    ((31, IMAX, bytes([200]) + b"0" * 40), f"{IMAX}\n".encode()),
    ((31, IMAX, b"0" * 50), b"-1\n"),
    ((31, 5, b"0" * 20 + bytes([200]) + b"0" * 40), b"25\n"),
    ((32, 0, b"123a"), b"3\n"), ((33, 0, b"12a456"), b"2\n"),
    ((34, 0, b"ab"), b"0\n"), ((34, 0, b"5a"), b"0\n"),
    ((36, 5, b"0" * 40), b"35\n"), ((36, 40, b"0" * 40), b"0\n"),
    ((37, 5, b"0123456789abc"), b"10\n"),
    ((39, 5, b"0" * 40 + bytes([200])), b"40\n"),
    ((42, 45, b"0" * 20 + bytes([200]) + b"0" * 19), b"20\n"),
    ((42, 0, b"0" * 40), b"-1\n"), ((43, 10, b"0" * 42), b"10\n"),
    ((45, 0, b"0" * 20 + bytes([200]) + b"0" * 30), b"20\n"),
    ((46, 0, b"0" * 44), b"40\n"),
    ((47, 33, b"0" * 33), b"33\n"), ((48, 0, b"0" * 33), b"33\n"),
    ((-1, 0, b"x"), b"ok\n"), ((-2, 0, b"x"), b"ok\n"),
)
_ARG = ("byte_at", None)
_IDX_ARG = ("index", None)
# (mode, arg, argv bytes), panic message, frames before main. A None site
# is a stdlib frame (any location); a site needle is located inside the
# named function so identical loop lines in different functions stay apart.
EDGE_TRAPS = (
    ((47, 65, b"0" * 33), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("count_helper", "if is_digit(s[i])")]),
    ((48, 0, b"0" * 16 + b"1" + b"0" * 16), "precondition violated [E2008] blame=caller",
     [("guarded_digit", "requires c != 49"), ("count_contract", "if guarded_digit(s[i])")]),
    ((30, 0, b"0" * 16 + b":" + b"0" * 40), "division by zero",
     [("first_div", "return 100 / (i - 16)")]),
    ((31, IMAX, b"0" * 16 + bytes([200]) + b"0" * 40), "integer overflow",
     [("first_overflow", "return i + x")]),
    ((31, IMAX, b"0" * 20 + bytes([200]) + b"0" * 40), "integer overflow",
     [("first_overflow", "return i + x")]),
    ((32, 0, b"12345"), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("while_byte_first", "while s[i] >= 48 && s[i] <= 57 && i < s.size")]),
    ((32, 0, b""), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("while_byte_first", "while s[i] >= 48 && s[i] <= 57 && i < s.size")]),
    ((33, 0, b"1234567890" * 2), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("while_alias_short", "while i < s.size && t[i] >=")]),
    ((34, 0, b"0" * 40), "String.byte_at out of bounds",
     [_ARG, ("count_end_shorten", "s.byte_at(i) >= 48u8")]),
    ((35, 0, b"0" * 30), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("count_range", "for i in lo..hi { if s[i] >=")]),
    ((36, -1, b"0" * 40), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("count_range", "for i in lo..hi { if s[i] >=")]),
    ((37, -1, b"0" * 40), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("span_from", "while i < s.size && s[i] >=")]),
    ((38, -1, b"0" * 40), "String.byte_at out of bounds",
     [_ARG, ("str_count_range", "for i in lo..to_int(t.len())")]),
    ((39, -1, b"0" * 40), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("first_range", "for i in lo..hi { if s[i] >= 128")]),
    ((42, 45, b"0" * 40), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("first_hi", "for i in 0..hi { if s[i] >= 128")]),
    ((43, 45, b"0" * 42), "StringView index out of bounds",
     [_IDX_ARG, ("view_count_range", "for i in 0..hi { if v[i] >=")]),
    ((44, 0, b"0" * 40), "String.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("view_count", "for i in 0..v.size { if v[i] >=")]),
    ((45, 0, b"0" * 44), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("first_imm", "for i in 0..45")]),
    ((46, 0, b"0" * 39), "ArgView.byte_at out of bounds",
     [_ARG, _IDX_ARG, ("count_imm", "for i in 0..40")]),
)


def edge_line(fn, needle):
    lines = EDGE_SOURCE.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"fn {fn}("))
    stop = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("fn ")), len(lines))
    hits = [i + 1 for i in range(start, stop) if needle in lines[i]]
    assert len(hits) == 1, (fn, needle, hits)
    return hits[0]


def run_edge(exe, mode, a, data):
    return subprocess.run([str(exe).encode(), str(mode).encode(), str(a).encode(), data],
                          capture_output=True, timeout=30)


def digits(data):
    return sum(48 <= b <= 57 for b in data)


def span_digits(data):
    n = 0
    while n < len(data) and 48 <= data[n] <= 57:
        n += 1
    return n


def first_high(data):
    return next((i for i, b in enumerate(data) if b >= 128), -1)


def nested_live_expected(data, x):
    # Five Int and two F64 values stay live across the inner domain count
    # and while-scan; both F64 branch outcomes are exercised via x.
    live = [x + 1, x + 2, x + 3, x + 4, x + 5]
    total = 0
    for j in range(3):
        total += digits(data) * 100 + span_digits(data) * 10 + j
        if j < len(data):
            total += data[j]
        live[0] += digits(data)
        live[1] += span_digits(data)
    if x * 1.5 + 2.25 > 0:
        total += 7
    if (x + 3) * 0.5 - 1.0 < 0:
        total += 11
    return total + sum(live)


def edge_expected(data, a):
    vshort = data[1:-1] if len(data) >= 2 else b""
    u8c = digits(data[:50]) if len(data) >= 50 else 0
    high = first_high(data)
    hit = high * 3 + a if high >= 0 else -1
    return "\n".join((
        f"{digits(data)} {high} {digits(data)} {digits(data)} {digits(data)} {digits(data)}",
        f"{digits(vshort)} {digits(vshort)} {first_high(vshort)} {span_digits(vshort)} {digits(data)} {digits(data)}",
        f"{digits(data)} {digits(data)} {digits(data)} {digits(data)} {high}",
        f"{digits(data)} {digits(data)} {digits(data)} {u8c} {nested_live_expected(data, a)} {hit}",
        f"{digits(data)} {high} {span_digits(data)} {digits(data)}",
    )) + "\n"


def check_edge_notes(exe, output, simd):
    rows = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    notes = [r for r in rows if r.get("pass") == "byte-domain"]
    want = Counter({name: 1 for name in EDGE_APPLIED})
    want["nested_live"] = 2
    assert Counter(r["fn"] for r in notes) == (want if simd else Counter()), notes
    for row in notes:
        assert row["status"] == "applied" and row["reason"] == "verified_intervals", row
        evidence = row["evidence"]
        assert evidence["consumer"] in ("count", "search", "skip"), row
        assert len(evidence["intervals"]) <= 8, row
        assert all(0 <= lo <= hi < 256 for lo, hi in evidence["intervals"]), row
    asm = subprocess.check_output([OBJDUMP, "-d", exe], text=True)
    for fn, op in EDGE_ASM.items():
        match = re.search(rf"^[\da-f]+ <\S*{len(fn)}{fn}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)
        assert match, fn
        if op == "psadbw":
            has_op = "psadbw" in match[1] or ("pmovmskb" in match[1] and "popcnt" in match[1])
        else:
            has_op = op in match[1]
        assert has_op == simd, (fn, op, match[1])


def assert_edge_trap(exe, src, mode, a, data, msg, frames):
    # The main frame is the call inside this mode's dispatch block (on the
    # dispatch line itself, except for mode 44's multi-line block).
    dispatch = edge_line("main", f"if mode == {mode} {{") - 1
    src_lines = EDGE_SOURCE.splitlines()
    caller = frames[-1][0]
    main_line = next(i + 1 for i in range(dispatch, dispatch + 16) if f"{caller}(" in src_lines[i])
    frames = [*frames, ("main", main_line)]
    p = run_edge(exe, mode, a, data)
    assert p.returncode == 101 and p.stdout == b"", p
    lines = p.stderr.decode().splitlines()
    assert len(lines) == 1 + len(frames), lines
    for n, (name, site) in enumerate(frames):
        if isinstance(site, int):
            loc = re.escape(f"{src}:{site}")
        elif site:
            loc = re.escape(f"{src}:{edge_line(name, site)}")
        else:
            loc = r"[^\s()]+:\d+"
        if n == 0:
            assert re.fullmatch(rf"panic: {re.escape(msg)} at ({loc}) in {re.escape(name)}", lines[0]), lines[0]
        else:
            assert re.fullmatch(rf"  #{n} {re.escape(name)} \(({loc})\)", lines[1 + n]), lines[1 + n]


def check_edges(exe, src):
    for data in EDGE_BATTERY:
        for a in (3, -10):
            p = run_edge(exe, 0, a, data)
            assert (p.returncode, p.stdout, p.stderr) == (0, edge_expected(data, a).encode(), b""), (a, data, p)
    for (mode, a, data), want in EDGE_OK:
        p = run_edge(exe, mode, a, data)
        assert (p.returncode, p.stdout, p.stderr) == (0, want, b""), (mode, a, p)
    for (mode, a, data), msg, frames in EDGE_TRAPS:
        assert_edge_trap(exe, src, mode, a, data, msg, frames)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    cc = ap.parse_args().compiler.resolve()
    if platform.machine() != "x86_64" or platform.system() != "Linux":
        print("Byte domain tests require x86-64 Linux")
        return
    source = generate()
    with tempfile.TemporaryDirectory(prefix="sweat-byte-domain-") as td:
        src, exe = Path(td) / "domains.swt", Path(td) / "app"
        src.write_text(source)
        for flags in BUILD_MODES:
            result = subprocess.run([cc, "build", src, "--no-cache", *flags, "--verify-codegen", "--opt-notes",
                                     "--json", "-o", exe], capture_output=True, text=True, timeout=60)
            assert result.returncode == 0, (result.stdout, result.stderr[-1500:])
            check_notes(source, exe, result.stderr, flags == ("--release", "--strip"))
            output = subprocess.run([exe], capture_output=True, text=True, timeout=30)
            assert output.returncode == 0 and not output.stderr, (flags, output.stderr)
            for (name, data, want), got in zip(expected(), output.stdout.splitlines(), strict=True):
                assert got == want, (flags, name, data, want, got)
        edge_src, edge_exe = Path(td) / "edge.swt", Path(td) / "edge-app"
        edge_src.write_text(EDGE_SOURCE)
        for flags in BUILD_MODES:
            result = subprocess.run([cc, "build", edge_src, "--no-cache", *flags, "--verify-codegen", "--opt-notes",
                                     "--json", "-o", edge_exe], capture_output=True, text=True, timeout=60)
            assert result.returncode == 0, (result.stdout, result.stderr[-1500:])
            check_edge_notes(edge_exe, result.stderr, flags == ("--release", "--strip"))
            check_edges(edge_exe, edge_src)
    print(f"Byte predicate truth tables, interval evidence and codegen passed: {len(CASES)} predicates × 3 consumers × 4 modes, plus edge/trap/live-register/page-end regressions")


if __name__ == "__main__":
    main()
