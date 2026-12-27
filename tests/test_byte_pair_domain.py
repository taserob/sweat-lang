#!/usr/bin/env python3
"""Exhaustive tests for 2-byte adjacent domain SIMD reductions and nested byte counts.

Covers Pattern A (D_prev(s[i-1]) && D_cur(s[i]) and commuted/multi-conjunct forms),
Pattern B (D_cur(s[i]) && (i == 0 || D_prev(s[i-1])) and commuted/chained forms),
all 4 complement combinations, multi-interval and 4-pivot spill domains, helpers,
String/StringView/ArgView receivers, nested inversions (q55/q32), page guards,
live XMM8..15 preservation, near-Int.max/USize.max traps, --no-simd parity,
--verify-codegen, --opt-notes JSON, and AArch64 QEMU execution.
"""
import argparse
import json
import platform
import random
import re
import subprocess
import tempfile
from pathlib import Path

from test_backends import QEMU
from test_native_layout import OBJDUMP, ROOT, build, line_of, run, write_source

SOURCE = r'''module byte_pair_domain
use std.core (StringView)
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (addr_of, ptr_from_int, store_u8, store_u64, syscall, to_f64, to_int, to_u8, to_u64, to_usize)

@inline(never)
fn is_lower(b: Int) -> Bool { b >= 97 && b <= 122 }
@inline(never)
fn is_upper(b: Int) -> Bool { b >= 65 && b <= 90 }

// --- Pattern A: D_prev(s[i-1]) && D_cur(s[i]) ---
@inline(never)
fn capitals(s: ArgView, lo: Int, hi: Int, init: Int) -> Int {
  var c = init
  for i in lo..hi {
    if s[i - 1] >= 97 && s[i] <= 90 { c += 1 }
  }
  c
}

@inline(never)
fn capitals_commuted(s: ArgView, lo: Int, hi: Int) -> Int {
  var c = 0
  for i in lo..hi {
    if s[i] <= 90 && s[i - 1] >= 97 { c += 1 }
  }
  c
}

@inline(never)
fn crlf_count(s: ArgView) -> Int {
  var c = 0
  for i in 1..s.size {
    if s[i - 1] == 13 && s[i] == 10 { c += 1 }
  }
  c
}

// All 4 complement combinations:
// c0=false, c3=false: s[i-1] == 92 && s[i] == 110  (\n escape)
@inline(never)
fn comp_ff(s: ArgView) -> Int {
  var c = 0
  for i in 1..s.size { if s[i - 1] == 92 && s[i] == 110 { c += 1 } }
  c
}
// c0=true, c3=false: s[i-1] == 92 && s[i] != 92
@inline(never)
fn comp_tf(s: ArgView) -> Int {
  var c = 0
  for i in 1..s.size { if s[i - 1] == 92 && s[i] != 92 { c += 1 } }
  c
}
// c0=false, c3=true: s[i-1] != 92 && s[i] == 10
@inline(never)
fn comp_ft(s: ArgView) -> Int {
  var c = 0
  for i in 1..s.size { if s[i - 1] != 92 && s[i] == 10 { c += 1 } }
  c
}
// c0=true, c3=true: s[i-1] != 32 && s[i] != 32
@inline(never)
fn comp_tt(s: ArgView) -> Int {
  var c = 0
  for i in 1..s.size { if s[i - 1] != 32 && s[i] != 32 { c += 1 } }
  c
}

// Unparenthesized 4-conjunct camelCase (3 distinct pivots: 65, 25, 97)
@inline(never)
fn camel_case(s: ArgView) -> Int {
  var c = 0
  for i in 1..s.size {
    if s[i - 1] >= 97 && s[i - 1] <= 122 && s[i] >= 65 && s[i] <= 90 { c += 1 }
  }
  c
}

// 4 distinct pivots (65, 25, 48, 9) forcing XMM1 scratch + re-zero
@inline(never)
fn digit_to_upper(s: ArgView) -> Int {
  var c = 0
  for i in 1..s.size {
    if s[i - 1] >= 48 && s[i - 1] <= 57 && s[i] >= 65 && s[i] <= 90 { c += 1 }
  }
  c
}

// Multi-interval on both D_prev and D_cur
@inline(never)
fn multi_pair(s: ArgView) -> Int {
  var c = 0
  for i in 1..s.size {
    if (s[i - 1] == 9 || s[i - 1] == 10 || s[i - 1] == 32) &&
       (s[i] >= 65 && s[i] <= 90 || s[i] >= 97 && s[i] <= 122) { c += 1 }
  }
  c
}

// Helper calls + temp binding + step
@inline(never)
fn helper_pair(s: ArgView) -> Int {
  var c = 0
  for i in 1..s.size {
    if is_lower(s[i - 1]) && is_upper(s[i]) { c += 3 }
  }
  c
}

@inline(never)
fn temp_pair(s: ArgView) -> Int {
  var c = 0
  for i in 1..s.size {
    let b = s[i]
    if s[i - 1] >= 97 && b <= 90 { c += 1 }
  }
  c
}

// --- Pattern B: D_cur(s[i]) && (i == 0 || D_prev(s[i-1])) ---
@inline(never)
fn words_ascii(s: ArgView, lo: Int, hi: Int, init: Int) -> Int {
  var c = init
  for i in lo..hi {
    if s[i] != 32 && (i == 0 || s[i - 1] == 32) { c += 1 }
  }
  c
}

@inline(never)
fn words_commuted(s: ArgView, lo: Int, hi: Int) -> Int {
  var c = 0
  for i in lo..hi {
    if (0 == i || s[i - 1] == 32) && s[i] != 32 { c += 1 }
  }
  c
}

@inline(never)
fn words_multi_delim(s: ArgView) -> Int {
  var c = 0
  for i in 0..s.size {
    if s[i] != 32 && s[i] != 9 && s[i] != 10 &&
       (i == 0 || s[i - 1] == 32 || s[i - 1] == 9 || s[i - 1] == 10) { c += 1 }
  }
  c
}

// Pattern B with D_cur.complement == false and step == 3
@inline(never)
fn cap_word_starts(s: ArgView, init: Int) -> Int {
  var c = init
  for i in 0..s.size {
    if s[i] >= 65 && s[i] <= 90 && (i == 0 || s[i - 1] == 32) { c += 3 }
  }
  c
}

// Pattern B with D_prev.complement == true (c0=false, c3=true)
@inline(never)
fn run_starts_A(s: ArgView) -> Int {
  var c = 0
  for i in 0..s.size {
    if s[i] == 65 && (i == 0 || s[i - 1] != 65) { c += 1 }
  }
  c
}

// String (USize index, Int+to_usize) and StringView receivers
@inline(never)
fn str_words_usize(s: String, lo: USize, hi: USize, init: USize) -> USize {
  var c = init
  for i in lo..hi {
    if s.byte_at(i) != 32u8 && (i == 0usize || s.byte_at(i - 1usize) == 32u8) { c += 1usize }
  }
  c
}

@inline(never)
fn str_caps_conv(s: String) -> Int {
  var c = 0
  for i in 1..to_int(s.len()) {
    if s.byte_at(to_usize(i) - 1usize) >= 97u8 && s.byte_at(to_usize(i)) <= 90u8 { c += 1 }
  }
  c
}

@inline(never)
fn view_words(v: StringView) -> Int {
  var c = 0
  for i in 0..v.size {
    if v[i] != 32 && (i == 0 || v[i - 1] == 32) { c += 1 }
  }
  c
}

@inline(never)
fn view_caps_usize(v: StringView) -> Int {
  var c = 0
  for i in 1usize..v.len() {
    if v[to_int(i - 1usize)] >= 97 && v[to_int(i)] <= 90 { c += 1 }
  }
  c
}

// Live XMM8..15 preservation across 2-domain SIMD
@inline(never)
fn live_floats(s: ArgView, x: Int) -> Int {
  let f1 = to_f64(x) * 1.25 + 3.5
  let f2 = to_f64(x) * 0.5 - 2.0
  let f3 = f1 + f2
  let f4 = f1 - f2
  var c = 0
  for i in 0..s.size {
    if s[i] != 32 && (i == 0 || s[i - 1] == 32) { c += 1 }
  }
  for i in 1..s.size {
    if s[i - 1] >= 48 && s[i - 1] <= 57 && s[i] >= 65 && s[i] <= 90 { c += 10 }
  }
  if f1 + f2 + f3 + f4 > 0.0 { c += 7 }
  c
}

// Nested byte count (q55 / q32 shapes)
@inline(never)
fn inversions(s: ArgView) -> Int {
  var c = 0
  for i in 0..s.size {
    for j in i + 1..s.size {
      if s[i] > s[j] { c += 1 }
    }
  }
  c
}

@inline(never)
fn inversions_rev(s: ArgView) -> Int {
  var c = 0
  for i in 0..s.size {
    for j in 0..i {
      if s[j] < s[i] { c += 1 }
    }
  }
  c
}

// --- Declined / trap cases (MUST NOT vectorize) ---
@inline(never)
fn unguarded_words(s: ArgView) -> Int {
  var c = 0
  for i in 0..s.size {
    if s[i] != 32 && (s[i - 1] == 32 || i == 0) { c += 1 }
  }
  c
}

@inline(never)
fn mixed_receivers(s: ArgView, other: ArgView) -> Int {
  var c = 0
  for i in 1..s.size {
    if s[i - 1] >= 97 && other[i] <= 90 { c += 1 }
  }
  c
}

fn oracle_all(s: ArgView, lo: Int, hi: Int) io {
  let text = s.to_string()
  let vstart = if s.len() >= 3usize { 1usize } else { 0usize }
  let vend = if s.len() >= 3usize { s.len() - 1usize } else { s.len() }
  let sv = text.view(vstart, vend)
  let r1 = capitals(s, lo, hi, 0)
  let r2 = capitals_commuted(s, lo, hi)
  let r3 = crlf_count(s)
  let r4 = comp_ff(s)
  let r5 = comp_tf(s)
  let r6 = comp_ft(s)
  let r7 = comp_tt(s)
  let r8 = camel_case(s)
  let r9 = digit_to_upper(s)
  let r10 = multi_pair(s)
  let r11 = helper_pair(s)
  let r12 = temp_pair(s)
  println("{r1} {r2} {r3} {r4} {r5} {r6} {r7} {r8} {r9} {r10} {r11} {r12}")
  let w1 = words_ascii(s, lo, hi, 0)
  let w2 = words_commuted(s, lo, hi)
  let w3 = words_multi_delim(s)
  let w4 = cap_word_starts(s, 0)
  let w5 = run_starts_A(s)
  let w6 = str_words_usize(text, to_usize(if lo < 0 { 0 } else { lo }), to_usize(if hi < 0 { 0 } else { hi }), 0usize)
  let w7 = str_caps_conv(text)
  let w8 = view_words(sv)
  let w9 = view_caps_usize(sv)
  let w10 = live_floats(s, 5)
  let w11 = inversions(s)
  let w12 = inversions_rev(s)
  println("{w1} {w2} {w3} {w4} {w5} {w6} {w7} {w8} {w9} {w10} {w11} {w12}")
}

// Guard-page test: place buffers flush against PROT_NONE pages on BOTH sides
// for every length 0..=65 and verify zero out-of-bounds vector loads.
fn page_guards(original: ArgView) unsafe io {
  let page = syscall(9, 0, 12288, 3, 34, -1, 0)
  assert page > 0
  assert syscall(10, page, 4096, 0, 0, 0, 0) == 0
  assert syscall(10, page + 8192, 4096, 0, 0, 0, 0) == 0
  let base = page + 4096
  let ptr = ptr_from_int(to_usize(base))
  for i in 0usize..4096usize {
    let b: U8 = if i % 4usize == 0usize { 32u8 }
      else if i % 4usize == 1usize { 97u8 }
      else if i % 4usize == 2usize { 65u8 }
      else { to_u8(i % 256usize) }
    store_u8(ptr, i, b)
  }
  for n in 0..=65 {
    // Trailing guard: ends flush with page + 8192 (PROT_NONE)
    var tail_v = original
    store_u64(addr_of(tail_v), 0usize, to_u64(base + 4096 - n))
    store_u64(addr_of(tail_v), 8usize, to_u64(n))
    let tw = words_ascii(tail_v, 0, n, 0)
    let tc = capitals(tail_v, 1, n, 0)
    let tm = words_multi_delim(tail_v)
    let td = digit_to_upper(tail_v)
    let tr = run_starts_A(tail_v)
    assert tw >= 0 && tc >= 0 && tm >= 0 && td >= 0 && tr >= 0
    if n >= 1 { assert words_ascii(tail_v, 1, n, 0) <= tw }
    // Leading guard: starts flush with page + 4096 (right after PROT_NONE)
    var head_v = original
    store_u64(addr_of(head_v), 0usize, to_u64(base))
    store_u64(addr_of(head_v), 8usize, to_u64(n))
    let hw = words_ascii(head_v, 0, n, 0)
    let hc = capitals(head_v, 1, n, 0)
    let hm = words_multi_delim(head_v)
    let hd = digit_to_upper(head_v)
    let hr = run_starts_A(head_v)
    assert hw >= 0 && hc >= 0 && hm >= 0 && hd >= 0 && hr >= 0
    if n >= 1 { assert words_ascii(head_v, 1, n, 0) <= hw }
  }
  // Full 0..255 binary test (including embedded NULs 0x00 and 0xFF)
  for k in 0usize..256usize { store_u8(ptr, k, to_u8(k)) }
  for k in 0usize..256usize { store_u8(ptr, 256usize + k, to_u8(255usize - k)) }
  var bin_v = original
  store_u64(addr_of(bin_v), 0usize, to_u64(base))
  store_u64(addr_of(bin_v), 8usize, 512u64)
  // In [0..255, 255..0]:
  // words_ascii: byte 0 is 0 (!=32, i==0 -> +1), byte 33 (prev=32, cur=33 -> +1),
  // byte 256+224=480 (prev=32 at 479, cur=31 -> +1) => total 3!
  assert words_ascii(bin_v, 0, 512, 0) == 3
  assert words_commuted(bin_v, 0, 512) == 3
  assert words_ascii(bin_v, 1, 512, 0) == 2
  // capitals: s[i-1] >= 97 && s[i] <= 90 -> only at transition 97->96? No, 96 > 90!
  // In ascending 0..255, s[i] = s[i-1]+1 so never >=97 and <=90.
  // In descending 255..0, s[i-1]=97 -> s[i]=96 (no), s[i-1]=91 -> s[i]=90 (no). Total = 0!
  assert capitals(bin_v, 1, 512, 0) == 0
  // comp_tt: s[i-1] != 32 && s[i] != 32 -> 511 pairs minus 4 pairs touching the two 32s = 507
  assert comp_tt(bin_v) == 507
  // Large 4096-byte buffer
  var big_v = original
  for i in 0usize..4096usize {
    store_u8(ptr, i, if i % 5usize == 0usize { 32u8 } else if i % 5usize == 1usize { 97u8 } else { 65u8 })
  }
  store_u64(addr_of(big_v), 0usize, to_u64(base))
  store_u64(addr_of(big_v), 8usize, 4096u64)
  // Spaces at 0, 5, 10, ..., 4095 (820 spaces); each followed by non-space except 4095 => 819 words
  assert words_ascii(big_v, 0, 4096, 0) == 819
  assert words_commuted(big_v, 0, 4096) == 819
  // 97 at i%5==1 followed by 65 at i%5==2: i=2,7,...,4092 => 819 transitions
  assert capitals(big_v, 1, 4096, 0) == 819
  assert camel_case(big_v) == 819
  assert helper_pair(big_v) == 819 * 3
  assert temp_pair(big_v) == 819
  assert syscall(11, page, 12288, 0, 0, 0, 0) == 0
}

fn main() io {
  let mode_v = arg_view(1usize) else { return }
  let mode = mode_v.parse_int().unwrap_or(0)
  let s = arg_view(2usize) else { return }
  if mode == 0 {
    let lo = arg_view(3usize).unwrap().parse_int().unwrap_or(0)
    let hi = arg_view(4usize).unwrap().parse_int().unwrap_or(s.size)
    oracle_all(s, lo, hi)
    return
  }
  if mode == 1 {
    unsafe { page_guards(s) }
    println("page_ok")
    return
  }
  if mode == 2 { println("{capitals(s, 0, s.size, 0)}"); return }
  if mode == 3 { println("{capitals_commuted(s, 0, s.size)}"); return }
  if mode == 4 { println("{capitals(s, -1, s.size, 0)}"); return }
  if mode == 5 { println("{capitals(s, 1, s.size + 1, 0)}"); return }
  if mode == 6 { println("{words_ascii(s, -1, s.size, 0)}"); return }
  if mode == 7 { println("{words_ascii(s, 0, s.size + 1, 0)}"); return }
  if mode == 8 { println("{unguarded_words(s)}"); return }
  if mode == 9 { println("{mixed_receivers(s, s.subslice(0usize, 3usize))}"); return }
  if mode == 10 {
    let room = arg_view(3usize).unwrap().parse_int().unwrap_or(0)
    println("{words_ascii(s, 0, s.size, Int.max - room)}")
    return
  }
  if mode == 11 {
    let room = arg_view(3usize).unwrap().parse_int().unwrap_or(0)
    println("{capitals(s, 1, s.size, Int.max - room)}")
    return
  }
  if mode == 12 {
    let room = arg_view(3usize).unwrap().parse_int().unwrap_or(0)
    println("{cap_word_starts(s, Int.max - room)}")
    return
  }
  if mode == 13 {
    let room = arg_view(3usize).unwrap().parse_int().unwrap_or(0)
    let text = s.to_string()
    println("{str_words_usize(text, 0usize, text.len(), USize.max - to_usize(room))}")
    return
  }
  if mode == 14 {
    // Empty / reversed / out-of-range lo >= hi must never trap
    let a = capitals(s, 5, 2, 11)
    let b = words_ascii(s, 5, 2, 13)
    let c = capitals(s, -5, -5, 17)
    let d = words_ascii(s, -5, -5, 19)
    let e = capitals(s, s.size + 10, s.size + 5, 23)
    let f = words_ascii(s, s.size + 10, s.size + 5, 29)
    println("{a} {b} {c} {d} {e} {f}")
    return
  }
  if mode == 15 {
    // Direct Pattern B with lo=0 across arbitrary inputs
    let text = s.to_string()
    let a = words_ascii(s, 0, s.size, 0)
    let b = words_commuted(s, 0, s.size)
    let c = str_words_usize(text, 0usize, text.len(), 0usize)
    let d = words_multi_delim(s)
    let e = cap_word_starts(s, 0)
    let f = run_starts_A(s)
    println("{a} {b} {c} {d} {e} {f}")
    return
  }
  if mode == 16 {
    // Portable 0..255 + 4096-byte buffer test (runs on both x86-64 and AArch64)
    var asc = ""
    for k in 0..256 { asc = asc + String.from_byte(to_u8(k)) }
    for k in 0..256 { asc = asc + String.from_byte(to_u8(255 - k)) }
    let w_asc = str_words_usize(asc, 0usize, asc.len(), 0usize)
    let c_asc = str_caps_conv(asc)
    let v_asc = asc.view(0usize, asc.len())
    assert w_asc == 3usize
    assert c_asc == 0
    assert view_words(v_asc) == 3
    assert view_caps_usize(v_asc) == 0
    var big = ""
    let chunk = " aAAA aAAA aAAA aAAA"
    for _ in 0..204 { big = big + chunk }
    big = big + " aAAA aAAA aAAA "
    assert big.len() == 4096usize
    // chunk (20 bytes) has 4 spaces each followed by 'a' (4 words, 4 a->A);
    // 204 chunks => 816 words, 816 a->A; tail " aAAA aAAA aAAA " (16B) => 3 words, 3 a->A
    assert str_words_usize(big, 0usize, big.len(), 0usize) == 819usize
    assert str_caps_conv(big) == 819
    assert view_words(big.view(0usize, big.len())) == 819
    assert view_caps_usize(big.view(0usize, big.len())) == 819
    println("portable_ok")
    return
  }
}
'''

VECTORIZED_FNS = (
    "capitals", "capitals_commuted", "crlf_count",
    "comp_ff", "comp_tf", "comp_ft", "comp_tt",
    "camel_case", "digit_to_upper", "multi_pair",
    "helper_pair", "temp_pair",
    "words_ascii", "words_commuted", "words_multi_delim",
    "cap_word_starts", "run_starts_A",
    "str_words_usize", "str_caps_conv", "view_words", "view_caps_usize",
    "live_floats", "inversions", "inversions_rev",
)
DECLINED_FNS = ("unguarded_words", "mixed_receivers")


def oracle(data: bytes, lo: int, hi: int):
    n = len(data)
    r_lo = max(0, lo)
    r_hi = min(n, hi)
    sv = data[1:-1] if n >= 3 else data

    def cnt_a(pred, d=data, start=1, end=None):
        end = len(d) if end is None else end
        return sum(1 for i in range(start, end) if pred(d[i - 1], d[i]))

    def cnt_b(pred_cur, pred_prev, d=data, start=0, end=None):
        end = len(d) if end is None else end
        return sum(1 for i in range(start, end) if pred_cur(d[i]) and (i == 0 or pred_prev(d[i - 1])))

    row1 = (
        cnt_a(lambda p, c: p >= 97 and c <= 90, data, lo, hi) if lo < hi else 0,
        cnt_a(lambda p, c: p >= 97 and c <= 90, data, lo, hi) if lo < hi else 0,
        cnt_a(lambda p, c: p == 13 and c == 10),
        cnt_a(lambda p, c: p == 92 and c == 110),
        cnt_a(lambda p, c: p == 92 and c != 92),
        cnt_a(lambda p, c: p != 92 and c == 10),
        cnt_a(lambda p, c: p != 32 and c != 32),
        cnt_a(lambda p, c: 97 <= p <= 122 and 65 <= c <= 90),
        cnt_a(lambda p, c: 48 <= p <= 57 and 65 <= c <= 90),
        cnt_a(lambda p, c: p in (9, 10, 32) and (65 <= c <= 90 or 97 <= c <= 122)),
        3 * cnt_a(lambda p, c: 97 <= p <= 122 and 65 <= c <= 90),
        cnt_a(lambda p, c: p >= 97 and c <= 90),
    )
    inv = sum(1 for i in range(n) for j in range(i + 1, n) if data[i] > data[j])
    inv_rev = sum(1 for i in range(n) for j in range(i) if data[j] < data[i])
    lf = (cnt_b(lambda c: c != 32, lambda p: p == 32)
          + 10 * cnt_a(lambda p, c: 48 <= p <= 57 and 65 <= c <= 90) + 7)
    row2 = (
        cnt_b(lambda c: c != 32, lambda p: p == 32, data, lo, hi) if lo < hi else 0,
        cnt_b(lambda c: c != 32, lambda p: p == 32, data, lo, hi) if lo < hi else 0,
        cnt_b(lambda c: c not in (32, 9, 10), lambda p: p in (32, 9, 10)),
        3 * cnt_b(lambda c: 65 <= c <= 90, lambda p: p == 32),
        cnt_b(lambda c: c == 65, lambda p: p != 65),
        cnt_b(lambda c: c != 32, lambda p: p == 32, data, r_lo, r_hi) if r_lo < r_hi else 0,
        cnt_a(lambda p, c: p >= 97 and c <= 90),
        cnt_b(lambda c: c != 32, lambda p: p == 32, sv),
        cnt_a(lambda p, c: p >= 97 and c <= 90, sv),
        lf,
        inv,
        inv_rev,
    )
    return " ".join(map(str, row1)) + "\n" + " ".join(map(str, row2)) + "\n"


def check_asm(exe: Path, simd: bool):
    asm = run([OBJDUMP, "-d", exe])
    assert asm.returncode == 0, asm
    for fn in (*VECTORIZED_FNS, *DECLINED_FNS):
        m = re.search(rf"^[\da-f]+ <\S*{len(fn)}{fn}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm.stdout, re.M | re.S)
        assert m, fn
        body = m[1]
        want = simd and fn in VECTORIZED_FNS
        has_sum = "psadbw" in body and "paddq" in body
        has_mask = "pmovmskb" in body and "popcnt" in body and "_SW_byte_cpu" in body
        assert (has_sum or has_mask) == want, (fn, simd, body)
        if not want:
            assert not any(op in body for op in ("psadbw", "pmovmskb", "popcnt")), (fn, body)
        if want and fn not in ("inversions", "inversions_rev"):
            assert body.count("movdqu") >= 2, (fn, body)
        if want and fn in ("inversions", "inversions_rev"):
            # Hoist the invariant ones vector above the outer loop. Only
            # the byte pivot may be broadcast again on each iteration.
            assert has_sum and "_SW_byte_cpu" not in body, body
            assert "push   %r13" not in body and "pop    %r13" not in body, body
            splat = re.findall(r"\bmov\s+\$0x1010101,%\w+", body)
            assert len(splat) == 1 and body.index(splat[0]) < body.index("movzbl"), body
            start = int(re.search(r"^\s*([\da-f]+):.*" + re.escape(splat[0]), body, re.M)[1], 16)
            targets = [int(m, 16) for m in re.findall(r"\bj\w+\s+([\da-f]+) <", body)]
            assert targets and min(targets) > start, body


def check_notes(output: str):
    rows = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    notes = [r for r in rows if r.get("pass") == "byte-domain"]
    cur_fns = {r["fn"] for r in notes if r["evidence"]["consumer"] == "count"}
    prev_fns = {r["fn"] for r in notes if r["evidence"]["consumer"] == "count_prev"}
    for fn in ("capitals", "words_ascii", "camel_case", "digit_to_upper", "multi_pair", "words_multi_delim"):
        assert fn in cur_fns and fn in prev_fns, (fn, cur_fns, prev_fns)
    for fn in DECLINED_FNS:
        assert fn not in cur_fns and fn not in prev_fns, fn


def test_cases():
    # Cover every critical vector/tail length boundary
    lengths = (0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 47, 48, 49, 64, 65, 255, 256, 257)
    rng = random.Random(2026)
    alphabet = [9, 10, 13, 32, 48, 57, 65, 90, 92, 97, 110, 122, 127, 128, 254, 255]
    for n in lengths:
        data = bytes(rng.choices(alphabet, k=n))
        lo = 1 if n >= 1 else 0
        yield data, lo, n
        if n >= 1:
            yield data, 1, n
        if n >= 3:
            yield data, 2, n - 1
    # Specific boundary patterns starting with space vs non-space, all-same, alternating
    for n in (15, 16, 17, 31, 32, 33, 64):
        yield b" " * n, 1, n
        yield b"A" * n, 1, n
        yield (b"aA" * ((n + 1) // 2))[:n], 1, n
        yield (b" a" * ((n + 1) // 2))[:n], 1, n
        yield (b"a " * ((n + 1) // 2))[:n], 1, n
        yield (b"\r\n" * ((n + 1) // 2))[:n], 1, n
        yield (b"9A\\n\t " * ((n // 6) + 1))[:n], 1, n
    # Pattern B with lo=0 directly via words_ascii/words_commuted/str_words_usize
    for s in (b"", b" ", b"a", b" a", b"a ", b" " * 16 + b"x", b"x" + b" " * 16,
              b" " + b"x" * 16, b"x" * 17, b" " * 17, b"a b " * 17, b" a b" * 17):
        yield s, 0, len(s)


def run_suite(exe: Path, src: Path, runner=None, check_traps=True):
    prefix = [runner, str(exe)] if runner else [str(exe)]
    for data, lo, hi in test_cases():
        if lo == 0 and hi > 0:
            # capitals/capitals_commuted would trap at i=0 if s[0] <= 90; test Pattern B via words_ascii
            # on lo=0 only when data starts with > 90 or test via mode=0 with lo=1 and also check Pattern B with lo=0
            # Wait: capitals_commuted tests s[i] <= 90 first; capitals tests s[i-1] first (always traps at lo=0!).
            # So for lo=0 use a separate check below; pass lo=1 when hi > 0.
            continue
        p = subprocess.run([*prefix, "0", data, str(lo), str(hi)], capture_output=True, timeout=10)
        want = oracle(data, lo, hi).encode()
        assert (p.returncode, p.stdout, p.stderr) == (0, want, b""), (data[:24], lo, hi, p, want)

    # Direct Pattern B lo=0 across all critical lengths and leading-byte variants
    for n in (0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 47, 48, 49, 64, 65, 255, 256, 257):
        for pat in (
            b" " * n,
            b"A" * n,
            (b"a b " * (n // 4 + 1))[:n],
            (b" a b" * (n // 4 + 1))[:n],
            (b"A\tB\nC " * (n // 6 + 1))[:n],
            (b"\tA\nB C" * (n // 6 + 1))[:n],
        ):
            p = subprocess.run([*prefix, "15", pat], capture_output=True, timeout=10)
            wa = sum(1 for i in range(n) if pat[i] != 32 and (i == 0 or pat[i - 1] == 32))
            wm = sum(1 for i in range(n) if pat[i] not in (32, 9, 10) and (i == 0 or pat[i - 1] in (32, 9, 10)))
            wc = 3 * sum(1 for i in range(n) if 65 <= pat[i] <= 90 and (i == 0 or pat[i - 1] == 32))
            wr = sum(1 for i in range(n) if pat[i] == 65 and (i == 0 or pat[i - 1] != 65))
            want = f"{wa} {wa} {wa} {wm} {wc} {wr}\n".encode()
            assert (p.returncode, p.stdout, p.stderr) == (0, want, b""), (n, pat[:16], p, want)

    # Empty / reversed lo >= hi cases
    p = subprocess.run([*prefix, "14", b"hello world foo bar baz qux 12345"], capture_output=True, timeout=10)
    assert (p.returncode, p.stdout, p.stderr) == (0, b"11 13 17 19 23 29\n", b""), p

    # Portable 0..255 + 4096-byte test (works on x86-64 and AArch64)
    p = subprocess.run([*prefix, "16", b"x"], capture_output=True, timeout=15)
    assert (p.returncode, p.stdout, p.stderr) == (0, b"portable_ok\n", b""), p

    # Guard pages (x86-64 Linux raw mmap/mprotect syscalls)
    if runner is None:
        p = subprocess.run([*prefix, "1", b"x"], capture_output=True, timeout=15)
        assert (p.returncode, p.stdout, p.stderr) == (0, b"page_ok\n", b""), p

    if not check_traps:
        return

    # Short-circuit non-trap on capitals_commuted(s, 0, len) when s[0] > 90 (e.g. 'a'=97):
    # At i=0, s[0] <= 90 is false, so s[-1] is skipped; then i>=1 is in bounds!
    p = subprocess.run([*prefix, "3", b"aA" * 20], capture_output=True, timeout=10)
    assert (p.returncode, p.stdout, p.stderr) == (0, b"20\n", b""), p
    # Whereas when s[0] <= 90 (e.g. 'A'=65), capitals_commuted(s, 0, len) MUST trap at i=0!
    p = subprocess.run([*prefix, "3", b"Aa" * 20], capture_output=True, timeout=10)
    assert p.returncode == 101 and b"out of bounds" in p.stderr, p
    assert f"capitals_commuted ({src}:{line_of(SOURCE, 'if s[i] <= 90 && s[i - 1] >= 97')})".encode() in p.stderr, p

    # Short-circuit non-trap on capitals(s, 1, s.size + 1, 0) when last byte < 97 ('A'=65):
    # At i=s.size, s[i-1] >= 97 is false so s[s.size] is NOT evaluated!
    p = subprocess.run([*prefix, "5", b"aA" * 32], capture_output=True, timeout=10)
    assert (p.returncode, p.stdout, p.stderr) == (0, b"32\n", b""), p

    # OOB traps (lo=0 on capitals, lo=-1, hi=len+1 with last byte >= 97, unguarded, mixed_receivers)
    for mode, fn, site, data in (
        (2, "capitals", "if s[i - 1] >= 97 && s[i] <= 90", b"aA" * 32),
        (4, "capitals", "if s[i - 1] >= 97 && s[i] <= 90", b"aA" * 32),
        (5, "capitals", "if s[i - 1] >= 97 && s[i] <= 90", b"Aa" * 32),
        (6, "words_ascii", "if s[i] != 32 && (i == 0 || s[i - 1] == 32)", b"aA" * 32),
        (7, "words_ascii", "if s[i] != 32 && (i == 0 || s[i - 1] == 32)", b"aA" * 32),
        (8, "unguarded_words", "if s[i] != 32 && (s[i - 1] == 32 || i == 0)", b"aA" * 32),
        (9, "mixed_receivers", "if s[i - 1] >= 97 && other[i] <= 90", b"aA" * 32),
    ):
        p = subprocess.run([*prefix, str(mode), data], capture_output=True, timeout=10)
        assert p.returncode == 101 and p.stdout == b"", (mode, p)
        assert b"out of bounds" in p.stderr, (mode, p)
        assert f"{fn} ({src}:{line_of(SOURCE, site)})".encode() in p.stderr, (mode, p)

    # Overflow traps near Int.max and USize.max (at i==0, inside vector, and in tail)
    for mode, fn, site, data in (
        (10, "words_ascii", "if s[i] != 32 && (i == 0 || s[i - 1] == 32)", b"a b " * 25),
        (11, "capitals", "if s[i - 1] >= 97 && s[i] <= 90", b"aA" * 40),
        (12, "cap_word_starts", "if s[i] >= 65 && s[i] <= 90 && (i == 0 || s[i - 1] == 32)", b"A B " * 25),
        (13, "str_words_usize", "if s.byte_at(i) != 32u8 && (i == 0usize || s.byte_at(i - 1usize) == 32u8)", b"a b " * 25),
    ):
        for room in (0, 1, 2, 15, 16, 31, 32):
            p = subprocess.run([*prefix, str(mode), data, str(room)], capture_output=True, timeout=10)
            assert p.returncode == 101 and p.stdout == b"", (mode, room, p)
            assert b"panic: integer overflow at " in p.stderr, (mode, room, p)
            assert f"{fn} ({src}:{line_of(SOURCE, site)})".encode() in p.stderr, (mode, room, p)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Byte pair domain tests require x86-64 Linux")
        return
    with tempfile.TemporaryDirectory(prefix="sweat-pair-domain-") as tmp:
        work = Path(tmp)
        src = write_source(work, "main.swt", SOURCE)
        for flags in (
            ["--no-opt"],
            ["--release", "--strip"],
            ["--release", "--strip", "--no-simd"],
            ["--release", "--strip", "--verify-codegen"],
        ):
            exe = work / "pair_domain"
            build(compiler, src, exe, [*flags, "--no-cache"])
            check_asm(exe, "--strip" in flags and "--no-simd" not in flags)
            run_suite(exe, src)
            print("byte pair domain:", " ".join(flags), "passed")

        # Check --opt-notes --json evidence
        exe = work / "pair_domain_notes"
        res = run([compiler, "build", src, "--release", "--strip", "--opt-notes", "--json", "--no-cache", "-o", exe])
        assert res.returncode == 0, res
        check_notes(res.stderr + res.stdout)
        print("byte pair domain: --opt-notes --json passed")

        # AArch64 cross-compile + QEMU execution
        if QEMU:
            exe_a64 = work / "pair_domain_a64"
            build(compiler, src, exe_a64, ["--target", "aarch64-linux", "--release", "--strip", "--no-cache"])
            run_suite(exe_a64, src, runner=QEMU, check_traps=True)
            print("byte pair domain: aarch64-linux QEMU passed")


if __name__ == "__main__":
    main()
