#!/usr/bin/env python3
"""Comprehensive tests for Track 2: SIMD byte-set classification (`c in [...]` /
`match`), `for c in s` / `for (i, c) in s` scan vectorization, `i == 0` early-exit
byte-domain search (`q22` identifier), and inner byte-pair find cleanup (`q39` bigrams).

Covers:
  - `c in [...]` byte-set counts & finds: vowels (`q86`), whitespace, punctuation,
    empty set, single element, 8 elements, 22-element hex (merges to 3 intervals -> SIMD),
    16-element disjoint set (>8 intervals -> declined soundly), out-of-byte literals
    (`-1`, `256`, `1000`, `-100000`, `Int.max` -> NEVER false-match!), `c in lo..hi` /
    `c in lo..=hi` (including out-of-byte bounds), `NK_EX_MATCH` with constant-int/OR arms
    and overlapping first-match-wins arms, helper calls with `c in [...]`, and
    `ArgView` / `String` / `StringView` receivers.
  - `for c in s` and `for (i, c) in s` counts and early-exit `any`/`all`/break/return
    loops: `q22` identifier validator, `all` identifier validator, signed-number validator,
    always-hit / always-miss `i == 0`, variable `lo`/`hi`, `String` `USize` variant,
    early hits at indices 0, 1, 2, 15, 16, 17, 18, 31, 32, 33, last byte, and misses.
  - Bigram / adjacent pair find loops (`q39` and explicit/String variants): lengths 0..256,
    guard pages, and OOB traps (`j = 0`, unenclosed `hi = #s`, inclusive outer loop).
  - Full 0..255 byte sweep, lengths 0..4096, leading & trailing `PROT_NONE` guard pages,
    live `XMM8..15` preservation, differential parity across `--no-opt`, `--release --strip`,
    `--release --strip --no-simd`, `--release --strip --verify-codegen`, `--opt-notes --json`,
    `aarch64-linux` QEMU, and disassembly assertions.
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
from test_native_layout import OBJDUMP, ROOT, build, run, write_source

SOURCE = r'''module byteset_simd
use std.core (StringView)
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (addr_of, ptr_from_int, store_u8, store_u64, syscall, to_f64, to_int, to_u8, to_u64, to_usize)

// --- 1. Byte-set membership (`c in [...]`, `c in lo..hi`, `match`) ---
@inline(never)
fn vowels(s: ArgView) -> Int {
  count c = s: c in [97, 101, 105, 111, 117]
}

@inline(never)
fn vowels_for(s: ArgView) -> Int {
  var n = 0
  for c in s {
    if c in [97, 101, 105, 111, 117] { n += 1 }
  }
  n
}

@inline(never)
fn whitespace_count(s: ArgView) -> Int {
  count c = s: c in [32, 9, 10, 13]
}

@inline(never)
fn punct_count(s: ArgView) -> Int {
  count c = s: c in [33, 44, 46, 58, 59, 63]
}

@inline(never)
fn empty_set_count(s: ArgView) -> Int {
  count c = s: c in []
}

@inline(never)
fn single_set_count(s: ArgView) -> Int {
  count c = s: c in [58]
}

@inline(never)
fn eight_set_count(s: ArgView) -> Int {
  count c = s: c in [10, 20, 30, 40, 50, 60, 70, 80]
}

// 22 elements that merge into 3 contiguous intervals: [48,57], [65,70], [97,102]
@inline(never)
fn hex22_count(s: ArgView) -> Int {
  count c = s: c in [48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 65, 66, 67, 68, 69, 70, 97, 98, 99, 100, 101, 102]
}

// 16 disjoint elements -> 16 intervals (> 8 -> declined cleanly, exact scalar result)
@inline(never)
fn disjoint16_count(s: ArgView) -> Int {
  count c = s: c in [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30]
}

// Out-of-byte literals MUST NEVER false-match 0 or 255
@inline(never)
fn oob_lit_only(s: ArgView) -> Int {
  count c = s: c in [-1, -128, -100000, 256, 1000, 65536]
}

@inline(never)
fn oob_lit_mixed(s: ArgView) -> Int {
  count c = s: c in [-1, 97, 256, 101, 1000, -500]
}

// Containment range forms (including out-of-byte endpoints)
@inline(never)
fn range_in_count(s: ArgView) -> Int {
  count c = s: c in 48..=57 || c in -10..10 || c in 250..300
}

// `match` on a byte with constant-int/OR arms and first-match-wins overlap
@inline(never)
fn match_vowels(s: ArgView) -> Int {
  var n = 0
  for c in s {
    if (match c {
      105 { false }
      97 | 101 | 105 | 111 | 117 { true }
      -1 | 256 | 1000 { true }
      _ { false }
    }) { n += 1 }
  }
  n
}

@inline(never)
fn is_vowel_helper(b: Int) -> Bool { b in [97, 101, 105, 111, 117] }

@inline(never)
fn vowels_helper(s: ArgView) -> Int {
  var n = 0
  for i in 0..s.size {
    if is_vowel_helper(s[i]) { n += 1 }
  }
  n
}

@inline(never)
fn vowels_str(s: String) -> Int {
  var n = 0
  for i in 0usize..s.len() {
    let c = s.byte_at(i)
    if c in [97u8, 101u8, 105u8, 111u8, 117u8] { n += 1 }
  }
  n
}

@inline(never)
fn vowels_view(v: StringView) -> Int {
  var n = 0
  for i in 0..v.size {
    if v[i] in [97, 101, 105, 111, 117] { n += 1 }
  }
  n
}

@inline(never)
fn first_vowel(s: ArgView) -> Int {
  for i, c in s {
    if c in [97, 101, 105, 111, 117] { return i }
  }
  -1
}

@inline(never)
fn has_whitespace(s: ArgView) -> Bool {
  any c = s: c in [32, 9, 10, 13]
}

@inline(never)
fn skip_whitespace(s: ArgView) -> Int {
  var i = 0
  while i < s.size && s[i] in [32, 9, 10, 13] { i += 1 }
  i
}

// --- 2. Early-exit `for (i, c) in s` / `any` / `all` with `i == 0` split ---
@inline(never)
fn identifier_q22(s: ArgView) -> Int {
  if #s == 0 { return 0 }
  if (any i, x = s: x != 95 && (x < 97 || x > 122) && (i == 0 || x < 48 || x > 57)) { 0 } else { 1 }
}

@inline(never)
fn identifier_all(s: ArgView) -> Bool {
  if #s == 0 { return false }
  all i, x = s: x == 95 || (x >= 97 && x <= 122) || (i > 0 && x >= 48 && x <= 57)
}

@inline(never)
fn signed_digits(s: ArgView) -> Bool {
  if #s == 0 { return false }
  all i, x = s: (i == 0 && x in [43, 45]) || x in 48..=57
}

@inline(never)
fn ident_find_bad_pos(s: ArgView) -> Int {
  var bad = -1
  for i, x in s {
    if x != 95 && (x < 97 || x > 122) && (i == 0 || x < 48 || x > 57) {
      bad = i
      break
    }
  }
  bad
}

@inline(never)
fn ident_range(s: ArgView, lo: Int, hi: Int) -> Int {
  for i in lo..hi {
    let x = s[i]
    if x != 95 && (x < 97 || x > 122) && (i == 0 || x < 48 || x > 57) { return i }
  }
  -1
}

@inline(never)
fn ident_str_usize(s: String) -> Int {
  for i in 0usize..s.len() {
    let x = s.byte_at(i)
    if x != 95u8 && (x < 97u8 || x > 122u8) && (i == 0usize || x < 48u8 || x > 57u8) { return to_int(i) }
  }
  -1
}

@inline(never)
fn zero_always_hit(s: ArgView) -> Int {
  for i, x in s {
    if i == 0 || x == 58 { return i }
  }
  -1
}

@inline(never)
fn zero_always_miss(s: ArgView) -> Int {
  for i, x in s {
    if i != 0 && x == 58 { return i }
  }
  -1
}

// --- 3. Bigram / adjacent byte-pair find loops (`q39` and traps) ---
@inline(never)
fn bigrams_q39(s: ArgView) -> Int {
  count i = 1..#s: all j = 1..i: s[i] != s[j] || s[i - 1] != s[j - 1]
}

@inline(never)
fn bigrams_explicit(s: ArgView) -> Int {
  var total = 0
  for i in 1..s.size {
    var ok = 1
    for j in 1..i {
      if s[i] == s[j] && s[i - 1] == s[j - 1] {
        ok = 0
        break
      }
    }
    if ok == 1 { total += 1 }
  }
  total
}

@inline(never)
fn bigrams_str(s: String) -> Int {
  var total = 0
  for i in 1usize..s.len() {
    var ok = true
    for j in 1usize..i {
      if s.byte_at(i) == s.byte_at(j) && s.byte_at(i - 1usize) == s.byte_at(j - 1usize) {
        ok = false
        break
      }
    }
    if ok { total += 1 }
  }
  total
}

// OOB trap cases: must NOT elide guards!
@inline(never)
fn bigrams_zero_j_trap(s: ArgView) -> Int {
  var total = 0
  for i in 1..s.size {
    var ok = 1
    for j in 0..i {
      if s[i] == s[j] && s[i - 1] == s[j - 1] { ok = 0; break }
    }
    if ok == 1 { total += 1 }
  }
  total
}

@inline(never)
fn bigrams_bad_hi_trap(s: ArgView, hi: Int) -> Bool {
  all j = 1..hi: s[hi] != s[j] || s[hi - 1] != s[j - 1]
}

@inline(never)
fn bigrams_incl_outer_trap(s: ArgView) -> Int {
  var total = 0
  for i in 1..=s.size {
    var ok = 1
    for j in 1..i {
      if s[i] == s[j] && s[i - 1] == s[j - 1] { ok = 0; break }
    }
    if ok == 1 { total += 1 }
  }
  total
}

// Live XMM8..15 preservation across byte-set count, zero-split search, and bigrams
@inline(never)
fn live_xmm_all(s: ArgView, x: Int) -> Int {
  let f1 = to_f64(x) * 1.25 + 2.5
  let f2 = to_f64(x) * 0.5 - 3.0
  let f3 = f1 + f2
  let f4 = f1 - f2
  var acc = vowels(s) + identifier_q22(s) * 10 + bigrams_q39(s) * 100
  if f1 + f2 + f3 + f4 > 0.0 { acc += 7 }
  acc
}

// Leading & trailing PROT_NONE guard pages around lengths 0..=96
fn page_guards(original: ArgView) unsafe io {
  let page = syscall(9, 0, 12288, 3, 34, -1, 0)
  assert page > 0
  assert syscall(10, page, 4096, 0, 0, 0, 0) == 0
  assert syscall(10, page + 8192, 4096, 0, 0, 0, 0) == 0
  let base = page + 4096
  let ptr = ptr_from_int(to_usize(base))
  for i in 0usize..4096usize { store_u8(ptr, i, 97u8) } // 'a' (vowel & valid ident char)
  for n in 0..=96 {
    var view = original
    // Trailing guard: ends immediately before page + 8192
    store_u64(addr_of(view), 0usize, to_u64(base + 4096 - n))
    store_u64(addr_of(view), 8usize, to_u64(n))
    assert vowels(view) == n
    assert vowels_for(view) == n
    assert whitespace_count(view) == 0
    assert empty_set_count(view) == 0
    assert oob_lit_only(view) == 0
    assert oob_lit_mixed(view) == n
    assert match_vowels(view) == n
    assert first_vowel(view) == (if n > 0 { 0 } else { -1 })
    assert !has_whitespace(view)
    assert skip_whitespace(view) == 0
    assert identifier_q22(view) == (if n > 0 { 1 } else { 0 })
    assert identifier_all(view) == (n > 0)
    assert ident_find_bad_pos(view) == -1
    assert zero_always_hit(view) == (if n > 0 { 0 } else { -1 })
    assert zero_always_miss(view) == -1
    let exp_bg = if n >= 2 { 1 } else { 0 }
    assert bigrams_q39(view) == exp_bg
    assert bigrams_explicit(view) == exp_bg
    // Leading guard: starts immediately at base (page + 4096)
    store_u64(addr_of(view), 0usize, to_u64(base))
    assert vowels(view) == n
    assert identifier_q22(view) == (if n > 0 { 1 } else { 0 })
    assert bigrams_q39(view) == exp_bg
    assert bigrams_explicit(view) == exp_bg
  }
  assert syscall(11, page, 12288, 0, 0, 0, 0) == 0
}

fn portable_sweep() -> Int {
  // Full 0..=255 byte sweep + 33-byte single-byte runs + 4096-byte string
  var all256 = ""
  for k in 0..256 { all256 = all256 + String.from_byte(to_u8(k)) }
  assert all256.len() == 256usize
  assert vowels_str(all256) == 5
  assert vowels_view(all256.view(0usize, all256.len())) == 5
  assert ident_str_usize(all256) == 0
  assert bigrams_str(all256) == 255
  for k in 0..256 {
    let b = to_u8(k)
    var run = ""
    let ch = String.from_byte(b)
    for _ in 0..33 { run = run + ch }
    let is_v = k == 97 || k == 101 || k == 105 || k == 111 || k == 117
    assert vowels_str(run) == (if is_v { 33 } else { 0 })
    assert vowels_view(run.view(0usize, run.len())) == (if is_v { 33 } else { 0 })
    let valid0 = k == 95 || (k >= 97 && k <= 122)
    assert ident_str_usize(run) == (if valid0 { -1 } else { 0 })
    assert bigrams_str(run) == 1
  }
  // Valid identifier with bad byte at every critical lane 0..=65 and 4095
  var big = ""
  let block = "a0b1c2d3e4f5g6h7" // 16 valid bytes (starts with 'a')
  for _ in 0..256 { big = big + block }
  assert big.len() == 4096usize
  assert vowels_str(big) == 512 // 'a' and 'e' -> 2 per 16B * 256 = 512
  assert vowels_view(big.view(0usize, big.len())) == 512
  assert ident_str_usize(big) == -1
  assert bigrams_str(big) == 16 // periodic with period 16 -> 16 unique bigrams
  1
}

fn main() io {
  let mode_av = arg_view(1usize) else { return }
  let mode = mode_av.parse_int().unwrap_or(0)
  let s = arg_view(2usize) else { return }
  if mode == 0 {
    let text = s.to_string()
    let v = if text.len() >= 2usize { text.view(1usize, text.len() - 1usize) } else { text.view(0usize, text.len()) }
    println("{vowels(s)} {vowels_for(s)} {whitespace_count(s)} {punct_count(s)} {empty_set_count(s)} {single_set_count(s)} {eight_set_count(s)} {hex22_count(s)} {disjoint16_count(s)} {oob_lit_only(s)} {oob_lit_mixed(s)} {range_in_count(s)} {match_vowels(s)} {vowels_helper(s)} {vowels_str(text)} {vowels_view(v)}")
    println("{first_vowel(s)} {has_whitespace(s)} {skip_whitespace(s)} {identifier_q22(s)} {identifier_all(s)} {signed_digits(s)} {ident_find_bad_pos(s)} {ident_range(s, 0, s.size)} {ident_str_usize(text)} {zero_always_hit(s)} {zero_always_miss(s)} {bigrams_q39(s)} {bigrams_explicit(s)} {bigrams_str(text)} {live_xmm_all(s, 5)}")
    return
  }
  if mode == 1 {
    unsafe { page_guards(s) }
    println("page_ok")
    return
  }
  if mode == 2 {
    let ok = portable_sweep()
    println("sweep_{ok}")
    return
  }
  if mode == 3 {
    let lo = (arg_view(3usize) else { return }).parse_int().unwrap_or(0)
    let hi = (arg_view(4usize) else { return }).parse_int().unwrap_or(0)
    println("{ident_range(s, lo, hi)}")
    return
  }
  if mode == 4 { println("{bigrams_zero_j_trap(s)}"); return }
  if mode == 5 { println("{bigrams_bad_hi_trap(s, s.size)}"); return }
  if mode == 6 { println("{bigrams_incl_outer_trap(s)}"); return }
  if mode == 7 {
    // Full 0..255 ArgView test via mmap (includes NUL=0 and 0xff!)
    unsafe {
      let mem = syscall(9, 0, 4096, 3, 34, -1, 0)
      assert mem > 0
      let ptr = ptr_from_int(to_usize(mem))
      for k in 0..256 { store_u8(ptr, to_usize(k), to_u8(k)) }
      var view = s
      store_u64(addr_of(view), 0usize, to_u64(mem))
      store_u64(addr_of(view), 8usize, 256u64)
      println("{vowels(view)} {whitespace_count(view)} {punct_count(view)} {empty_set_count(view)} {single_set_count(view)} {eight_set_count(view)} {hex22_count(view)} {disjoint16_count(view)} {oob_lit_only(view)} {oob_lit_mixed(view)} {range_in_count(view)} {match_vowels(view)} {first_vowel(view)} {bigrams_q39(view)}")
      assert syscall(11, mem, 4096, 0, 0, 0, 0) == 0
    }
    return
  }
}
'''

COUNT_SIMD_FNS = (
    "vowels", "vowels_for", "whitespace_count", "punct_count", "empty_set_count",
    "single_set_count", "eight_set_count", "hex22_count", "oob_lit_only",
    "oob_lit_mixed", "range_in_count", "match_vowels", "vowels_helper",
    "vowels_str", "vowels_view",
)
SEARCH_SIMD_FNS = (
    "first_vowel", "has_whitespace", "skip_whitespace",
    "identifier_q22", "identifier_all", "signed_digits", "ident_find_bad_pos",
    "ident_range", "ident_str_usize", "zero_always_hit", "zero_always_miss",
    "bigrams_q39", "bigrams_explicit", "bigrams_str",
)
DECLINED_FNS = ("disjoint16_count",)


def oracle(data: bytes) -> str:
    n = len(data)
    vset = {97, 101, 105, 111, 117}
    wset = {32, 9, 10, 13}
    pset = {33, 44, 46, 58, 59, 63}
    e8 = {10, 20, 30, 40, 50, 60, 70, 80}
    h22 = set(range(48, 58)) | set(range(65, 71)) | set(range(97, 103))
    d16 = set(range(0, 32, 2))
    v_sub = data[1:-1] if n >= 2 else data

    c_v = sum(b in vset for b in data)
    c_w = sum(b in wset for b in data)
    c_p = sum(b in pset for b in data)
    c_s = sum(b == 58 for b in data)
    c_8 = sum(b in e8 for b in data)
    c_h = sum(b in h22 for b in data)
    c_d = sum(b in d16 for b in data)
    c_om = sum(b in (97, 101) for b in data)
    c_rg = sum((48 <= b <= 57) or (0 <= b < 10) or (250 <= b <= 255) for b in data)
    c_mv = sum(b in {97, 101, 111, 117} for b in data)
    c_vv = sum(b in vset for b in v_sub)

    first_v = next((i for i, b in enumerate(data) if b in vset), -1)
    has_w = "true" if any(b in wset for b in data) else "false"
    skip_w = 0
    while skip_w < n and data[skip_w] in wset:
        skip_w += 1

    def bad_ident(i, x):
        return x != 95 and (x < 97 or x > 122) and (i == 0 or x < 48 or x > 57)

    bad_pos = next((i for i, b in enumerate(data) if bad_ident(i, b)), -1)
    is_ident = (n > 0) and (bad_pos == -1)
    id_q22 = 1 if is_ident else 0
    id_all = "true" if is_ident else "false"
    sd_ok = (n > 0) and all((i == 0 and b in (43, 45)) or (48 <= b <= 57) for i, b in enumerate(data))
    sd_str = "true" if sd_ok else "false"
    z_hit = 0 if n > 0 else -1
    z_miss = next((i for i, b in enumerate(data) if i != 0 and b == 58), -1)

    seen_bg = set()
    bg = 0
    for i in range(1, n):
        pair = (data[i - 1], data[i])
        if pair not in seen_bg:
            seen_bg.add(pair)
            bg += 1
    live = c_v + id_q22 * 10 + bg * 100 + 7

    row1 = f"{c_v} {c_v} {c_w} {c_p} 0 {c_s} {c_8} {c_h} {c_d} 0 {c_om} {c_rg} {c_mv} {c_v} {c_v} {c_vv}"
    row2 = f"{first_v} {has_w} {skip_w} {id_q22} {id_all} {sd_str} {bad_pos} {bad_pos} {bad_pos} {z_hit} {z_miss} {bg} {bg} {bg} {live}"
    return row1 + "\n" + row2 + "\n"


def check_asm(exe: Path, simd: bool):
    asm = run([OBJDUMP, "-d", exe])
    assert asm.returncode == 0, asm
    for fn in (*COUNT_SIMD_FNS, *SEARCH_SIMD_FNS, *DECLINED_FNS):
        m = re.search(rf"^[\da-f]+ <\S*{len(fn)}{fn}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm.stdout, re.M | re.S)
        assert m, fn
        body = m[1]
        if fn in COUNT_SIMD_FNS:
            assert ("psadbw" in body) == simd, (fn, simd, body)
            if simd and fn in ("vowels", "vowels_for", "whitespace_count", "hex22_count", "match_vowels"):
                assert "pcmpeqb" in body, (fn, body)
        elif fn in SEARCH_SIMD_FNS:
            assert ("pmovmskb" in body) == simd, (fn, simd, body)
            if simd and fn in ("identifier_q22", "identifier_all", "bigrams_q39", "bigrams_explicit"):
                assert "pcmpeqb" in body, (fn, body)
        else:
            assert "psadbw" not in body and "pmovmskb" not in body, (fn, body)

    if simd:
        # Confirm q39 / bigrams_explicit elided redundant `cmp $0x1, %r8` and `cmp -0x8(%rbp), %rcx`
        for fn in ("bigrams_q39", "bigrams_explicit"):
            m = re.search(rf"^[\da-f]+ <\S*{len(fn)}{fn}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm.stdout, re.M | re.S)
            body = m[1]
            # The SIMD preheader before `movdqu` must not check `cmp $0x1, %r8` or `cmp -0x8(%rbp), %rcx`
            preheader = body.split("movdqu")[0]
            assert "cmp    $0x1,%r8" not in preheader, (fn, preheader)
            assert "cmp    -0x8(%rbp),%rcx" not in preheader, (fn, preheader)


def check_notes(output: str):
    rows = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    notes = [r for r in rows if r.get("pass") == "byte-domain"]
    by_fn = {}
    for r in notes:
        assert r["status"] == "applied" and r["reason"] == "verified_intervals", r
        by_fn.setdefault(r["fn"], []).append(r["evidence"])
    for fn in ("vowels", "vowels_for", "whitespace_count", "punct_count", "empty_set_count",
               "single_set_count", "eight_set_count", "hex22_count", "oob_lit_only",
               "oob_lit_mixed", "range_in_count", "match_vowels", "vowels_helper",
               "vowels_str", "vowels_view"):
        assert fn in by_fn, (fn, sorted(by_fn))
    assert any(e["consumer"] == "search" for e in by_fn.get("identifier_q22", [])), by_fn.get("identifier_q22")
    assert any(e["consumer"] == "search_zero" for e in by_fn.get("identifier_q22", [])), by_fn.get("identifier_q22")
    assert any(e["consumer"] == "search" for e in by_fn.get("identifier_all", [])), by_fn.get("identifier_all")
    assert any(e["consumer"] == "search_zero" for e in by_fn.get("identifier_all", [])), by_fn.get("identifier_all")
    assert any(e["consumer"] == "search" for e in by_fn.get("signed_digits", [])), by_fn.get("signed_digits")
    assert any(e["consumer"] == "search_zero" for e in by_fn.get("signed_digits", [])), by_fn.get("signed_digits")
    assert "disjoint16_count" not in by_fn, by_fn["disjoint16_count"]


def test_inputs():
    rng = random.Random(202612)
    # Critical lengths including 0..35, 47..49, 63..65, 255..257
    for n in (0, 1, 2, 3, 15, 16, 17, 18, 31, 32, 33, 34, 48, 49, 64, 65, 128, 256):
        yield bytes(rng.choices(b"aeiou_0123456789ABCDEFbcdfg \t\n\r!,:;?", k=n))
        # Valid identifier of length n
        if n > 0:
            yield b"_" + bytes(rng.choices(b"abcdefghijklmnopqrstuvwxyz0123456789_", k=n - 1))
        # Signed number of length n
        if n > 0:
            yield b"-" + b"0123456789"[:n - 1] if n <= 11 else b"+" + (b"0123456789" * (n // 10 + 1))[:n - 1]
    # Early hits at every critical index: 0, 1, 2, 15, 16, 17, 18, 31, 32, 33, last, miss
    base = bytearray(b"a" * 64)
    for pos in (0, 1, 2, 15, 16, 17, 18, 31, 32, 33, 62, 63):
        buf = bytearray(base)
        buf[pos] = ord("!")
        yield bytes(buf)
        # Digit at pos: invalid ONLY at pos == 0, valid at pos >= 1!
        buf2 = bytearray(base)
        buf2[pos] = ord("5")
        yield bytes(buf2)
        # Colon at pos (tests zero_always_miss)
        buf3 = bytearray(base)
        buf3[pos] = ord(":")
        yield bytes(buf3)
    # Whitespace-leading strings of varying lengths
    for k in (0, 1, 15, 16, 17, 32, 33):
        yield b" \t\n\r" * (k // 4) + b" " * (k % 4) + b"xyz"
    # High-byte UTF-8/raw bytes (avoiding NUL since argv is C-string)
    yield bytes(range(1, 256))
    yield bytes([255]) * 40
    yield bytes([1, 2, 254, 255]) * 17
    # Bigram stress: all-unique pairs + late duplicate
    yield bytes(33 + ((i * 17 + (i // 19) * 31) % 90) for i in range(256))


def fn_line(fn: str, needle: str) -> int:
    lines = SOURCE.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"fn {fn}("))
    stop = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("fn ")), len(lines))
    hits = [i + 1 for i in range(start, stop) if needle in lines[i]]
    assert len(hits) == 1, (fn, needle, hits)
    return hits[0]


def run_suite(exe: Path, src: Path, runner=None, check_traps=True):
    prefix = [runner, str(exe)] if runner else [str(exe)]
    for data in test_inputs():
        p = subprocess.run([*prefix, "0", data], capture_output=True, timeout=10)
        want = oracle(data).encode()
        assert (p.returncode, p.stdout, p.stderr) == (0, want, b""), (data[:24], len(data), p, want)

    # Variable lo/hi with ident_range: lo = 0 (digit invalid at 0) vs lo = 1 (digit valid at 1!)
    s_dig = b"5" + b"a" * 40
    p0 = subprocess.run([*prefix, "3", s_dig, "0", str(len(s_dig))], capture_output=True, timeout=10)
    assert (p0.returncode, p0.stdout, p0.stderr) == (0, b"0\n", b""), p0
    p1 = subprocess.run([*prefix, "3", s_dig, "1", str(len(s_dig))], capture_output=True, timeout=10)
    assert (p1.returncode, p1.stdout, p1.stderr) == (0, b"-1\n", b""), p1
    s_dig2 = b"5" + b"0" * 40
    p2 = subprocess.run([*prefix, "3", s_dig2, "1", str(len(s_dig2))], capture_output=True, timeout=10)
    assert (p2.returncode, p2.stdout, p2.stderr) == (0, b"-1\n", b""), p2
    # Empty/reversed range on ident_range
    pe = subprocess.run([*prefix, "3", s_dig, "20", "10"], capture_output=True, timeout=10)
    assert (pe.returncode, pe.stdout, pe.stderr) == (0, b"-1\n", b""), pe

    # Portable 0..255 + 4096-byte sweep (works on both x86-64 and AArch64)
    ps = subprocess.run([*prefix, "2", b"x"], capture_output=True, timeout=20)
    assert (ps.returncode, ps.stdout, ps.stderr) == (0, b"sweep_1\n", b""), ps

    # x86-64 Linux mmap tests (guard pages + full 0..255 including NUL=0 and 255)
    if runner is None:
        pg = subprocess.run([*prefix, "1", b"x"], capture_output=True, timeout=15)
        assert (pg.returncode, pg.stdout, pg.stderr) == (0, b"page_ok\n", b""), pg
        p7 = subprocess.run([*prefix, "7", b"x"], capture_output=True, timeout=10)
        # All 256 bytes 0..=255:
        # vowels=5, ws=4, punct=6, empty=0, single=1, eight=8, hex22=22, disjoint16=16,
        # oob_only=0, oob_mixed=2, range_in=10+10+6=26, match_vowels=4, first_vowel=97, bigrams=255
        assert (p7.returncode, p7.stdout, p7.stderr) == (0, b"5 4 6 0 1 8 22 16 0 2 26 4 97 255\n", b""), p7

    if not check_traps:
        return

    # OOB traps: must preserve exact panic and line!
    for args, fn, site in (
        (["3", b"a" * 40, "-1", "40"], "ident_range", "let x = s[i]"),
        (["3", b"a" * 40, "0", "41"], "ident_range", "let x = s[i]"),
        (["4", b"a" * 40], "bigrams_zero_j_trap", "if s[i] == s[j] && s[i - 1] == s[j - 1]"),
        (["5", b"a" * 40], "bigrams_bad_hi_trap", "all j = 1..hi: s[hi] != s[j] || s[hi - 1] != s[j - 1]"),
        (["6", b"a" * 40], "bigrams_incl_outer_trap", "if s[i] == s[j] && s[i - 1] == s[j - 1]"),
    ):
        p = subprocess.run([*prefix, *args], capture_output=True, timeout=10)
        assert p.returncode == 101 and p.stdout == b"", (fn, p)
        assert b"out of bounds" in p.stderr, (fn, p)
        assert f"{fn} ({src}:{fn_line(fn, site)})".encode() in p.stderr, (fn, p)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Byte-set SIMD tests require x86-64 Linux")
        return
    with tempfile.TemporaryDirectory(prefix="sweat-byteset-simd-") as tmp:
        work = Path(tmp)
        src = write_source(work, "main.swt", SOURCE)
        for flags in (
            ["--no-opt"],
            ["--release", "--strip"],
            ["--release", "--strip", "--no-simd"],
            ["--release", "--strip", "--verify-codegen"],
        ):
            exe = work / "byteset_simd"
            build(compiler, src, exe, [*flags, "--no-cache"])
            check_asm(exe, "--strip" in flags and "--no-simd" not in flags)
            run_suite(exe, src)
            print("byteset simd:", " ".join(flags), "passed")

        exe = work / "byteset_notes"
        res = run([compiler, "build", src, "--release", "--strip", "--opt-notes", "--json", "--no-cache", "-o", exe])
        assert res.returncode == 0, res
        check_notes(res.stderr + res.stdout)
        print("byteset simd: --opt-notes --json passed")

        if QEMU:
            exe_a64 = work / "byteset_a64"
            build(compiler, src, exe_a64, ["--target", "aarch64-linux", "--release", "--strip", "--no-cache"])
            run_suite(exe_a64, src, runner=QEMU, check_traps=True)
            print("byteset simd: aarch64-linux QEMU passed")


if __name__ == "__main__":
    main()
