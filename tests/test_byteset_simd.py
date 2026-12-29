#!/usr/bin/env python3
"""Comprehensive tests for Track 2: SIMD byte-set classification (`c in [...]` /
`match`), `for c in s` / `for (i, c) in s` scan vectorization, `i == 0` early-exit
byte-domain search (`q22` identifier), and inner byte-pair find cleanup (`q39` bigrams).

Covers:
  - `c in [...]` byte-set counts & finds: vowels (`q86`), whitespace, punctuation,
    empty set, single element, 8 elements, 22-element hex (merges to 3 intervals -> SIMD),
    16-element disjoint ASCII set (shuffle table), mixed disjoint set (scalar), out-of-byte literals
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
  - Contiguous mismatch exits: independent receiver lengths, signed and unsigned
    starts, overlapping ranges, partial words, and scalar fallback before a trap.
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

// Too many intervals, but a pure ASCII set fits the nibble tables.
@inline(never)
fn disjoint16_count(s: ArgView) -> Int {
  count c = s: c in [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30]
}

// The extra high byte rules out the table too.
@inline(never)
fn mixed17_count(s: ArgView) -> Int {
  count c = s: c in [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 160]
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
fn first_duplicate(s: ArgView) -> Int {
  for i in 0..s.size {
    for j in 0..i {
      if s[j] == s[i] { return i * 1000 + j }
    }
  }
  -1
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

@inline(never)
fn relative_equal(s: ArgView, start: Int) -> Bool {
  all i = start..s.size: s[i - start] == s[i]
}
@inline(never)
fn suffix_equal(s: ArgView, n: Int) -> Bool {
  all i = 0..n: s[i] == s[s.size - n + i]
}
@inline(never)
fn offset_diff(s: ArgView, t: ArgView, offset: Int, n: Int) -> Bool {
  var diff = false
  for i in 0..n {
    if t[i + offset] != s[i] { diff = true; break }
  }
  diff
}
@inline(never)
fn prefix_equal(s: ArgView, t: ArgView, n: Int) -> Bool {
  all i = 0..n: s[i] == t[i]
}
@inline(never)
fn relative_two(s: ArgView, t: ArgView, start: Int) -> Bool {
  all i = start..s.size: s[i] == t[i-start]
}
@inline(never)
fn suffix_two(s: ArgView, t: ArgView, n: Int) -> Bool {
  all i = 0..n: t[t.size-n+i] == s[i]
}
@inline(never)
fn strided(s: ArgView, t: ArgView, n: Int) -> Bool {
  all i = 0..n by 2: s[i] == t[i]
}
@inline(never)
fn suffix_string(s: String, n: USize) -> Bool {
  all i = 0usize..n: s.byte_at(i) == s.byte_at(s.len() - n + i)
}
@inline(never)
fn doubled_equal(s: ArgView, n: Int) -> Bool {
  all i = 0..n: s[i] == s[i + i]
}
@inline(never)
fn mismatch_position(s: ArgView, t: ArgView, n: Int) -> Int {
  for i in 0..n { if s[i] != t[i] { return i } }
  -1
}
@inline(never)
fn cleaned(s: ArgView, t: ArgView) io -> Bool {
  defer { println("done") }
  all i = 0..s.size: s[i] == t[i]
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

@inline(never)
fn pivot_equal(s: ArgView, lo: Int, hi: Int, pivot: Int, seed: Int) -> Int {
  var total = seed
  for j in lo..hi {
    if s[j] == s[pivot] { total += 3 }
  }
  total
}
@inline(never)
fn pivot_greater(s: ArgView, pivot: Int) -> Int {
  count j = s.size: s[pivot] < s[j]
}
@inline(never)
fn pivot_prefix(s: ArgView, hi: Int, pivot: Int, seed: Int) -> Int {
  var total = seed
  for j in 0..hi {
    if s[j] == s[pivot] { total += 3 }
  }
  total
}

// The outer comparison bounds i on entry only. After the steps neither
// a nested scan up to i nor a lower-bound test can prove an upper bound.
@inline(never)
fn advanced_bound(s: ArgView, pivot: Int) -> Int {
  var i = 0
  var total = 0
  while i < s.size {
    i += 1
    i += 1
    i += 1
    total += count j = 0..i: s[j] == s[pivot]
  }
  total
}
@inline(never)
fn advanced_offset(s: ArgView) -> Int {
  var i = 0
  var total = 0
  while i < s.size {
    if s[i] == 97 { i += 2 }
    i += 1
    if i >= 1 { total += s[i-1] }
  }
  total
}
@inline(never)
fn advanced_add(s: ArgView) -> Int {
  var i = 0
  while i < s.size {
    if s[i] == 97 { i += 9223372036854775807 }
    return i + 1
  }
  0
}

@inline(never)
fn zero_prefixes(s: ArgView, seed: Int, initial: Int) -> Int {
  var total = seed
  var hits = initial
  for i in 0..s.size {
    total += s[i] - 97
    if total == 0 { hits++ }
  }
  hits ^ total
}
@inline(never)
fn trimmed_prefixes(s: ArgView) -> Int {
  var total = 1
  var hits = 0
  for i in 1..s.size-1 {
    total = total + (s[i] - 97)
    if total != 0 { hits = hits + 1 }
  }
  hits ^ total
}
@inline(never)
fn prefix_reset(s: ArgView) -> Int {
  var total = 0
  var hits = 0
  for i in 0..s.size {
    total += s[i] - 97
    if total == 0 { hits++; total = 1 }
  }
  hits
}
@inline(never)
fn fold_bytes(s: ArgView) -> Int {
  var v = 65536
  for i in 0..s.size { v = (v * 31 + s[i]) % 65537 }
  v
}
@inline(never)
fn fold_saved(s: ArgView) -> Int {
  let n = s.size
  var v = 1
  for i in 0..n { v = (v * 7 + s[i]) % 101 }
  v + n
}
@inline(never)
fn fold_pair(s: ArgView) -> Int {
  var v = 0
  for i in 0..s.size { v = (v * 1000 + s[i]) % 1000003 }
  v
}
@inline(never)
fn fold_changed(s: ArgView, seed: Int) -> Int {
  var v = 0
  if s.size > 0 { v = seed }
  for i in 0..s.size { v = (v * 31 + s[i]) % 65537 }
  v
}

// Leading & trailing PROT_NONE guard pages around lengths 0..=96
fn page_guards(original: ArgView, past_end: Bool) unsafe io {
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
    if past_end && n == 20 { println("{advanced_bound(view, 0)}"); return }
    var expected = 65536
    for _ in 0..n { expected = (expected * 31 + 97) % 65537 }
    assert fold_bytes(view) == expected
    assert zero_prefixes(view, 0, 0) == n
    assert trimmed_prefixes(view) == ((if n > 2 { n - 2 } else { 0 }) ^ 1)
    for k in 0..=n {
      assert pivot_equal(view, k, n, n - 1, -7) == 3 * (n-k) - 7
      assert pivot_prefix(view, k, n - 1, -7) == 3 * k - 7
      assert relative_equal(view, k)
      assert suffix_equal(view, k)
      assert !offset_diff(view, view, n - k, k)
      assert prefix_equal(view, view, k)
      assert relative_two(view, view, k)
      assert suffix_two(view, view, k)
    }
    // The short operand ends at an unreadable page. A differing first
    // byte must short-circuit even if the nominal range spans a word.
    if n > 0 && n < 8 {
      var longer = original
      store_u64(addr_of(longer), 0usize, to_u64(base))
      store_u64(addr_of(longer), 8usize, 24u64)
      store_u8(ptr, to_usize(4096-n), 98u8)
      assert !prefix_equal(view, longer, 8) && !prefix_equal(longer, view, 8)
      assert !relative_two(longer, view, 16) && !suffix_two(view, longer, 8)
      assert offset_diff(view, longer, 0, 8) && offset_diff(longer, view, 0, 8)
      store_u8(ptr, to_usize(4096-n), 97u8)
    }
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
    // No repeated bytes: the search reaches the exclusive limit on
    // every iteration, even on the last vector against the guard page.
    for k in 0..n { store_u8(ptr, to_usize(4096-n+k), to_u8(255-k)) }
    assert first_duplicate(view) == -1
    assert bigrams_q39(view) == (if n > 0 { n - 1 } else { 0 })
    if n > 1 {
      for k in 0..n-1 {
        store_u8(ptr, 4095usize, to_u8(255-k))
        assert first_duplicate(view) == (n - 1) * 1000 + k
        assert pivot_prefix(view, k, n - 1, 0) == 0
        assert pivot_prefix(view, k + 1, n - 1, 0) == 3
      }
    }
    for k in 0..n { store_u8(ptr, to_usize(4096-n+k), 97u8) }
    // Leading guard: starts immediately at base (page + 4096)
    store_u64(addr_of(view), 0usize, to_u64(base))
    assert fold_bytes(view) == expected
    assert zero_prefixes(view, 0, 8) == n + 8
    assert pivot_equal(view, 0, n, 0, 5) == 3 * n + 5
    // A single changed lane must be counted exactly once. For a short
    // suffix the same physical load may include bytes before the start;
    // those lanes must be ignored even when they match the pivot.
    for lane in 0..n {
      store_u8(ptr, to_usize(lane), 255u8)
      assert pivot_greater(view, 0) == (if lane == 0 { 0 } else { 1 })
      assert pivot_equal(view, 0, n, lane, -1) == 2
      assert pivot_equal(view, lane, n, lane, -1) == 2
      assert pivot_equal(view, lane + 1, n, lane, -1) == -1
      assert pivot_equal(view, 1, lane, lane, -1) == -1
      store_u8(ptr, to_usize(lane), 97u8)
    }
    assert relative_equal(view, 0)
    assert suffix_equal(view, n)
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
    assert mixed17_count(s) == disjoint16_count(s) + (count c = s: c == 160)
    let text = s.to_string()
    let v = if text.len() >= 2usize { text.view(1usize, text.len() - 1usize) } else { text.view(0usize, text.len()) }
    println("{vowels(s)} {vowels_for(s)} {whitespace_count(s)} {punct_count(s)} {empty_set_count(s)} {single_set_count(s)} {eight_set_count(s)} {hex22_count(s)} {disjoint16_count(s)} {oob_lit_only(s)} {oob_lit_mixed(s)} {range_in_count(s)} {match_vowels(s)} {vowels_helper(s)} {vowels_str(text)} {vowels_view(v)}")
    println("{first_vowel(s)} {has_whitespace(s)} {skip_whitespace(s)} {identifier_q22(s)} {identifier_all(s)} {signed_digits(s)} {ident_find_bad_pos(s)} {ident_range(s, 0, s.size)} {ident_str_usize(text)} {zero_always_hit(s)} {zero_always_miss(s)} {bigrams_q39(s)} {bigrams_explicit(s)} {bigrams_str(text)} {live_xmm_all(s, 5)}")
    return
  }
  if mode == 1 || mode == 32 {
    unsafe { page_guards(s, mode == 32) }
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
  if mode == 8 {
    let t = arg_view(3usize) else { return }
    let k = (arg_view(4usize) else { return }).parse_int().unwrap_or(0)
    let n = (arg_view(5usize) else { return }).parse_int().unwrap_or(0)
    println("{relative_equal(s, k)} {suffix_equal(s, n)} {suffix_string(s.to_string(), to_usize(n))}")
    println("{offset_diff(s, t, k, n)} {prefix_equal(s, t, n)} {mismatch_position(s, t, n)}")
    return
  }
  if mode == 9 { println("{relative_equal(s, -1)}"); return }
  if mode == 10 { println("{suffix_equal(s, s.size + 1)}"); return }
  if mode == 11 { println("{offset_diff(s, s, -1, 8)}"); return }
  if mode == 12 { println("{doubled_equal(s, 8)}"); return }
  if mode == 13 { println("{prefix_equal(s, s, s.size + 1)}"); return }
  if mode == 14 { println("{suffix_string(s.to_string(), s.len() + 1usize)}"); return }
  if mode == 15 {
    let t = arg_view(3usize) else { return }
    let result = cleaned(s, t)
    println("{result}")
    return
  }
  if mode == 16 {
    assert relative_equal(s, Int.max)
    assert suffix_equal(s, Int.min)
    assert !offset_diff(s, s, Int.max, -1)
    assert prefix_equal(s, s, Int.min)
    return
  }
  if mode == 17 { println("{offset_diff(s, s, Int.max, 8)}"); return }
  if mode == 18 {
    let t = arg_view(3usize) else { return }
    println("{strided(s,t,8)} {relative_two(s,t,0)} {suffix_two(t,s,8)}")
    return
  }
  if mode == 19 {
    let t = arg_view(3usize) else { return }
    println("{relative_two(s,t,0)}")
    return
  }
  if mode == 20 {
    let t = arg_view(3usize) else { return }
    println("{suffix_two(t,s,8)}")
    return
  }
  if mode == 21 { println("{pivot_equal(s, 0, s.size, s.size, 0)}"); return }
  if mode == 22 { println("{pivot_equal(s, 0, s.size + 1, 0, 0)}"); return }
  if mode == 23 { println("{pivot_equal(s, -1, s.size, 0, 0)}"); return }
  if mode == 24 { println("{pivot_equal(s, 0, s.size, 0, Int.max-48)}"); return }
  if mode == 25 {
    assert pivot_equal(s, 10, 2, -1, Int.min) == Int.min
    assert pivot_equal(s, 0, s.size, 0, Int.max-48) == Int.max
    assert pivot_prefix(s, 0, -1, Int.max) == Int.max
    assert pivot_prefix(s, -1, s.size, Int.min) == Int.min
    assert pivot_prefix(s, 5, 0, Int.max-15) == Int.max
    assert pivot_equal(s, 11, 16, 0, Int.max-15) == Int.max
    assert pivot_equal(s, Int.max, 16, -1, Int.max) == Int.max
    assert pivot_equal(s, 16, 16, s.size, Int.min) == Int.min
    return
  }
  if mode == 26 { println("{pivot_prefix(s, 3, s.size, 0)}"); return }
  if mode == 27 { println("{pivot_prefix(s, 5, 0, Int.max-14)}"); return }
  if mode == 28 { println("{pivot_prefix(s, s.size+1, 0, 0)}"); return }
  if mode == 29 { println("{pivot_equal(s, 11, 16, 0, Int.max-14)}"); return }
  if mode == 30 { println("{pivot_equal(s, 11, 16, -1, 0)}"); return }
  if mode == 31 { println("{pivot_equal(s, 16, 18, 0, 0)}"); return }
  if mode == 33 { println("{advanced_bound(s, 0)}"); return }
  if mode == 34 { println("{advanced_offset(s)}"); return }
  if mode == 35 { println("{advanced_add(s)}"); return }
  if mode == 36 {
    println("{zero_prefixes(s, 0, 0)} {zero_prefixes(s, 4294967295, 4294967295)} {zero_prefixes(s, -1, 7)}")
    println("{trimmed_prefixes(s)} {prefix_reset(s)} {fold_bytes(s)} {fold_saved(s)} {fold_pair(s)} {fold_changed(s, -65536)}")
    return
  }
  if mode == 37 { println("{zero_prefixes(s, Int.max, 0)}"); return }
  if mode == 38 { println("{zero_prefixes(s, Int.min, 0)}"); return }
  if mode == 39 { println("{zero_prefixes(s, 0, Int.max)}"); return }
  if mode == 40 { println("{fold_changed(s, Int.max)}"); return }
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
      assert mixed17_count(view) == 17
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
    "vowels_str", "vowels_view", "disjoint16_count",
)
SEARCH_SIMD_FNS = (
    "first_vowel", "has_whitespace", "skip_whitespace",
    "identifier_q22", "identifier_all", "signed_digits", "ident_find_bad_pos",
    "ident_range", "ident_str_usize", "zero_always_hit", "zero_always_miss",
    "bigrams_q39", "bigrams_explicit", "bigrams_str", "first_duplicate",
)
DECLINED_FNS = ("mixed17_count",)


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


def check_asm(exe: Path, optimized: bool, simd: bool):
    asm = run([OBJDUMP, "-d", exe])
    assert asm.returncode == 0, asm

    def function(fn):
        m = re.search(rf"^[\da-f]+ <\S*{len(fn)}{fn}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm.stdout, re.M | re.S)
        assert m, fn
        return m[1]

    for fn, mask in (("fold_pair", 1), ("fold_bytes", 3), ("fold_saved", 7), ("fold_changed", 0)):
        body = function(fn)
        # The unsigned multiply is shared between full batches and the
        # tail. The modified seed must retain the checked scalar loop.
        boundary = re.findall(r"\btest\s+\$0x([137]),%[a-z0-9]+", body)
        assert boundary == ([str(mask)] if optimized and mask else []), (fn, body)
        if optimized and mask:
            assert len(re.findall(r"\bmul\s+", body)) == 1, (fn, body)
    for fn in ("zero_prefixes", "trimmed_prefixes", "prefix_reset"):
        body = function(fn)
        batched = re.search(r"\bshr\s+\$0x20,%rcx", body) and len(re.findall(r"\badc\s+", body)) >= 4
        assert bool(batched) == (simd and fn != "prefix_reset"), (fn, simd, body)
    for fn in ("pivot_equal", "pivot_greater", "pivot_prefix"):
        body = function(fn)
        masked = re.search(r"\bmovdqu\s+(0x1)?\(%r10,%rdx,1\),%xmm5", body)
        assert bool(masked) == simd, (fn, simd, body)
        if simd:
            assert bool(masked[1]) == (fn == "pivot_equal"), body
            assert re.search(r"\bpandn?\s+%xmm5,%xmm0", body), body
            assert re.search(r"\bsub\s+\$0x10,%rdx\n[^\n]*\bja\s+", body), body
            if fn == "pivot_prefix":
                assert re.search(r"\bcmpq?\s+\$0x10,(?:%rsi|-0x[0-9a-f]+\(%rbp\))", body), body
            if fn == "pivot_equal":
                assert re.search(r"\bcmp\s+\$0x10,%rcx\n[^\n]*\bjl\s+", body), body
                assert re.search(r"\bmovdqu\s+\(%rax,%rcx,1\),%xmm0", body), body
                assert re.search(r"\bpxor\s+%xmm4,%xmm5", body), body
    for fn in ("relative_equal", "suffix_equal", "prefix_equal", "offset_diff", "suffix_string",
               "relative_two", "suffix_two", "strided", "doubled_equal", "cleaned", "mismatch_position"):
        body = function(fn)
        probe = re.search(r"\bcmp\s+\(%r(?:di|dx)\),%rax", body)
        assert bool(probe) == (simd and fn not in ("strided", "doubled_equal", "cleaned", "mismatch_position")), (fn, simd, body)
    for fn in (*COUNT_SIMD_FNS, *SEARCH_SIMD_FNS, *DECLINED_FNS):
        body = function(fn)
        if fn in COUNT_SIMD_FNS:
            has_sum = "psadbw" in body and "paddq" in body
            has_mask = "pmovmskb" in body and "popcnt" in body and "_SW_byte_cpu" in body
            assert (has_sum or has_mask) == simd, (fn, simd, body)
            if not simd:
                assert not any(op in body for op in ("psadbw", "pmovmskb", "popcnt")), (fn, body)
            if simd and fn == "disjoint16_count":
                assert "_SW_byte_cpu" in body and "pshufb" in body and "vpshufb" in body, body
            if simd and fn in ("vowels", "vowels_for", "whitespace_count", "hex22_count", "match_vowels"):
                assert "pcmpeqb" in body, (fn, body)
        elif fn in SEARCH_SIMD_FNS:
            assert ("pmovmskb" in body) == simd, (fn, simd, body)
            if simd and fn in ("first_duplicate", "bigrams_q39", "bigrams_explicit"):
                assert re.search(r"\bcmova\s+%rcx,%r\w+", body), (fn, body)
            if simd and fn in ("identifier_q22", "identifier_all", "bigrams_q39", "bigrams_explicit"):
                assert "pcmpeqb" in body, (fn, body)
        else:
            assert "psadbw" not in body and "pmovmskb" not in body, (fn, body)

    if simd:
        # Confirm q39 / bigrams_explicit elided redundant `cmp $0x1, %r8` and `cmp -0x8(%rbp), %rcx`
        for fn in ("bigrams_q39", "bigrams_explicit"):
            body = function(fn)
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
    assert "mixed17_count" not in by_fn, by_fn["mixed17_count"]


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


def prefix_oracle(data):
    def hits(seq, total, count, invert=False, reset=False):
        for b in seq:
            total += b - 97
            if (total == 0) != invert:
                count += 1
                if reset:
                    total = 1
        return count if reset else count ^ total

    def fold(v, m, d):
        for b in data:
            term = m * v + b
            v = abs(term) % d * (-1 if term < 0 else 1)
        return v

    return (f"{hits(data, 0, 0)} {hits(data, 2**32-1, 2**32-1)} {hits(data, -1, 7)}\n"
            f"{hits(data[1:-1], 1, 0, invert=True)} {hits(data, 0, 0, reset=True)} "
            f"{fold(65536, 31, 65537)} {fold(1, 7, 101) + len(data)} {fold(0, 1000, 1000003)} "
            f"{fold(-65536 if data else 0, 31, 65537)}\n").encode()


def run_suite(exe: Path, src: Path, runner=None, check_traps=True):
    prefix = [runner, str(exe)] if runner else [str(exe)]
    for k in (0, 1, 7, 8, 9, 16):
        for lane in (0, 3, 7, 8, 12, 23, 24):
            s = bytearray(b"a" * 24)
            if lane < 24:
                s[lane] = 255
            n = len(s) - k
            t = b"a" * 24
            equal = s[k:] == s[:n]
            mismatch = next((i for i in range(n) if s[i] != t[i]), -1)
            want = (f"{equal} {equal} {equal}\n"
                    f"{s[:n] != t[k:]} {s[:n] == t[:n]} {mismatch}\n").lower().encode()
            result = subprocess.run([*prefix, "8", bytes(s), t, str(k), str(n)], capture_output=True, timeout=10)
            assert (result.returncode, result.stdout, result.stderr) == (0, want, b""), (k, lane, result)
    for k in (1, 5, 9):
        s = b"0123456789abcdefghijklmnop"
        t = b"!" * k + s
        result = subprocess.run([*prefix, "8", s, t, str(k), "17"], capture_output=True, timeout=10)
        assert (result.returncode, result.stdout, result.stderr) == (0, b"false false false\nfalse false 0\n", b""), result
    # A mismatch before a later invalid position must still short-circuit.
    short = subprocess.run([*prefix, "8", b"abcdefgh", b"z", "0", "8"], capture_output=True, timeout=10)
    assert (short.returncode, short.stdout, short.stderr) == (0, b"true true true\ntrue false 0\n", b""), short
    clean = subprocess.run([*prefix, "15", b"a" * 16, b"b" * 16], capture_output=True, timeout=10)
    assert (clean.returncode, clean.stdout, clean.stderr) == (0, b"done\nfalse\n", b""), clean
    empty = subprocess.run([*prefix, "16", b"a" * 16], capture_output=True, timeout=10)
    assert (empty.returncode, empty.stdout, empty.stderr) == (0, b"", b""), empty
    for lane in range(8):
        t = b"a" * lane + b"Z" + b"a" * (7-lane)
        p = subprocess.run([*prefix, "18", b"a" * 8, t], capture_output=True, timeout=10)
        want = b"true false false\n" if lane % 2 else b"false false false\n"
        assert (p.returncode, p.stdout, p.stderr) == (0, want, b""), (lane, p)
    for data in test_inputs():
        p = subprocess.run([*prefix, "0", data], capture_output=True, timeout=10)
        want = oracle(data).encode()
        assert (p.returncode, p.stdout, p.stderr) == (0, want, b""), (data[:24], len(data), p, want)
    for data in [b"`baab``aab" * 9, b"\xff" * 4097, bytes(range(1, 256)),
                 *(b"ab`a`bba"[:n] for n in range(9)), *(b"`b" * n for n in (5, 7, 8, 9, 32, 33))]:
        p = subprocess.run([*prefix, "36", data], capture_output=True, timeout=10)
        want = prefix_oracle(data)
        assert (p.returncode, p.stdout, p.stderr) == (0, want, b""), (len(data), p, want)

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

    p = subprocess.run([*prefix, "25", b"a" * 16 + b"b"], capture_output=True, timeout=10)
    assert (p.returncode, p.stdout, p.stderr) == (0, b"", b""), p
    for n in (0, 3, 15, 18, 96):
        p = subprocess.run([*prefix, "33", b"a" * n], capture_output=True, timeout=10)
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{n * (n // 3 + 1) // 2}\n".encode(), b""), p
    if not check_traps:
        return

    for mode, data, fn, site in (
        ("37", b"aaabaaaa", "zero_prefixes", "total +="),
        ("38", b"aaaa`aaa", "zero_prefixes", "total +="),
        ("39", b"b`aaaaaa", "zero_prefixes", "hits++"),
        ("40", b"aaaaaaaa", "fold_changed", "v * 31"),
    ):
        p = subprocess.run([*prefix, mode, data], capture_output=True, timeout=10)
        assert p.returncode == 101 and not p.stdout and b"overflow" in p.stderr, p
        assert f"{fn} ({src}:{fn_line(fn, site)})".encode() in p.stderr, p
    for mode, fn in (("24", "pivot_equal"), ("27", "pivot_prefix"), ("29", "pivot_equal")):
        p = subprocess.run([*prefix, mode, b"a" * 17], capture_output=True, timeout=10)
        assert p.returncode == 101 and not p.stdout and b"overflow" in p.stderr, p
        assert f"{fn} ({src}:{fn_line(fn, 'total += 3')})".encode() in p.stderr, p
    p = subprocess.run([*prefix, "14", b"a" * 16], capture_output=True, timeout=10)
    assert p.returncode == 101 and not p.stdout and b"overflow" in p.stderr, p
    assert f"suffix_string ({src}:{fn_line('suffix_string', 's.len() - n')})".encode() in p.stderr, p
    p = subprocess.run([*prefix, "35", b"a"], capture_output=True, timeout=10)
    assert p.returncode == 101 and not p.stdout and b"overflow" in p.stderr, p
    assert f"advanced_add ({src}:{fn_line('advanced_add', 'return i + 1')})".encode() in p.stderr, p

    # OOB traps: must preserve exact panic and line!
    for args, fn, site in (
        (["3", b"a" * 40, "-1", "40"], "ident_range", "let x = s[i]"),
        (["3", b"a" * 40, "0", "41"], "ident_range", "let x = s[i]"),
        (["4", b"a" * 40], "bigrams_zero_j_trap", "if s[i] == s[j] && s[i - 1] == s[j - 1]"),
        (["5", b"a" * 40], "bigrams_bad_hi_trap", "all j = 1..hi: s[hi] != s[j] || s[hi - 1] != s[j - 1]"),
        (["6", b"a" * 40], "bigrams_incl_outer_trap", "if s[i] == s[j] && s[i - 1] == s[j - 1]"),
        (["9", b"a" * 16], "relative_equal", "s[i - start]"),
        (["10", b"a" * 16], "suffix_equal", "s[s.size - n + i]"),
        (["11", b"a" * 16], "offset_diff", "t[i + offset]"),
        (["12", b"a" * 8], "doubled_equal", "s[i + i]"),
        (["13", b"a" * 16], "prefix_equal", "s[i] == t[i]"),
        (["17", b"a" * 16], "offset_diff", "t[i + offset]"),
        (["19", b"a" * 8, b"a" * 7], "relative_two", "t[i-start]"),
        (["20", b"a" * 8, b"a" * 7], "suffix_two", "t[t.size-n+i]"),
        (["21", b"a" * 33], "pivot_equal", "s[pivot]"),
        (["22", b"a" * 33], "pivot_equal", "s[j]"),
        (["23", b"a" * 33], "pivot_equal", "s[j]"),
        (["26", b"a" * 17], "pivot_prefix", "s[pivot]"),
        (["28", b"a" * 17], "pivot_prefix", "s[j]"),
        (["30", b"a" * 17], "pivot_equal", "s[pivot]"),
        (["31", b"a" * 17], "pivot_equal", "s[j]"),
        (["33", b"a"], "advanced_bound", "s[j]"),
        (["33", b"a" * 20], "advanced_bound", "s[j]"),
        (["34", b"a" * 20], "advanced_offset", "s[i-1]"),
        *([(["32", b"x"], "advanced_bound", "s[j]")] if runner is None else []),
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
            optimized = "--release" in flags
            check_asm(exe, optimized, optimized and "--no-simd" not in flags)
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
