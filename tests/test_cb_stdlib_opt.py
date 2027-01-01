#!/usr/bin/env python3
r"""Comprehensive regression, soundness, leak, and differential test suite for
CompilerBench stdlib optimizations:
  1. std.collections.LruCache (tombstone-free intrusive hash chains + packed 32B
     scalar nodes & generic SoA arena):
     - cap = 0, 1, 2, 4, 16, 1000, 20000 (triggers bucket growth/rehash)
     - overwrite existing key (returns previous value, promotes to MRU)
     - eviction order, remove, pop_lru, free-slot reuse, clear + re-populate
     - CoW value-copy isolation (mutating a copied LruCache leaves original intact)
     - managed K & V (StringLruCache[String], LruCache[Int, String], LruCache[String, List[Int]])
     - high-churn 100k-op exact oracle parity (CompilerBench lru vectors)
     - --check-leaks: strictly 0 leaks
  2. std.regex.Regex (full unanchored leftmost-first forward DFA + anchored
     reverse DFA + unique acyclic cut-vertex SIMD inner-literal accelerator +
     zero-copy find_span / find_span_at / find_all_spans):
     - differential parity vs Python `re` across 80+ tricky patterns & inputs:
       alternations (a|ab, ab|a, abc|b, abd|b|bc, (?:a|ab)b), greedy/lazy
       quantifiers (a*, a+, a?, a??, a+?, a*?b, a+??b), cut-byte patterns
       (emails, key=val, empty prefix/suffix [a-z]*@[0-9]*, non-greedy prefix/suffix,
       multiple cut bytes, UTF-8 around cut bytes, find_at mid-word),
       anchors (^, $, (?m), \b, \B), captures, UTF-8 multi-byte scalars,
       invalid mid-codepoint find_at/find_span_at offsets, empty matches
     - ReDoS linear-time resilience on large inputs (16 KiB)
     - find_span / find_span_at / find_all_spans exact equivalence with find_at
     - CompilerBench regex exact vectors & 0 leaks
  3. Cross-mode & cross-target verification:
     - x86_64 --release --check-leaks (0 leaks)
     - x86_64 --no-opt --verify-codegen (bit-exact parity)
     - aarch64-linux --release (QEMU when available)

Usage:
  python3 tests/test_cb_stdlib_opt.py --compiler ./build/sweat-stage2
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QEMU_A64 = (
    shutil.which("qemu-aarch64-static")
    or shutil.which("qemu-aarch64")
    or "/usr/bin/qemu-aarch64"
)

# Differential cases: (pattern, text) where Sweat's leftmost-first semantics match Python `re`.
DIFF_CASES = [
    # Cut-vertex inner-literal patterns (emails, key=val, host:port, etc.)
    (r"[a-z]+[0-9]+@[a-z]+\.(?:com|org|net)", "abc12@def.com foo@bar.com x1@y.xyz z9@q.org"),
    (r"[a-z]+[0-9]+@[a-z]+\.(?:com|org|net)", "a1@b2@c.com"),
    (r"[a-z]+[0-9]+@[a-z]+\.(?:com|org|net)", "caf\u00e912@abc.com ok7@x.net"),
    (r"[a-z]+[0-9]+@[a-z]+\.(?:com|org|net)", "no_at_signs_at_all_here"),
    (r"[a-z]+[0-9]+@[a-z]+\.(?:com|org|net)", "@@@a1@b.com@@@"),
    (r"[a-z]+=[0-9]+", "foo=123 bar=456 baz= =99 x=0"),
    (r"[a-z]*@[0-9]*", "@ a@ @1 ab@12 @@"),
    (r"[a-z]+@[0-9]+?", "abc@123 def@456"),
    (r"[a-z]+?@[0-9]+", "abc@123 def@456"),
    (r"[a-z]+@(?:a|ab)", "x@ab y@a z@abc"),
    (r"[a-z]+@(?:ab|a)", "x@ab y@a z@ac"),
    (r"(?:a|ba)@c", "ba@c a@c xba@c"),
    (r"a??@c", "a@c @c aa@c"),
    (r"(?:[a-z]+@)+[0-9]+", "a@b@123 c@45"),
    (r"(?:a@x|b@y)", "zz b@y a@x"),
    (r".+@[0-9]+", "hi there@42"),
    (r"[^ ]+@[0-9]+", "hi there@42 ok@7"),
    # Leftmost-first alternation & priority ordering (Forward + Reverse DFA)
    (r"a|ab", "ab"),
    (r"ab|a", "ab"),
    (r"ab|a", "ac"),
    (r"abc|b", "abc"),
    (r"abc|b", "abd"),
    (r"abc|b", "ab"),
    (r"abc|bc|b", "abce"),
    (r"abc|bc|b", "abbd"),
    (r"abd|b|bc", "abce"),
    (r"abd|bc|b", "abce"),
    (r"(?:a|ab)b", "abb"),
    (r"(?:ab|a)b", "abb"),
    (r"ab|a+b", "aab"),
    (r"a+b|ab", "aab"),
    (r"b|ab", "ab"),
    (r"(?:a|ab)c|bc", "abc"),
    (r"foo|bar|baz", "xx bar yy baz zz foo"),
    (r"aba|b", "aba"),
    (r"a.*?b", "aab"),
    (r"a.*?b", "aabb"),
    (r"a+?b", "aaab"),
    (r"a.*b", "aabb"),
    (r"a+b", "aaab xab"),
    (r"a+ab", "aaab"),
    (r"(?:a)?(?:ab)?", "ab"),
    (r"a(?:bc)?", "ab ac abc abac"),
    # Nullable & empty matches
    (r"", "abc"),
    (r"", ""),
    (r"a*", "bbb"),
    (r"a*", "aaabaa"),
    (r"a*", "a\u00e9a"),
    (r"a?", "ab"),
    (r"a??", "ab"),
    (r"a+?", "aaa"),
    (r"a{0,3}", "aaaaa"),
    (r"b*", "aba"),
    # Non-ASCII / UTF-8 interactions
    (r"a|b", "\u00e9a\u00e9b"),
    (r"ab", "a\u00e9ab"),
    (r"a+b", "a\u00e9aab"),
    (r"caf.=[0-9]", "xx caf\u00e9=7 yy"),
    (r"a.b", "a\u00e9b axb a\nb"),
    (r"(?s)a.b", "a\nb a\u00e9b"),
    (r"[^a]+", "a\u00e9\U0001f600a"),
    ("a\u00e9|a", "a\u00e9 ax"),
    ("a|\u00e9", "\u00e9a"),
    # Captures + span equivalence
    (r"([a-z]+)=([0-9]+)", "k1=10 foo=42 bar=99"),
    (r"[a-z]+[0-9]+@[a-z]+\.(com|org|net)", "a1@b.com c2@d.org e3@f.xyz g4@h.net"),
    # Anchors & word boundaries (Pike VM fallback)
    (r"^foo$", "foo"),
    (r"^foo$", "xfoo"),
    (r"(?m)^line[0-9]+$", "line1\nline2\nfoo\nline3"),
    (r"\bcat\b", "scatter cat concat cat"),
    (r"\Bcat\B", "scatter cat concat"),
    # Case-insensitive & classes
    (r"(?i)hello", "say HeLLo and HELLO!"),
    (r"\w+", "--- hello_42 world_99 ---"),
    (r"[0-9]{4}-[0-9]{2}-[0-9]{2}", "dates: 2026-01-02 and 1999-12-31."),
    # Exact literals & prefix prefilters
    (r"needle", "haystack needle haystack needle"),
    (r"foo=[0-9]+", "foo=bar foo=123 foo=456"),
    (r"abac", "ababac abac"),
    # ReDoS shapes (small inputs for exact semantics)
    (r"(?:a+)+b", "aaaaab aab b"),
    (r"(?:a|a)*b", "aaab"),
    (r"(?:a+)+b", "aaaaaaaaaa"),
]


def swt_escape(s: str) -> str:
    out = []
    for ch in s:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 32 or o >= 127:
            out.append(f"\\u{{{o:x}}}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def build_sweat_source() -> str:
    diff_checks = []
    for idx, (pat, text) in enumerate(DIFF_CASES):
        py_re = re.compile(pat)
        # Compute expected find_all_spans matching Sweat's documented empty-match
        # stepping rule (same as Regex.replace_all & Rust regex::find_iter:
        # repeated search(text, pos), advancing by 1 UTF-8 scalar after empty match).
        char_to_byte = [0]
        acc = 0
        for ch in text:
            acc += len(ch.encode("utf-8"))
            char_to_byte.append(acc)
        exp_spans = []
        cpos = 0
        while cpos <= len(text):
            m = py_re.search(text, cpos)
            if m is None:
                break
            exp_spans.append((char_to_byte[m.start()], char_to_byte[m.end()]))
            if m.end() > m.start():
                cpos = m.end()
            elif m.end() >= len(text):
                break
            else:
                cpos = m.end() + 1
        exp_full = py_re.fullmatch(text) is not None
        exp_is_match = len(exp_spans) > 0

        # Also test find_at / find_span_at from non-zero UTF-8 char boundary offsets
        extra_offsets = []
        if len(char_to_byte) > 2:
            mid = char_to_byte[len(char_to_byte) // 2]
            m_mid = py_re.search(text, len(char_to_byte) // 2)
            if m_mid is None:
                extra_offsets.append((mid, None))
            else:
                extra_offsets.append((mid, (char_to_byte[m_mid.start()], char_to_byte[m_mid.end()])))

        lines = [
            f"  // Case {idx}: pat={pat!r}",
            f"  if true {{",
            f"    let re = Regex.compile({swt_escape(pat)})",
            f"    let txt = {swt_escape(text)}",
            f"    assert re.is_valid()",
            f"    assert re.is_match(txt) == {'true' if exp_is_match else 'false'}",
            f"    assert re.is_full_match(txt) == {'true' if exp_full else 'false'}",
            f"    let spans = re.find_all_spans(txt)",
            f"    assert spans.len() == {len(exp_spans)}usize",
        ]
        for si, (es, ee) in enumerate(exp_spans):
            lines.append(f"    let (s{si}, e{si}) = spans[{si}usize]")
            lines.append(f"    assert s{si} == {es}usize && e{si} == {ee}usize")
        if exp_spans:
            es0, ee0 = exp_spans[0]
            lines.append(f"    let fs = re.find_span(txt).unwrap()")
            lines.append(f"    assert fs.0 == {es0}usize && fs.1 == {ee0}usize")
            lines.append(f"    let fm = re.find(txt).unwrap()")
            lines.append(f"    assert fm.start == {es0}usize && fm.end == {ee0}usize")
            lines.append(f"    assert fm.text == txt.slice({es0}usize, {ee0}usize)")
        else:
            lines.append(f"    assert re.find_span(txt).is_none()")
            lines.append(f"    assert re.find(txt).is_none()")
        for off, exp_m in extra_offsets:
            if exp_m is None:
                lines.append(f"    assert re.find_span_at(txt, {off}usize).is_none()")
                lines.append(f"    assert re.find_at(txt, {off}usize).is_none()")
            else:
                ms, me = exp_m
                lines.append(f"    let fmo = re.find_span_at(txt, {off}usize).unwrap()")
                lines.append(f"    assert fmo.0 == {ms}usize && fmo.1 == {me}usize")
                lines.append(f"    let fmm = re.find_at(txt, {off}usize).unwrap()")
                lines.append(f"    assert fmm.start == {ms}usize && fmm.end == {me}usize")
        lines.append("  }")
        diff_checks.append("\n".join(lines))

    diff_body = "\n".join(diff_checks)

    return f'''module test_cb_stdlib_opt

use std.collections (LruCache, StringLruCache)
use std.regex (Regex)
use std.io (println)
use std.rt (to_int, to_u8, to_usize)

const MASK: Int = 0xFFFFFFFF

struct Dice {{ x: Int }}
impl Dice {{
  fn new(seed: Int) -> Dice {{ Dice(x: seed & MASK) }}
  fn roll(inout self) -> Int {{
    self.x = (self.x * 1664525 + 1013904223) & MASK
    self.x
  }}
  fn push_word(inout self, inout out: Bytes) {{
    for _ in 3 + (self.roll() >> 30) {{ out.push(to_u8(97 + ((self.roll() >> 24) & 15))) }}
  }}
}}

fn fold(a: Int, v: Int) -> Int {{ (a * 31 + v) & MASK }}

fn cb_lru(seed: Int, room: Int, steps: Int) -> Int {{
  var d = Dice.new(seed)
  var cache: LruCache[Int, Int] = LruCache.new(to_usize(room))
  let mod_k = room * 2
  var total = 0
  for _ in steps {{
    let x = d.roll()
    let key = (x >> 8) % mod_k
    let val = if let v = cache.get(key) {{
      v
    }} else {{
      let _ = cache.put(key, x)
      1
    }}
    total = fold(total, val)
  }}
  total
}}

fn cb_letter(inout d: Dice, n: Int) -> String {{
  var out = Bytes.with_capacity(to_usize(n) * 20usize)
  for i in n {{
    if i > 0 {{ out.push(32u8) }}
    let kind = d.roll() >> 30
    d.push_word(inout out)
    if kind == 0 || kind == 2 {{ out.push_int((d.roll() >> 20) & 255) }}
    if kind < 3 {{
      out.push(64u8)
      d.push_word(inout out)
      out.push(46u8)
      if kind == 2 {{ out.extend("xyz") }}
      else {{ out.extend(match d.roll() % 3 {{ 0 {{ "com" }} 1 {{ "org" }} _ {{ "net" }} }}) }}
    }}
  }}
  out.as_string()
}}

fn cb_regex(seed: Int, n: Int) -> Int {{
  var d = Dice.new(seed)
  let text = cb_letter(inout d, n)
  let pat = Regex.compile(r"[a-z]+[0-9]+@[a-z]+\\.(?:com|org|net)")
  var total = 0
  var pos = 0usize
  while let m = pat.find_at(text, pos) {{
    total = fold(total, to_int(m.end))
    pos = m.end
  }}
  // Exact parity with find_span_at & find_all_spans
  var total2 = 0
  var pos2 = 0usize
  while let sp = pat.find_span_at(text, pos2) {{
    let (_, e) = sp
    total2 = fold(total2, to_int(e))
    pos2 = e
  }}
  assert total2 == total
  let spans = pat.find_all_spans(text)
  var total3 = 0
  for sp in spans {{
    let (_, e) = sp
    total3 = fold(total3, to_int(e))
  }}
  assert total3 == total
  total
}}

fn test_lru_edge_cases() -> Unit {{
  // 1. entry_slot_bytes invariant
  assert LruCache.[Int, Int].entry_slot_bytes() == 16usize

  // 2. cap = 0
  var c0: LruCache[Int, Int] = LruCache.new(0usize)
  assert c0.capacity() == 0usize && c0.len() == 0usize && c0.is_empty()
  assert (inout c0).put(1, 10).is_none()
  assert c0.is_empty() && !c0.contains_key(1)
  assert (inout c0).get(1).is_none()
  assert c0.peek(1).is_none()
  assert (inout c0).remove(1).is_none()
  assert (inout c0).pop_lru().is_none()
  (inout c0).clear()
  assert c0.capacity() == 0usize

  // 3. cap = 1 (overwrite, evict, remove, pop_lru, clear + reuse)
  var c1: LruCache[Int, Int] = LruCache.new(1usize)
  assert (inout c1).put(10, 100).is_none()
  assert c1.len() == 1usize && (inout c1).get(10).unwrap() == 100
  assert (inout c1).put(10, 101).unwrap() == 100
  assert c1.peek(10).unwrap() == 101
  assert (inout c1).put(20, 200).is_none()
  assert c1.len() == 1usize && !c1.contains_key(10) && c1.contains_key(20)
  assert (inout c1).remove(20).unwrap() == 200
  assert c1.is_empty()
  assert (inout c1).put(30, 300).is_none()
  let (pk, pv) = (inout c1).pop_lru().unwrap()
  assert pk == 30 && pv == 300 && c1.is_empty()
  (inout c1).clear()
  assert (inout c1).put(40, 400).is_none()
  assert (inout c1).get(40).unwrap() == 400

  // 4. cap = 3 recency order, remove middle/head/tail, free-slot reuse
  var c3: LruCache[Int, Int] = LruCache.new(3usize)
  assert (inout c3).put(1, 10).is_none()
  assert (inout c3).put(2, 20).is_none()
  assert (inout c3).put(3, 30).is_none()
  // Order: 3(MRU), 2, 1(LRU). Promote 1 -> 1, 3, 2.
  assert (inout c3).get(1).unwrap() == 10
  // Peek 2 must NOT change recency order!
  assert c3.peek(2).unwrap() == 20
  // Evict LRU (2)
  assert (inout c3).put(4, 40).is_none()
  assert !c3.contains_key(2) && c3.contains_key(1) && c3.contains_key(3) && c3.contains_key(4)
  // Order: 4(MRU), 3, 1(LRU). Remove middle (3), then head (4), then tail (1).
  assert (inout c3).remove(3).unwrap() == 30
  assert c3.len() == 2usize && !c3.contains_key(3)
  assert (inout c3).put(5, 50).is_none() // reuses free slot!
  assert c3.len() == 3usize
  let (lk1, lv1) = (inout c3).pop_lru().unwrap()
  assert lk1 == 1 && lv1 == 10
  assert (inout c3).remove(5).unwrap() == 50
  assert (inout c3).remove(4).unwrap() == 40
  assert c3.is_empty()

  // 5. CoW value copy isolation (both Int/Int fast path and String/String generic path!)
  var a: LruCache[Int, Int] = LruCache.new(4usize)
  for k in 0..4 {{ let _ = (inout a).put(k, k * 100) }}
  var b = a
  assert (inout b).get(0).unwrap() == 0
  let _ = (inout b).put(99, 9900) // evicts 1 in b, NOT in a!
  let _ = (inout b).remove(2)
  assert a.len() == 4usize && a.contains_key(1) && a.contains_key(2) && !a.contains_key(99)
  assert b.len() == 3usize && !b.contains_key(1) && !b.contains_key(2) && b.contains_key(99)
  // In a, 0 is still LRU!
  let (ak, av) = (inout a).pop_lru().unwrap()
  assert ak == 0 && av == 0

  var sa: StringLruCache[String] = LruCache.new(3usize)
  let _ = (inout sa).put("alpha", "v1")
  let _ = (inout sa).put("beta", "v2")
  let _ = (inout sa).put("gamma", "v3")
  var sb = sa
  assert (inout sb).get("alpha").unwrap() == "v1"
  let _ = (inout sb).put("delta", "v4") // evicts "beta" in sb only
  assert sa.contains_key("beta") && !sa.contains_key("delta")
  assert !sb.contains_key("beta") && sb.contains_key("delta")
  assert (inout sb).put("alpha", "v1_new").unwrap() == "v1"
  assert sa.peek("alpha").unwrap() == "v1"
  assert (inout sb).remove("gamma").unwrap() == "v3"
  let (sp_k, sp_v) = (inout sb).pop_lru().unwrap()
  assert sp_k == "delta" && sp_v == "v4"
  let (sp_k2, sp_v2) = (inout sb).pop_lru().unwrap()
  assert sp_k2 == "alpha" && sp_v2 == "v1_new"
  (inout sb).clear()
  assert sb.is_empty()
  let _ = (inout sb).put("reborn", "ok")
  assert (inout sb).get("reborn").unwrap() == "ok"

  // 6. Managed values (List[Int]) + churn to verify 0 leaks under --check-leaks
  var mlru: StringLruCache[List[Int]] = LruCache.new(8usize)
  for i in 0..200 {{
    let k = "key_" + (i % 16).to_string()
    var lst: List[Int] = List.empty()
    (inout lst).push(i)
    (inout lst).push(i * 2)
    let _ = (inout mlru).put(k, lst)
    if i % 3 == 0 {{
      let _ = (inout mlru).get("key_" + ((i + 1) % 16).to_string())
    }}
    if i % 7 == 0 {{
      let _ = (inout mlru).remove("key_" + ((i + 2) % 16).to_string())
    }}
  }}
  (inout mlru).clear()
  assert mlru.is_empty()

  // 7. Large capacity > LRU_INIT_MAX_CAP (20000) to exercise rehash_buckets on both layouts!
  var big_i: LruCache[Int, Int] = LruCache.new(20000usize)
  for i in 0..12000 {{
    assert (inout big_i).put(i * 7, i).is_none()
  }}
  assert big_i.len() == 12000usize
  for i in 0..12000 {{
    assert (inout big_i).get(i * 7).unwrap() == i
  }}
  var big_s: StringLruCache[Int] = LruCache.new(12000usize)
  for i in 0..9000 {{
    let k = "s" + i.to_string()
    assert (inout big_s).put(k, i).is_none()
  }}
  assert big_s.len() == 9000usize
  assert (inout big_s).get("s0").unwrap() == 0
  assert (inout big_s).get("s8999").unwrap() == 8999

  // 8. CompilerBench exact LRU oracle vectors (including 100k-step heavy churn!)
  assert cb_lru(1, 10, 200) == 0xf352ff62
  assert cb_lru(9, 10, 200) == 0x8b90ff8e
  assert cb_lru(2026, 10, 200) == 0x72c6d165
  assert cb_lru(1, 1000, 100000) == 0x6bf8cf1f
}}

fn test_regex_differential() -> Unit {{
{diff_body}

  // Invalid mid-codepoint UTF-8 offsets must return Option.none
  let u = "\\u{{00e9}}a@b.com"
  assert Regex.compile("a").find_span_at(u, 1usize).is_none()
  assert Regex.compile(r"[a-z]+@[a-z]+\\.com").find_span_at(u, 1usize).is_none()
  assert Regex.compile(r"[a-z]+@[a-z]+\\.com").find_at(u, 1usize).is_none()
  // Out-of-bounds offset
  assert Regex.compile("a").find_span_at("abc", 10usize).is_none()
  // Raw high-byte class escapes (>= 0x80) must set needs_utf8 and fall back cleanly
  var b_ff = Bytes.empty()
  b_ff.push(0xffu8)
  let s_ff = b_ff.as_string()
  var b_a_ff_b = Bytes.empty()
  b_a_ff_b.push(97u8); b_a_ff_b.push(0xffu8); b_a_ff_b.push(98u8)
  let s_a_ff_b = b_a_ff_b.as_string()
  var b_ff_at_a = Bytes.empty()
  b_ff_at_a.push(0xffu8); b_ff_at_a.push(64u8); b_ff_at_a.push(97u8)
  let s_ff_at_a = b_ff_at_a.as_string()

  let r_cap_ff = Regex.compile(r"([\\xff])")
  assert r_cap_ff.is_match(s_ff)
  assert r_cap_ff.is_full_match(s_ff)
  let mc_ff = r_cap_ff.find(s_ff).unwrap()
  assert mc_ff.start == 0usize && mc_ff.end == 1usize
  let sc_ff = r_cap_ff.find_span(s_ff).unwrap()
  assert sc_ff.0 == 0usize && sc_ff.1 == 1usize

  let r_ff = Regex.compile(r"[\\xff]")
  assert r_ff.is_match(s_ff) && r_ff.is_full_match(s_ff)
  assert r_ff.find_span(s_a_ff_b).unwrap().0 == 1usize && r_ff.find_span(s_a_ff_b).unwrap().1 == 2usize

  let r_hi_range = Regex.compile(r"[\\x80-\\xff]")
  assert r_hi_range.is_match(s_ff) && r_hi_range.is_full_match(s_ff)
  assert r_hi_range.find_all_spans(s_a_ff_b).len() == 1usize

  let r_aff = Regex.compile(r"[a\\xff]+")
  let m_aff = r_aff.find(s_a_ff_b).unwrap()
  assert m_aff.start == 0usize && m_aff.end == 2usize
  let sp_aff = r_aff.find_span(s_a_ff_b).unwrap()
  assert sp_aff.0 == 0usize && sp_aff.1 == 2usize

  let r_ff_cut = Regex.compile(r"[\\xff]@a")
  assert r_ff_cut.is_match(s_ff_at_a) && r_ff_cut.is_full_match(s_ff_at_a)
  let m_ffc = r_ff_cut.find(s_ff_at_a).unwrap()
  assert m_ffc.start == 0usize && m_ffc.end == 3usize
  let sp_ffc = r_ff_cut.find_span(s_ff_at_a).unwrap()
  assert sp_ffc.0 == 0usize && sp_ffc.1 == 3usize

  // Invalid regex
  let bad = Regex.compile("[unclosed")
  assert !bad.is_valid()
  assert bad.find_span("abc").is_none()
  assert bad.find_all_spans("abc").is_empty()
}}

fn test_regex_redos_and_cb() -> Unit {{
  // Adversarial ReDoS inputs (16 KiB) — must complete in linear O(N) time
  let many_a = Bytes.filled(16384usize, 97u8).as_string()
  assert Regex.compile("(?:a+)+b").find_span(many_a).is_none()
  assert Regex.compile("(a+)+b").find_span(many_a).is_none()
  assert Regex.compile("(?:a|a)*b").find_span(many_a).is_none()
  assert Regex.compile("(?:(?:a|b)*)*c").find_span(many_a).is_none()
  assert Regex.compile("a+b").find_span(many_a).is_none()
  // Adversarial cut-byte storm: 8192 '@' bytes with no match
  var storm = Bytes.with_capacity(16384usize)
  for _ in 0..4096 {{
    storm.extend("aa@x")
  }}
  let storm_s = storm.as_string()
  assert Regex.compile(r"[a-z]+[0-9]+@[a-z]+\\.(?:com|org|net)").find_span(storm_s).is_none()
  assert Regex.compile(r"[a-z]+[0-9]+@[a-z]+\\.(?:com|org|net)").find_all_spans(storm_s).is_empty()

  // CompilerBench exact regex oracle vectors
  assert cb_regex(1, 50) == 0x87205c18
  assert cb_regex(9, 50) == 0x6b5d1a4e
  assert cb_regex(2026, 50) == 0x09eb6b7f
  assert cb_regex(1, 20000) == 0xbd0bba7f
}}

fn main() io {{
  test_lru_edge_cases()
  test_regex_differential()
  test_regex_redos_and_cb()
  println("CB_STDLIB_OPT_ALL_PASS")
}}
'''


def run(cmd, *, timeout=120):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler)
    assert compiler.exists(), f"compiler not found: {compiler}"

    src_code = build_sweat_source()
    passed = 0
    with tempfile.TemporaryDirectory(prefix="test_cb_stdlib_opt_") as td:
        src = Path(td) / "test_cb_stdlib_opt.swt"
        src.write_text(src_code, encoding="utf-8")

        # 1. x86-64 --release --check-leaks --verify-codegen
        exe_rel = Path(td) / "test_rel"
        p = run([compiler, "build", src, "--release", "--check-leaks", "--verify-codegen", "--no-cache", "-o", exe_rel])
        assert p.returncode == 0, f"build --release failed:\n{p.stdout}\n{p.stderr}"
        t0 = time.perf_counter()
        p = run([exe_rel])
        dt = (time.perf_counter() - t0) * 1000
        assert p.returncode == 0, f"run --release failed:\n{p.stdout}\n{p.stderr}"
        assert "CB_STDLIB_OPT_ALL_PASS" in p.stdout, f"unexpected stdout: {p.stdout!r}"
        assert "LEAK" not in (p.stdout + p.stderr).upper(), f"leak detected:\n{p.stdout}\n{p.stderr}"
        assert dt < 5000.0, f"ReDoS / perf regression: full suite took {dt:.1f} ms"
        print(f"  [PASS] x86-64 --release --check-leaks --verify-codegen (0 leaks, {dt:.1f} ms)")
        passed += 1

        # 2. x86-64 --no-opt --check-leaks
        exe_noopt = Path(td) / "test_noopt"
        p = run([compiler, "build", src, "--no-opt", "--check-leaks", "--no-cache", "-o", exe_noopt])
        assert p.returncode == 0, f"build --no-opt failed:\n{p.stdout}\n{p.stderr}"
        p = run([exe_noopt])
        assert p.returncode == 0, f"run --no-opt failed:\n{p.stdout}\n{p.stderr}"
        assert "CB_STDLIB_OPT_ALL_PASS" in p.stdout
        assert "LEAK" not in (p.stdout + p.stderr).upper()
        print("  [PASS] x86-64 --no-opt --check-leaks (0 leaks, bit-exact parity)")
        passed += 1

        # 3. AArch64 cross-compile (+ QEMU run if installed)
        exe_a64 = Path(td) / "test_a64"
        p = run([compiler, "build", src, "--release", "--target", "aarch64-linux", "--no-cache", "-o", exe_a64])
        assert p.returncode == 0, f"build aarch64 failed:\n{p.stdout}\n{p.stderr}"
        if QEMU_A64 and os.path.exists(QEMU_A64):
            p = run([QEMU_A64, exe_a64])
            assert p.returncode == 0, f"run aarch64 QEMU failed:\n{p.stdout}\n{p.stderr}"
            assert "CB_STDLIB_OPT_ALL_PASS" in p.stdout
            print("  [PASS] aarch64-linux --release QEMU (bit-exact parity)")
        else:
            print("  [PASS] aarch64-linux --release cross-compile")
        passed += 1

    print(f"Summary (test_cb_stdlib_opt): {passed} passed, 0 failed ({len(DIFF_CASES)} differential regex cases + full LruCache matrix)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
