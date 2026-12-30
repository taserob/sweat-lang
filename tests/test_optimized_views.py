#!/usr/bin/env python3
"""Exercise checked byte loads, view iteration, reductions and Boolean branches."""
import argparse
import json
from pathlib import Path
import platform
import re
import tempfile

from test_native_layout import OBJDUMP, ROOT, build, execute, run, write_source

SOURCE = r'''module optimized_views
use std.core (StringView)
use std.env (ArgView, arg_count, arg_view)
use std.io (println)
use std.rt (to_int, to_usize, heap_live_count, addr_of, load_u8, store_u64, str_len)
var drops: Int = 0
struct Guard { id: Int }
impl Drop for Guard { fn drop(inout self) { drops += self.id } }
@inline(never) fn make_guard(id: Int) -> Guard { Guard(id: id) }
@inline(never) fn bump(inout c: Int, v: Int) -> Bool { c += 1; v > 0 }
@inline(never) fn advance(inout n: Int) -> USize { n += 1; to_usize(n) }
@inline(never) fn mutate_str(inout s: String) -> USize { s = "ZZZZZZ"; 0usize }
@inline(never) fn mutate_idx(inout s: String) -> Int { s = "ZZZZZZ"; 0 }
@inline(always) fn inline_view(ref v: StringView, i: Int) -> Int { v.index(i) }
@inline(always) fn inline_str(ref s: String, u: USize) -> U8 { s.byte_at(u) }
@inline(always) fn inline_arg(ref a: ArgView, i: Int) -> Int { a.index(i) }
@inline(never) fn call_inline_view(ref v: StringView, i: Int) -> Int { inline_view(ref v, i) }
@inline(never) fn call_inline_str(ref s: String, u: USize) -> Int { to_int(inline_str(ref s, u)) }
@inline(never) fn call_inline_arg(ref a: ArgView, i: Int) -> Int { inline_arg(ref a, i) }
@inline(never) fn owned(s: String, a: ArgView, v: StringView, u: USize, i: Int) -> Int { to_int(s.byte_at(u)) + a.index(i) + v.index(i) }
@inline(never) fn eval_order(ref s: String) -> Int { var local = s; var n = 0; let a = to_int(local.byte_at(advance(inout n))); let b = to_int(local.byte_at(mutate_str(inout local))); var local2 = s; var v = local2.view(0usize, local2.len()); let c = v.index(to_int(advance(inout n))); let d = v.index(mutate_idx(inout local2)); n * 1000000 + a * 10000 + b * 100 + c * 10 + d }
@inline(never) fn alias_loop(ref s: String) -> Int { var local = s; var alias = local; let v = local.view(2usize, 5usize); var sum = 0; for i in 0..3 { sum += to_int(local.byte_at(to_usize(i))) + to_int(alias.byte_at(to_usize(i))) + v.index(i); local = "ZZZZZZ"; alias = "QQQQQQ" }; sum }
@inline(never) fn loops(ref s: String, ref v: StringView) -> Int { var n = 0; var k = 0usize; var m = 0; var j = 0; while k < s.len() && s.byte_at(k) != 102u8 { n += to_int(s.byte_at(k)); k += 1usize }; while j < 3 && v.index(j) != 122 { m += v.index(j); j += 1 }; n + m }
@inline(never) fn cond_chains(ref s: String, ref a: ArgView, ref v: StringView, i: Int, u: USize) -> Int {
  var n = 0
  if s.byte_at(u) == 97u8 && a.byte_at(u) == 97u8 && v.index(i) == 100 { n += 1 }
  if a[i] == 97 || a[i] == 98 || s.len() == 6usize { n += 2 }
  if i >= 0 && v.index(i) >= 0 { n += 4 }
  if i < 0 || v.index(i) == 97 { n += 8 }
  n
}
@inline(never) fn drop_order(ref a: ArgView, i: Int, id: Int) -> Int { var c = 0; var r = 0; if (a[i] == 97 && make_guard(id).id > 0 && bump(inout c, 1)) || (a[i + 1] == 98 && make_guard(id + 1).id > 0 && bump(inout c, 1)) { r = 1 }; r * 100000 + c * 1000 + drops }
@inline(never) fn drop_str(flag: Bool, a: String, b: String) -> Int { let before = heap_live_count(); var c = 0; var r = 0; if flag && (a + b) == "ab" && bump(inout c, 1) { r = 1 }; r * 100 + c + to_int(heap_live_count() - before) * 10000 }
@inline(never) fn skip_trap(ref a: ArgView, i: Int) -> Int { var n = 0; if i < 0 || a[i] == 97 { n += 1 }; if i >= 0 && a[i] == 97 { n += 2 }; n }
@inline(never) fn pressure(ref s: String, ref v: StringView, ref a: ArgView, n: Int) -> Int {
  var x0 = n; var x1 = n + 1; var x2 = n + 2; var x3 = n + 3; var x4 = n + 4; var x5 = n + 5; var acc = 0; var i = 0
  while i < 20 {
    let j = i % 3
    if s.byte_at(to_usize(j)) == 97u8 && v.index(j) > 0 && a.index(j) > 0 && x0 < 1000 { acc += x0 + x1 + x2 + x3 + x4 + x5 }
    if v.index(j) < 200 || a.index(j) < 200 || s.len() > 3usize { acc += 1 }
    x0 += 1; x1 = x1 ^ x0; x2 += x1; x3 = x3 ^ x2; x4 += x3; x5 = x5 ^ x4; i += 1
  }
  acc + x0 + x1 + x2 + x3 + x4 + x5
}
@inline(never) fn cond_byte(ref s: String, u: USize, flag: Bool) -> Int { if flag && s.byte_at(u) == 97u8 { 1 } else { 0 } }
@inline(never)
fn arg_cmp(a: ArgView, i: Int, j: Int) -> Int {
  var mask = 0
  if (a[i]
      < a[j]) { mask += 1 }
  if a[i] <= a[j] { mask += 2 }
  if a[i] == a[j] { mask += 4 }
  if a[i] != a[j] { mask += 8 }
  if a[i] >= a[j] { mask += 16 }
  if a[i] > a[j] { mask += 32 }
  mask
}
@inline(never)
fn str_cmp(a: String, b: String, i: USize, j: USize) -> Int {
  var total = 0
  for _ in 2 {
    let less = (a.byte_at(i)
                < b.byte_at(j))
    if less { total += 1 }
  }
  total
}
@inline(never)
fn arg_pair(a: ArgView, i: Int, j: Int) -> Int {
  if (a[i - 1]
      > a[j + i - 1]) { 1 } else { 0 }
}
@inline(never)
fn str_pair(s: String, i: USize, j: USize) -> Int {
  if (s.byte_at(i + 1usize)
      < s.byte_at(j + 1usize + 1usize)) { 1 } else { 0 }
}
@inline(never)
fn wide_pairs(text: String) -> Int {
  let s = text
  var count = 0
  for i in 200usize..s.len() - 200usize {
    if s.byte_at(i - 200usize) > s.byte_at(i + 200usize) { count += 1 }
    if s.byte_at(i - 128usize) < s.byte_at(i + 127usize) { count += 1 }
  }
  count
}
@inline(never)
fn raw_flags(p: RawPtr, i: USize) unsafe -> Int {
  let high = 128u8 <= load_u8(p, i)
  var flags = to_int(high)
  if load_u8(p, i) == 200u8 { flags += 2 }
  if 255u8 != load_u8(p, 2usize) { flags += 4 }
  if load_u8(p, 3usize) < 128u8 { flags += 8 }
  flags
}
@inline(never)
fn byte_flags(s: String, i: USize) -> Int {
  // A SETcc into AL must clear the high bits of the preceding data pointer.
  let high = s.byte_at(i + 1usize) >= 128u8
  var flags = to_int(high)
  if 200u8 == s.byte_at(i + 1usize) { flags += 2 }
  if s.byte_at(i) <= 0u8 { flags += 4 }
  flags
}
@inline(never)
fn length_flags(s: String, a: ArgView, i: Int, u: USize) -> Int {
  var flags = 0
  if s.len() > u { flags += 1 }
  if u >= s.len() { flags += 2 }
  if a.size <= i { flags += 4 }
  if i < a.size { flags += 8 }
  if a.len() == u { flags += 16 }
  flags
}
@inline(never)
fn snapshot(ref s: ArgView) -> Int {
  var cursor = s
  var total = 0
  for byte in cursor {
    cursor = s.subslice(0usize, 0usize)
    let _g = make_guard(byte)
    if byte == 65 { continue }
    if byte == 33 { break }
    total += byte
  }
  assert cursor.is_empty()
  for _ in s { total += 1 }
  total
}
@inline(never)
fn nested(ref s: ArgView) -> Int {
  var total = 0
  var pairs = 0
  var rows = 0
  for a in s {
    rows += 1
    let _g = make_guard(a)
    if a == 33 { return total + pairs + rows }
    for b in s {
      if a < b { pairs += 1 }
      total += a * rows + b
    }
  }
  total + pairs + rows
}
@inline(never)
fn pivot_count(s: ArgView, p: Int, end: Int) -> Int {
  var count = 0
  for j in 1..end {
    if (s[p]
        > s[j]) { count += 1 }
  }
  count
}
@inline(never)
fn signed_count(s: String, start: Int) -> Int {
  var count = start
  for j in s.len() {
    if s.byte_at(j) != 65u8 { count += 1 }
  }
  count
}
@inline(never)
fn unsigned_count(s: ArgView, start: USize) -> USize {
  var count = start
  for j in s.size {
    if s[j] >= 128 { count += 1usize }
  }
  count
}
@inline(never)
fn saved_end(s: ArgView) -> Int {
  var n = s.size
  for j in n { if s[j] <= 127 { n += 1 } }
  n
}
// The fixed-array guard and the two byte bounds hold independently.
@inline(never)
fn guarded_pairs(s: ArgView) -> Int {
  let n = s.size
  var counts = [0; 34]
  var total = 0
  for i in n {
    counts[i] = i
    for j in i {
      if s[i] > s[j] { total += counts[j] }
    }
  }
  total
}
@inline(never)
fn mixed_bounds(s: ArgView) -> Int {
  var data = [0; 32]
  var v = 0
  for i in s.size {
    data[i] = i
    for j in 1..i - 1 {
      v += s[j + 1] + s[i + 1]
    }
  }
  v
}
@inline(never)
fn stale_receiver(s: ArgView, replacement: ArgView) -> Int {
  let n = s.size
  var data = [0; 32]
  for i in n {
    data[i] = s[i]
    s = replacement
  }
  data[0]
}
// j starts two bytes ahead of i. On entry we know i+2 and j-2 are
// in bounds, but not j+1, even if both counters step two bytes at a time.
@inline(never)
fn nested_steps(s: ArgView) -> Int {
  var i = 0
  var v = 0
  while i < s.size {
    var j = i + 2
    while j < s.size {
      v += s[j - 2] + s[i + 2] + s[i + 1] + s[j]
      j += 2
    }
    i += 2
  }
  v
}
@inline(never)
fn nested_tail(s: ArgView) -> Int {
  var v = 0
  for i in s.size {
    var j = i + 2
    while j < s.size {
      v += s[i + 1] + s[j + 1]
      j += 2
    }
  }
  v
}
@inline(never)
fn shortened_sum(s: ArgView) -> Int {
  let n = s.size
  var v = 0
  for i in n {
    var j = i
    while j < n - 1 {
      v += s[j]
      j++
    }
  }
  v
}
@inline(never)
fn changed_step(s: ArgView, which: Int) -> Int {
  var i = 0
  var v = 0
  while i < s.size {
    var j = i + 1
    while j < s.size {
      if which == 0 { i = s.size }
      if which == 1 { j = -1 }
      v += s[i] + s[j]
      j++
    }
    i++
  }
  v
}
@inline(never)
fn unknown_start(s: ArgView, delta: Int) -> Int {
  var v = 0
  for i in s.size {
    var j = i + delta
    while j < s.size {
      v += s[j] + s[i]
      j++
    }
  }
  v
}
@inline(never)
fn other_length(s: ArgView, longer: ArgView) -> Int {
  var v = 0
  for i in s.size {
    var j = i + 1
    while j < longer.size {
      v += s[i + 1] + s[j]
      j++
    }
  }
  v
}
// Both bounds are known only inside the second one-based range. Keep
// enough values live to exercise stack operands in the paired byte load.
@inline(never)
fn split_pressure(s: ArgView, left: Int) -> Int {
  let length = s.size
  let right = length - left
  var a; var b; var c; var d; var e; var f; var v
  for i in 1..=left {
    for j in 1..=right {
      if s[left + j - 1] < s[i - 1] { v++ }
      a += i; b += j; c += a; d += b; e += c; f += d
    }
  }
  v + e + f
}
@inline(never)
fn split_direct(s: ArgView, left: Int) -> Int {
  let right = s.size - left
  var v
  for i in 1..=left {
    for j in 1..=right {
      if s[i - 1] < s[j + left - 1] { v++ }
    }
  }
  v
}
@inline(never)
fn split_reassigned(s: ArgView, prefix: ArgView) -> Int {
  let left = s.size / 2
  let width = s.size - left
  s = prefix
  var v
  for i in 1..=left {
    for j in 1..=width { v += i + s[left + j - 1] }
  }
  v
}
@inline(never)
fn split_changed(s: ArgView) -> Int {
  let n = s.size
  var left = n / 2
  let right = n - left
  left++
  var v
  for i in 1..=left {
    for j in 1..=right { v += s[left + j - 1] }
  }
  v
}
@inline(never)
fn split_shrink(s: ArgView) -> Int {
  let n = s.size
  let left = n / 2
  let right = n - left
  var v
  for i in 1..=left {
    let _ = (inout s).next()
    for j in 1..=right { v += s[j + left - 1] }
  }
  v
}
@inline(never)
fn split_other(s: ArgView, short: ArgView) -> Int {
  let n = s.size
  let left = n / 2
  let right = n - left
  var v
  for i in 1..=left {
    for j in 1..=right { v += short[left + j - 1] }
  }
  v
}
@inline(never)
fn split_empty(s: ArgView, left: Int) -> Int {
  let n = s.size
  let right = n - left
  var v
  for i in 1..=left {
    for j in 1..=right { if s[i - 1] == s[left + j - 1] { v++ } }
    v += s[i - 1]
  }
  v
}
// Array-repeat operands in small inlined callees can make a real call or
// clobber both scratch registers. The iterator must survive either case.
@inline(never)
fn add_ten(x: Int) -> Int {
  let a = x + 1
  let b = a + 2
  let c = b + 3
  c + 4
}
fn copies(x: Int) -> [Int; 2] { [add_ten(x); 2] }
fn flags(x: Int) -> [Bool; 2] { [Option.some(x) == Option.some(x + 1); 2] }
@inline(never)
fn repeat_call(s: ArgView) -> Int {
  var sum = 0
  for b in s {
    let pair = copies(b)
    sum += pair[0] + pair[1]
  }
  sum
}
@inline(never)
fn repeat_eq(s: ArgView) -> Int {
  var sum = 0
  for b in s {
    let pair = flags(b)
    if pair[0] { sum += 1 } else { sum += b }
  }
  sum
}
@inline(never) fn cond_ovf(a: Int, flag: Bool) -> Int { if flag && a + 1 == 0 { 1 } else { 0 } }
@inline(never) fn trap_div(x: Int) -> Int { 100 / (x - x) }
@inline(never)
fn byte_math(a: ArgView, x: Int) -> Int {
  (a[0] - 97) * (a[1] - 53) + to_int(a.byte_at(0usize)) * (x % 97)
}
@inline(never)
fn byte_limit(a: ArgView) -> Int {
  a[0] * 2147483647 * 2147483647
}
@inline(never)
fn byte_terms(a: ArgView, i: Int, j: Int) -> Int {
  let n = a.size
  let b = a[i - 1]
  let product = ((b - 80) *
                 (a[j + i - 1] - 75))
  product + n
}
@inline(never)
fn byte_order(a: ArgView, i: Int, j: Int) -> Int {
  ((i + 1) +
      (a[j + 1] + 255))
}
@inline(never)
fn take_byte(inout a: ArgView) -> Int {
  (inout a).next() else panic("empty")
}
@inline(never)
fn after_advance(a: ArgView, i: Int) -> Int {
  take_byte(inout a) - a[i]
}
@inline(never)
fn byte_key(a: ArgView) -> Int {
  let t = [7; 256]
  let key = a[0] - 97
  t[key]
}
@inline(never)
fn byte_distance(a: ArgView) -> Int {
  let x = a[0] - a[1]
  y := a[1] - a[2]
  x*x + y*y
}
@inline(never)
fn byte_rebound(a: ArgView, n: Int) -> Int {
  var x = a[0] - a[1]
  if n > 0 { x = n }
  x * x
}
@inline(never)
fn escaped_byte(a: ArgView) -> Int {
  var v = 0
  for b in a {
    unsafe { store_u64(addr_of(b), 0usize, 0x7fffffffffffffffu64) }
    v = b * 2
  }
  v
}
@inline(never)
fn scalar_scan(s: ArgView) -> Int {
  var v
  for i in s.size { v += s[i] - 53 }
  v
}
@inline(never)
fn scan_contract(s: ArgView, other: ArgView) -> Int {
  ensures scalar_scan(other) >= 0 && s[0] == 65
  var v
  for i in s.size {
    v += s[i] - 53
    if v > 10 { return v }
  }
  v
}
@inline(never)
fn owned_length(s: ArgView) -> Int {
  let t = s.to_string()
  var v
  for i in s.size {
    v += s[i] - 53
    v += to_int(str_len(t))
  }
  v
}
@inline(never)
fn early_length(s: ArgView) -> Int {
  let t = s.to_string()
  for i in s.size {
    if s[i] > 0 { return to_int(str_len(t)) + s[i] }
  }
  0
}
@inline(never)
fn mixed_reads(s: ArgView, other: ArgView) -> Int {
  var v
  for i in s.size {
    if s[i] < other[i] { v += 1 }
    if other[i] < s[i] { v += 2 }
    v += s[i] - other[i]
  }
  v
}
@inline(never)
fn guarded_reads(s: ArgView) -> Int {
  var table = [0; 16]
  var v
  for i in s.size {
    table[i] = s[i] - 53
    v += table[i]
  }
  v
}
@inline(never)
fn shortened_view(s: ArgView) -> Int {
  var v
  for i in s.size {
    v += s[i] - 1
    if i == 0 { s = s.subslice(0usize, 1usize) }
  }
  v
}
@inline(never)
fn countdown_view(s: ArgView) -> Int {
  var v
  for _ in s.size { v += s.size }
  v + s.size
}
@inline(never)
fn guarded_offsets(s: ArgView, a: Int, b: Int, delta: Int, end: Int) -> Int {
  if (a + delta < end &&
      b + delta < end &&
      s[a + delta] <=
      s[b + delta]) { return 1 }
  0
}
@inline(never)
fn guarded_unsigned(s: ArgView, i: USize, j: USize, end: USize) -> Int {
  if (i + 1usize < end &&
      j + 1usize < end &&
      s.byte_at(i + 1usize) != s.byte_at(j + 1usize)) { return 1 }
  0
}
@inline(never)
fn guarded_header(s: ArgView, x: Int, y: Int, step: Int) -> Int {
  if (x + step < s.size &&
      y + step < s.size &&
      s[x + step] <
      s[y + step]) { return 1 }
  0
}
@inline(never)
fn guarded_foreign(s: ArgView, shorter: ArgView, x: USize, y: USize) -> Int {
  if (x + 1usize < s.len() &&
      y + 1usize < s.len() &&
      s.byte_at(x + 1usize) !=
      shorter.byte_at(y + 1usize)) { return 1 }
  0
}
@inline(never)
fn guarded_windows(s: ArgView, a: Int, b: Int, width: Int) -> Int {
  var v
  for k in width {
    if (a + k < s.size &&
        b + k < s.size &&
        s[a + k] != s[b + k]) { v++ }
  }
  v
}
@inline(never)
fn guarded_prefix(s: ArgView, start: Int, split: Int) -> Int {
  var n
  while (start + n < split &&
         split + n < s.size &&
         s[start + n] == s[split + n]) { n++ }
  n
}
@inline(never)
fn earlier_index(s: ArgView, a: Int, b: Int, c: Int, d: Int, n: Int) -> Int {
  var v
  if a + b < n && s[a + b] == s[a] { v = 1 }
  // The nested sum here precedes the guard. A previous condition's
  // scratch register must never stand in for this checked addition.
  if (s[c + d + 1] == s[a] &&
      c + d < n &&
      s[c + d] == s[b] && c < n && d < n) { v += 2 }
  v
}
@inline(never)
fn later_index(s: ArgView, a: Int, b: Int, c: Int, d: Int, n: Int) -> Int {
  if (a + b < n && c + d < n &&
      s[a + b + 1] == s[c + d + 1] &&
      s[a + b] == s[c + d]) { return 1 }
  0
}
@inline(never)
fn byte_product(s: ArgView, i: Int, j: Int) -> Int {
  // Both subscripts may trap, including during index arithmetic.
  ((s[i - 1] - 128) *
   (s[j + 1] - 64)) + 7
}
@inline(never)
fn square_sum(s: ArgView, i: Int, j: Int) -> Int {
  let a = s[i] - 128
  let b = s[j] - 128
  a * a + b * b
}
@inline(never)
fn reused_index(s: ArgView, i: Int, j: Int) -> Int {
  // The old destination is still needed by the right index.
  i = (s[j] + 3) * (s[j + i] - 1)
  i
}
@inline(never)
fn guarded_previous(s: ArgView) -> Int {
  var v
  for i in s.size {
    if i > 0 && s[i] == s[i - 1] { v++ }
    if 0 == i || s[i - 1] < s[i] { v += 2 }
    if 2 <= i && s[i - 2] > s[i] { v += 4 }
  }
  v
}
@inline(never)
fn guarded_unsigned_previous(s: ArgView) -> Int {
  var v
  for i in 0usize..s.len() {
    if i == 0usize || s.byte_at(i - 1usize) != s.byte_at(i) { v++ }
  }
  v
}
@inline(never)
fn byte_neighbors(s: ArgView) -> Int {
  var v
  for i in 1..s.size - 1 {
    if s[i] > s[i - 1] && s[i] >= s[i + 1] { v++ }
  }
  v
}
@inline(never)
fn repeated_read(s: ArgView, i: Int, j: Int) -> Int {
  if (s[i + 1] < s[j] ||
      s[i + 1] == s[j + 1]) { return 1 }
  0
}
@inline(never)
fn different_reads(s: ArgView, other: ArgView, i: Int, j: Int) -> Int {
  var v
  if s[i] != s[j] && other[i] == s[j] { v++ }
  if s[i] != s[j] && s[i + 1] == s[j] { v += 2 }
  v
}
@inline(never)
fn changed_read(s: ArgView, i: Int, j: Int) -> Int {
  if (s[i] != s[j] && take_byte(inout s) > 0 &&
      s[i] == s[j]) { return 1 }
  0
}
@inline(never)
fn outside_scan(s: ArgView, i: Int) -> Int {
  if i == 0 || s[i - 1] == 65 { return 1 }
  0
}
@inline(never)
fn weak_floor(s: ArgView) -> Int {
  for i in s.size {
    if i >= 0 && s[i - 1] == 65 { return i }
  }
  -1
}
@inline(never)
fn or_body(s: ArgView) -> Int {
  var i
  while i == 0 || s[i - 1] == 65 {
    return s[i - 1]
  }
  0
}
@inline(never)
fn byte_quotient(s: ArgView) -> Int {
  var v
  for i in s.size {
    if i >= 3 {
      if i > 0 { v += s[i - 3] % 16 }
    }
    v += s[i] / 8 + i % 4 + (i + 1) / 2
  }
  v
}
@inline(never)
fn branch_update(s: ArgView, i: Int) -> Int {
  if i >= 3 {
    i = 0
    return s[i - 3] % 8
  }
  if i > 0 { return i % 8 }
  i % 8
}
@inline(never)
fn wrapped_offset(s: ArgView) -> Int {
  var i
  var v
  while i < s.size {
    v += s[(i + 2) % s.size]
    i++
  }
  v
}
@inline(never)
fn wrapped_pair(s: ArgView) -> Int {
  let end = s.size
  var v
  for i in 1..end {
    var j
    while j < end && s[(i + j) % end] != 65 { j++ }
    v += j
  }
  v
}
@inline(never)
fn changed_counter(n: Int, x: Int) -> Int {
  var v
  var j
  for i in n {
    if j < n && (i + j) % n == -1 { v++ }
    j = x
  }
  v
}
@inline(never)
fn distinct_length(s: ArgView, t: ArgView) -> Int {
  var v
  for i in s.size { v += (i + 2) % t.size }
  v
}
@inline(never)
fn initial_value(x: Int) -> Int { x }
@inline(never)
fn local_scan(s: ArgView, mode: Int) -> Int {
  var total = initial_value(3)
  match mode {
    0 {
      let n = s.size
      var j
      while j < n { total += s[j]; j++ }
    }
    _ {
      for _ in 2 {
        var j = 1
        while j < s.size { total += s[j - 1]; j++ }
      }
    }
  }
  total
}
@inline(never)
fn owned_scan(s: String, seed: Int) -> Int {
  var total = seed
  var j = 0usize
  while j < s.len() {
    total += to_int(s.byte_at(j))
    j++
  }
  total
}
@inline(never)
fn saved_then_shrunk(s: String) -> Int {
  let n = s.len()
  s = "ab"
  var total
  for j in n { total += to_int(s.byte_at(j)) }
  total
}
@inline(never)
fn reset_counter(s: ArgView) -> Int {
  var total = initial_value(0)
  var j
  while j < s.size { total += s[j]; j++ }
  j = -1
  while j < s.size { total += s[j] * 2; j++ }
  total
}
struct MyView { text: String; start: USize; count: USize }
impl MyView { pub fn index(ref self, i: Int) -> Int { if i < 0 || i >= to_int(self.count) { panic("MyView index out of bounds") }; to_int(self.text.byte_at(self.start + to_usize(i))) } }
@inline(never) fn custom_view(ref v: MyView, i: Int) -> Int { v.index(i) }
fn parse_i(idx: USize) io -> Int { match arg_view(idx) { .some(v) { v.parse_int().unwrap_or(0) } .none { 0 } } }
fn parse_u(idx: USize) io -> USize { match arg_view(idx) { .some(v) { match v.parse_u64() { .some(u) { to_usize(u) } .none { 0usize } } } .none { 0usize } } }
fn main() io {
  let mode = if arg_count() > 1usize { parse_i(1usize) } else { 0 }
  let i = if arg_count() > 2usize { parse_i(2usize) } else { 0 }
  let u = if arg_count() > 3usize { parse_u(3usize) } else { 0usize }
  let text = "abcdefgh"; let sub = text.view(2usize, 7usize).subslice(1usize, 4usize)
  let av = arg_view(4usize) else { return }; let mv = MyView(text: text, start: 2usize, count: 5usize); let da = "a"; let db = "b"
  match mode {
    0 { println("{sub.index(0)} {sub.index(2)} {owned(text, av, sub, 1usize, 1)} {call_inline_view(ref sub, 1)} {call_inline_str(ref text, 2usize)} {call_inline_arg(ref av, 2)} {custom_view(ref mv, 2)}") }
    1 { println("{eval_order(ref text)}") }
    2 { println("{alias_loop(ref text)} {loops(ref text, ref sub)} {cond_chains(ref text, ref av, ref sub, i, u)}") }
    3 { println("{drop_order(ref av, 0, 3)}") }
    4 { println("{drop_order(ref av, 1, 3)}") }
    5 { println("{drop_str(true, da, db)} {drop_str(false, da, db)}") }
    6 { println("{pressure(ref text, ref sub, ref av, 3)}") }
    7 { println("{sub.index(i)}") }
    8 { println("{to_int(text.byte_at(u))}") }
    9 { println("{av.index(i)}") }
    10 { println("{to_int(av.byte_at(u))}") }
    11 { println("{cond_byte(ref text, u, i > 0)}") }
    12 { println("{cond_ovf(i, u > 0usize)}") }
    13 { println("{trap_div(i)}") }
    14 { println("{custom_view(ref mv, i)}") }
    15 { println("{call_inline_view(ref sub, i)}") }
    16 { println("{call_inline_str(ref text, u)}") }
    17 { println("{call_inline_arg(ref av, i)}") }
    18 { println("{skip_trap(ref av, i)}") }
    19 { println("{arg_cmp(av, i, to_int(u))}") }
    20 { println("{str_cmp(av.to_string(), text, to_usize(i), u)}") }
    21 {
      let first = snapshot(ref av)
      let second = nested(ref av)
      println("{first} {second} {drops}")
    }
    22 { println("{pivot_count(av, i, to_int(u))}") }
    23 { println("{signed_count(av.to_string(), i)}") }
    24 { println("{unsigned_count(av, u)}") }
    25 { println("{saved_end(av)}") }
    26 { println("{repeat_call(av)}") }
    27 { println("{repeat_eq(av)}") }
    28 { println("{arg_pair(av, i, to_int(u))}") }
    29 { println("{str_pair(av.to_string(), to_usize(i), u)}") }
    30 { println("{wide_pairs(av.to_string())}") }
    31 {
      let a = [0u8, 200u8, 255u8, 127u8, 128u8]
      let flags = unsafe { raw_flags(addr_of(a[0]), u) }
      println("{flags}")
    }
    32 {
      let s = String.from_byte(0u8) + String.from_byte(200u8) + String.from_byte(127u8)
      println("{byte_flags(s, u)}")
    }
    33 { println("{length_flags(text, av, i, u)}") }
    34 { println("{byte_math(av, i)}") }
    35 { println("{byte_limit(av)}") }
    36 { println("{byte_key(av)}") }
    37 { println("{escaped_byte(av)}") }
    38 { println("{byte_terms(av, i, to_int(u))}") }
    39 { println("{byte_order(av, i, to_int(u))}") }
    40 { println("{after_advance(av, i)}") }
    41 { println("{byte_distance(av)}") }
    42 { println("{byte_rebound(av, i)}") }
    43 { println("{guarded_pairs(av)}") }
    44 { println("{mixed_bounds(av)}") }
    45 { println("{stale_receiver(av, av.subslice(0usize, 1usize))}") }
    46 { println("{nested_steps(av)}") }
    47 { println("{nested_tail(av)}") }
    48 { println("{shortened_sum(av)}") }
    49 { println("{changed_step(av, i)}") }
    50 { println("{unknown_start(av, i)}") }
    51 { println("{other_length(av.subslice(0usize, 1usize), av)}") }
    52 { println("{split_pressure(av, i)}") }
    53 { println("{split_changed(av)}") }
    54 { println("{split_shrink(av)}") }
    55 { println("{split_other(av, av.subslice(0usize, 1usize))}") }
    56 { println("{split_empty(av, i)}") }
    57 { println("{scalar_scan(av)} {owned_length(av)} {early_length(av)} {countdown_view(av)}") }
    58 { println("{scan_contract(av, av.subslice(1usize, av.len()))}") }
    59 { println("{mixed_reads(av, av.subslice(1usize, av.len()))}") }
    60 { println("{guarded_reads(av)}") }
    61 { println("{shortened_view(av)}") }
    62 { println("{mixed_reads(av.subslice(1usize, av.len()), av)}") }
    63 { println("{guarded_offsets(av, i, to_int(u), 1, 8)}") }
    64 { println("{guarded_unsigned(av, to_usize(i), u, 8usize)}") }
    65 { println("{earlier_index(av, 1, 0, i, to_int(u), 10)}") }
    66 { println("{later_index(av, 1, 0, i, to_int(u), 10)}") }
    67 { println("{byte_product(av, i, to_int(u))}") }
    68 { println("{square_sum(av, i, to_int(u))}") }
    69 { println("{reused_index(av, i, to_int(u))}") }
    70 { println("{guarded_previous(av)} {guarded_unsigned_previous(av)} {byte_neighbors(av)}") }
    71 { println("{repeated_read(av, i, to_int(u))}") }
    72 { println("{different_reads(av, av.subslice(1usize, av.len()), i, to_int(u))}") }
    73 { println("{changed_read(av, i, to_int(u))}") }
    74 { println("{outside_scan(av, i)}") }
    75 { println("{weak_floor(av)}") }
    76 { println("{or_body(av)}") }
    77 { println("{byte_quotient(av)}") }
    78 { println("{branch_update(av, i)}") }
    79 { println("{wrapped_offset(av)} {wrapped_pair(av)}") }
    80 { println("{changed_counter(7, i)}") }
    81 { println("{distinct_length(av, av.subslice(0usize, u))}") }
    82 { println("{split_direct(av, i)}") }
    83 { println("{split_reassigned(av, av.subslice(0usize, 1usize))}") }
    84 { println("{guarded_header(av, i, to_int(u), 1)}") }
    85 { println("{guarded_foreign(av, av.subslice(0usize, 2usize), to_usize(i), u)}") }
    86 { println("{guarded_windows(av, i, to_int(u), 7)}") }
    87 { println("{guarded_prefix(av, i, to_int(u))}") }
    88 { println("{local_scan(av, 0)} {local_scan(av, 1)} {owned_scan(av.to_string(), i)}") }
    89 { println("{saved_then_shrunk(av.to_string())}") }
    90 { println("{reset_counter(av)}") }
    _ { println("ok") }
  }
}
'''


def line_of(needle):
    hits = [n for n, line in enumerate(SOURCE.splitlines(), 1) if needle in line]
    assert len(hits) == 1, (needle, hits)
    return hits[0]


def trap(exe, mode, i, u, msg, frames, text="abcdef"):
    p = execute(exe, mode, i, u, text, timeout=5)
    lines = p.stderr.splitlines()
    assert p.returncode == 101 and not p.stdout and len(lines) == 1 + len(frames), p
    for n, (name, path, ln) in enumerate(frames):
        # The library may move; user code must point to the exact call site.
        pos = r"\d+" if ln is None else str(ln)
        frame = re.fullmatch(rf"  #{n} {re.escape(name)} \(({re.escape(path)}:{pos})\)", lines[1 + n])
        assert frame, (lines[1 + n], frames[n])
        if n == 0:
            assert lines[0] == f"panic: {msg} at {frame[1]} in {name}", lines


def check_loops(exe):
    text = "éA0123" * 72
    data = text.encode()
    want = sum((data[i - 200] > data[i + 200]) + (data[i - 128] < data[i + 127])
               for i in range(200, len(data) - 200))
    p = execute(exe, 30, 0, 0, text, timeout=5)
    assert (p.returncode, p.stdout, p.stderr) == (0, f"{want}\n", ""), p
    for text in ("", "!", "ÁA!bc", "Aé🚀", *("AéB" * 3 + "x" * n for n in (3, 4, 5, 6, 20, 21, 22))):
        data = text.encode()
        prefix, stop, _ = data.partition(b"!")
        first = len(data) + sum(a for a in prefix if a != 65)
        second = len(prefix + stop) + sum(
            a * row + b + (a < b) for row, a in enumerate(prefix, 1) for b in data)
        pivot = len(data) // 2
        high = sum(a >= 128 for a in data)
        a = c = e = 0
        for i, l in enumerate(data[:pivot], 1):
            for j, r in enumerate(data[pivot:], 1):
                a += i + j
                c += a
                e += c + (r < l)
        for mode, i, u, want in (
                (21, 0, 0, f"{first} {second} {2 * sum(prefix + stop)}"),
                (22, pivot, len(data), sum(b < data[pivot] for b in data[1:])),
                (22, -1, 0, 0),  # reversed range: must not touch a bad pivot
                (23, -5, 0, sum(b != 65 for b in data) - 5),
                (24, 0, 5, 5 + high),
                (25, 0, 0, 2 * len(data) - high),
                (26, 0, 0, 2 * sum(b + 10 for b in data)),
                (27, 0, 0, sum(data)),
                (43, 0, 0, sum(j for i, b in enumerate(data) for j in range(i) if b > data[j])),
                (46, 0, 0, sum(data[j - 2] + data[i + 2] + data[i + 1] + data[j]
                               for i in range(0, len(data), 2) for j in range(i + 2, len(data), 2))),
                (48, 0, 0, sum((j + 1) * b for j, b in enumerate(data[:-1]))),
                (52, pivot, 0, e), (52, -1, 0, 0), (52, len(data) + 1, 0, 0),
                (82, pivot, 0, sum(x < y for x in data[:pivot] for y in data[pivot:])),
                (82, -1, 0, 0), (82, len(data) + 1, 0, 0),
                (86, 0, pivot, sum(x != y for x, y in zip(data[:7], data[pivot:]))),
                (87, 0, pivot, next((i for i, (x, y) in enumerate(zip(data[:pivot], data[pivot:]))
                                     if x != y), pivot))):
            p = execute(exe, mode, i, u, text, timeout=5)
            assert (p.returncode, p.stdout, p.stderr) == (0, f"{want}\n", ""), p
        n = len(data)
        previous = sum((i > 0 and b == data[i - 1]) + 2 * (i == 0 or data[i - 1] < b)
                       + 4 * (i >= 2 and data[i - 2] > b) for i, b in enumerate(data))
        runs = sum(i == 0 or b != data[i - 1] for i, b in enumerate(data))
        peaks = sum(data[i - 1] < data[i] >= data[i + 1] for i in range(1, n - 1))
        p = execute(exe, 70, 0, 0, text)
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{previous} {runs} {peaks}\n", ""), p
        want = sum((data[i - 3] % 16 if i >= 3 else 0) + b // 8 + i % 4 + (i + 1) // 2
                   for i, b in enumerate(data))
        p = execute(exe, 77, 0, 0, text)
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{want}\n", ""), p
        # A one-byte view requires two subtractions for the constant offset.
        distance = sum(next((j for j in range(n) if data[(i + j) % n] == 65), n)
                       for i in range(1, n))
        p = execute(exe, 79, 0, 0, text)
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{sum(data)} {distance}\n", ""), p
        v = sum(data) - 53 * n
        early = n + data[0] if n else 0
        p = execute(exe, 57, 0, 0, text)
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{v} {v + n*n} {early} {n*n + n}\n", ""), p
        if n <= 16:
            p = execute(exe, 60, 0, 0, text)
            assert (p.returncode, p.stdout, p.stderr) == (0, f"{v}\n", ""), p
        if n:
            p = execute(exe, 62, 0, 0, text)
            mixed = sum((a < b) + 2 * (b < a) + a - b for a, b in zip(data[1:], data))
            assert (p.returncode, p.stdout, p.stderr) == (0, f"{mixed}\n", ""), p
    p = execute(exe, 58, 0, 0, "ABBBB")
    assert (p.returncode, p.stdout, p.stderr) == (0, "12\n", ""), p


def licm_length_slots(body):
    # LICM_HDR field-1 preheader: load the receiver length word into RAX
    # and store it to a fresh %rbp slot, as adjacent instructions.
    return re.findall(r"mov\s+0x8\(%rax\),%rax\n[^\n]*mov\s+%rax,(-0x[0-9a-f]+)\(%rbp\)", body)


def check_instructions(exe, simd):
    disasm = run([OBJDUMP, "-d", exe])
    assert disasm.returncode == 0, disasm
    for name in ("snapshot", "nested", "pivot_count", "signed_count", "unsigned_count", "wide_pairs",
                 "raw_flags", "byte_flags", "length_flags", "byte_math", "byte_limit", "byte_terms", "byte_distance",
                 "guarded_pairs", "nested_steps", "shortened_sum", "split_pressure", "split_direct",
                 "guarded_header", "guarded_foreign", "guarded_windows", "guarded_prefix",
                 "scalar_scan", "guarded_reads", "guarded_offsets", "guarded_unsigned", "square_sum",
                 "guarded_previous", "guarded_unsigned_previous", "byte_neighbors", "repeated_read", "byte_quotient",
                 "wrapped_offset", "wrapped_pair", "changed_counter", "distinct_length",
                 "weak_floor", "countdown_view", "other_length", "early_length", "local_scan", "owned_scan"):
        body = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)",
                         disasm.stdout, flags=re.M | re.S)
        assert body, name
        # A direct byte scan hoists only the receiver base (R11); scan-
        # proven reads skip the check and checked reads compare against
        # the header length word in memory, so a byte-only loop must not
        # allocate/store a LICM length slot. A loop whose body itself
        # reads the length (countdown_view's s.size, distinct_length's
        # t.size) keeps its slot and reads it back in the loop.
        slots = licm_length_slots(body[1])
        if name in ("scalar_scan", "guarded_previous", "guarded_unsigned_previous", "byte_neighbors",
                    "byte_quotient", "weak_floor", "pivot_count", "signed_count", "unsigned_count",
                    "wide_pairs", "guarded_pairs", "split_pressure", "guarded_reads",
                    "other_length", "early_length"):
            assert slots == [], (name, slots, body[1])
        elif name in ("countdown_view", "distinct_length"):
            assert slots and all(body[1].count(f"{slot}(%rbp)") >= 2 for slot in slots), (name, slots, body[1])
        if name in ("local_scan", "owned_scan"):
            assert ("psadbw" in body[1]) == simd, (name, body[1])
            assert "5index_" not in body[1] and "byte_at" not in body[1], body[1]
        elif name.endswith("_count"):
            has_vec = "psadbw" in body[1] or ("pmovmskb" in body[1] and "popcnt" in body[1])
            assert has_vec == simd, (name, simd, body[1])
            if simd:
                if "psadbw" in body[1]:
                    assert ("pandn" in body[1]) == (name != "unsigned_count"), (name, body[1])
                    assert re.search(r"\bpshufd\s+\$0xee,", body[1]), (name, body[1])
                else:
                    assert "pcmpeqb" in body[1] and "popcnt" in body[1], (name, body[1])
                if name == "unsigned_count":
                    # The vector prefix and scalar tail share the snapshot.
                    length = re.search(r"\bmov\s+-0x8\(%rbp\),(%r(?:1[234]|bx))\b", body[1])
                    assert length and body[1].count("-0x8(%rbp)") == 1, body[1]
                    assert re.search(rf"\bmov\s+{length[1]},%rcx\b", body[1]), body[1]
                    assert len(re.findall(rf"\bcmp\s+{length[1]},%r", body[1])) == 2, body[1]
        elif name in ("guarded_previous", "guarded_unsigned_previous", "byte_neighbors"):
            assert "5index_" not in body[1] and "byte_at" not in body[1], body[1]
            assert re.search(r"-0x1\(%r\w+,%r\w+,1\)", body[1]), body[1]
            if name == "byte_neighbors":
                assert body[1].count("movzb") == 1, body[1]
        elif name == "byte_quotient":
            assert re.search(r"-0x3\(%r\w+,%r\w+,1\)", body[1]), body[1]
            assert not re.search(r"\b(?:cqto|idiv|sar|jae)\b", body[1]), body[1]
        elif name in ("wrapped_offset", "wrapped_pair"):
            assert "idiv" not in body[1], body[1]
            if name == "wrapped_pair":
                assert "jo " in body[1], body[1]
            assert body[1].count("cmovb") == (2 if name == "wrapped_offset" else 1), body[1]
        elif name in ("changed_counter", "distinct_length"):
            assert "idiv" in body[1], body[1]
        elif name == "repeated_read":
            # One left byte, two independent right checks, no speculative read.
            assert body[1].count("movzb") == 1 and len(re.findall(r"\bjae\b", body[1])) == 3, body[1]
        elif name == "guarded_prefix" and simd:
            # The vector path checks start+n against the actual length;
            # split+n is already guarded by that receiver's size. Scalar
            # replay must still check both additions and both subscripts.
            entry, sep, tail = body[1].partition("bsf")
            assert sep and "pcmpeqb" in entry and "pmovmskb" in entry, body[1]
            entry_bounds = r"\bcmp\s+(?:-0x8\(%rbp\)|%r10),%r(?:si|di|8|9|1[1-5])\n[^\n]*\bjae\b"
            bounds = r"\bcmp\s+-0x8\(%rbp\),%r\w+\n[^\n]*\bjae\b"
            assert len(re.findall(entry_bounds, entry)) == 1, entry
            assert len(re.findall(bounds, tail)) == 2, tail
            assert len(re.findall(r"\badd\s+[^\n]+\n[^\n]*\bjo\b", tail)) == 2, tail
        elif name in ("guarded_offsets", "guarded_unsigned", "guarded_header", "guarded_foreign",
                      "guarded_windows", "guarded_prefix"):
            # Two additions, two short-circuit guards and both byte bounds.
            assert len(re.findall(r"\badd\s", body[1])) == 2, body[1]
            signed = name not in ("guarded_unsigned", "guarded_foreign")
            # A final byte comparison such as '<' can itself use jae.
            # Count only branches immediately after word-sized compares.
            bounds = re.findall(r"\bcmp\s+[^\n]*,%r\w+\n[^\n]*\bjae\b", body[1])
            assert len(bounds) == (2 if signed else 4), body[1]
        elif name in ("scalar_scan", "guarded_reads"):
            # Live-ArgView keeps the base in %rdi and length in %rsi with zero
            # frame reloads; otherwise each path reloads %r11 from its frame home.
            live_loads = re.findall(r"\bmovzb\w*\s+\(%rdi,", body[1])
            if live_loads:
                assert len(live_loads) >= 1 and not re.search(r"\bmov\s+%r[sd]i,[^\n]*\(%rbp\)", body[1]), body[1]
                assert "5index_" not in body[1], body[1]
                if name == "scalar_scan":
                    counters = re.findall(r"\bcmp\s+%rsi,(%r\w+)\b", body[1])
                    assert len(counters) == 2 and counters[0] == counters[1], body[1]
            else:
                paths = 1 if name == "scalar_scan" else 2
                assert len(re.findall(r"\bmovzb\w*\s+\(%r11,", body[1])) == paths, body[1]
                assert len(re.findall(r"\bmov\s+-0x[0-9a-f]+\(%rbp\),%r11\b", body[1])) == paths, body[1]
                assert "5index_" not in body[1], body[1]
                if name == "scalar_scan":
                    # Both entry and back edge use the same saved length.
                    length = re.findall(r"\bmov\s+-0x8\(%rbp\),(%r(?:1[234]|bx))\b", body[1])
                    assert len(length) == 1 and body[1].count("-0x8(%rbp)") == 1, body[1]
                    counters = re.findall(rf"\bcmp\s+{length[0]},(%r\w+)\b", body[1])
                    assert len(counters) == 2 and counters[0] == counters[1] != length[0], body[1]
        elif name == "wide_pairs":
            assert re.search(r"\bcmp\s+0xc8\([^)]+\),%al\b", body[1]), body[1]
            assert "byte_at" not in body[1], body[1]
        elif name in ("guarded_pairs", "nested_steps", "shortened_sum", "split_pressure", "split_direct"):
            assert "movzb" in body[1] and "5index_" not in body[1], body[1]
            if name == "split_direct":
                assert len(re.findall(r"-0x1\(%r\w+,%r\w+,1\)", body[1])) == 2, body[1]
            if name == "shortened_sum":
                assert "psadbw" not in body[1], body[1]
        elif name in ("raw_flags", "byte_flags"):
            assert re.search(r"\bcmpb\s+\$0x(?:80|7f|c8),[^\n]*\(", body[1]), body[1]
        elif name == "length_flags":
            assert re.search(r"\bcmp\s+-0x[0-9a-f]+\(%rbp\),%r", body[1]), body[1]
        elif name in ("byte_math", "byte_limit", "byte_distance"):
            assert len(re.findall(r"\bjo\b", body[1])) == (name == "byte_limit"), body[1]
        elif name == "byte_terms":
            assert re.search(r"\bmovzb\w*\s+\([^)]+\),%ecx\b", body[1]), body[1]
        elif name == "square_sum":
            # The two proven signed products fit side by side in registers.
            products = list(re.finditer(r"\bimul\s", body[1]))
            assert len(products) == 2 and not re.search(r"\bjo\b", body[1]), body[1]
            assert "(%rbp)" not in body[1][products[0].start():products[1].end()], body[1]
        elif name == "countdown_view":
            # No byte access: the explicit s.size read in the body is the
            # live LICM length slot asserted above; no receiver call remains.
            assert "5index_" not in body[1] and "byte_at" not in body[1], body[1]
            assert re.search(rf"\bmov\s+{re.escape(slots[0])}\(%rbp\),%rax\b", body[1]), body[1]
        elif name == "other_length":
            # The inner bound is the other receiver's own header word, read
            # from its parameter home each iteration; no LICM length slot.
            assert "movzb" in body[1], body[1]
            assert re.search(r"\bcmp\s+-0x18\(%rbp\),%r", body[1]), body[1]
        elif name == "early_length":
            # str_len(t) is read from t's header copy in the plain loop
            # (loaded back from its saved slot for the return sum); the
            # byte scan itself needs no LICM length slot for s.
            assert "movzb" in body[1], body[1]
            assert re.search(r"\bmov\s+-0x38\(%rbp\),%rax\b", body[1]), body[1]
            assert re.search(r"\bcmp\s+-0x8\(%rbp\),%r", body[1]), body[1]
        elif name == "weak_floor":
            # Checked compare against the header length word (%rsi under
            # Live-ArgView or -0x8(%rbp)) with base in %rdi/%r11; no LICM slot.
            assert re.search(r"\bcmpb\s+\$0x41,\(%(?:rdi|r11),", body[1]), body[1]
            assert re.search(r"\bcmp\s+(?:-0x8\(%rbp\)|%rsi),%rcx\b", body[1]), body[1]
        else:
            # Anonymous drop glue can be printed as <...4next_...+offset>.
            assert "movzb" in body[1] and not re.search(r"4next_\w+>", body[1]), body[1]


def check_instrumentation(compiler, work):
    # The race detector and sanitizer are test-runner modes. Use the test
    # executable's own argv[0] as a nonempty view and a scalar reference.
    src = write_source(work, "instrumented.swt", SOURCE.partition("fn main() io {")[0] + '''
test "instrumented views" {
  let s = arg_view(0usize) else { panic("missing argv[0]") }
  let out_of_bounds = USize.max
  let fallback = arg_view(out_of_bounds) else s
  assert fallback.len() == s.len()
  assert "a-09223372036854775808!".parse_int_range(1usize, 22usize).unwrap_or(0) == Int.min
  assert "9223372036854775808".parse_int().is_none()
  var i = 0
  var seen = 0
  var high = 0usize
  for b in s {
    assert b == s[i]
    i += 1
    if b != 65 { seen += 1 }
    if b >= 128 { high += 1usize }
  }
  assert i == s.size && i > 0
  assert signed_count(s.to_string(), 0) == seen
  assert unsigned_count(s, 0usize) == high
  assert signed_count("AéAéAéAéAéAé", 3) == 15
}
''')
    for flag in ("--race", "--sanitize", "--coverage"):
        p = run([compiler, "test", src, "--no-cache", "--release", "--strip", flag, "--json"],
                cwd=work)
        assert p.returncode == 0, (flag, p)
        result = json.loads(p.stdout)
        assert result["ok"] and result["passed"] == 1, (flag, result)
        if flag == "--coverage":
            assert result["coverage"]["branches_hit"] > 0, result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    cc = Path(ap.parse_args().compiler).resolve()
    if platform.machine() != "x86_64" or platform.system() != "Linux":
        print("Optimized views tests require x86-64 Linux")
        return
    modes = [["--release", "--strip"], ["--release", "-g"], ["--no-opt"],
             ["--release", "--strip", "--no-simd"], ["--release", "--strip", "--verify-codegen"],
             ["--release", "--strip", "--no-red-zone"], ["--release", "--strip", "--hardened"]]
    with tempfile.TemporaryDirectory(prefix="sweat-opt-views-") as td:
        check_instrumentation(cc, Path(td))
        sp = str(write_source(Path(td), "main.swt", SOURCE))
        imax, umax, core, env = 9223372036854775807, 18446744073709551615, "<std>/core.swt", "<std>/env.swt"
        def mainline(m):
            return line_of(f"    {m} {{ println")

        for mi, flags in enumerate(modes):
            exe = Path(td) / f"views-{mi}"
            build(cc, sp, exe, [*flags, "--no-cache"])
            if mi in (0, 3):
                check_instructions(exe, "--no-simd" not in flags)
            check_loops(exe)
            for text in ("", "x", "ab" * 8, "xé" * 45):
                data = text.encode()
                got = execute(exe, 88, -17, 0, text)
                want = f"{3 + sum(data)} {3 + 2 * sum(data[:-1])} {sum(data) - 17}\n"
                assert (got.returncode, got.stdout, got.stderr) == (0, want, ""), got
            trap(exe, 88, imax - 97 * 16, 0, "integer overflow",
                 [("owned_scan", sp, line_of("    total += to_int(s.byte_at(j))")), ("main", sp, mainline(88))], "a" * 64)
            trap(exe, 89, 0, 0, "String.byte_at out of bounds",
                 [("byte_at", core, None), ("saved_then_shrunk", sp, line_of("for j in n { total +=")), ("main", sp, mainline(89))])
            trap(exe, 90, 0, 0, "ArgView.byte_at out of bounds",
                 [("byte_at", env, None), ("index", env, None),
                  ("reset_counter", sp, line_of("total += s[j] * 2")), ("main", sp, mainline(90))])
            for m, i, u, w in [(0, 0, 0, "100 102 297 101 99 99 101"), (1, 0, 0, "2990087"),
                    (2, 0, 0, "836 798 7"), (2, 1, 0, "836 798 6"), (3, 0, 0, "101003"),
                    (4, 0, 0, "0"), (5, 0, 0, "101 0"), (6, 0, 0, "10028"), (11, 0, 99, "0"),
                    (12, imax, 0, "0"), (18, -1, 0, "1"), (18, 0, 0, "3"),
                    (31, 0, 0, "8"), (31, 0, 1, "11"), (31, 0, 2, "9"), (31, 0, 3, "8"),
                    (31, 0, 4, "9"), (32, 0, 0, "7"), (32, 0, 1, "0"),
                    (33, -1, 6, "25"), (33, 6, 7, "5"), (33, imax, umax, "6"), (33, 0, 8, "10"),
                    (63, 0, 1, "1"), (63, 4, 0, "0"), (63, 7, imax, "0"),
                    (64, 1, 0, "1"), (64, 1, 1, "0"), (64, 7, umax, "0"),
                    (65, 1, 1, "1"), (66, 1, 0, "1"), (66, 1, 1, "0"),
                    (71, 0, 5, "1"), (71, 1, 0, "0"), (71, 0, 0, "1"),
                    (72, 0, 1, "3"), (72, 0, 2, "0"), (74, 0, 0, "1"), (78, -11, 0, "-3"),
                    (80, -100, 0, "1"), (80, 7, 0, "0"),
                    (84, 0, 1, "1"), (84, 1, 0, "0"), (84, 5, imax, "0"), (84, -2, 5, "0"),
                    (85, 1, 0, "1"), (85, 0, 0, "0"), (85, 5, umax, "0")]:
                p = execute(exe, m, i, u, "abcdef", timeout=5)
                assert (p.returncode, p.stdout, p.stderr) == (0, w + "\n", ""), p
            # UTF-8 bytes 0x41, 0xc3, 0xa9 must compare as unsigned even
            # when the subscript result has type Int. Exercise both receivers.
            for m, i, u, w in [(19, 0, 1, 11), (19, 1, 0, 56), (19, 2, 2, 22),
                               (20, 0, 0, 2), (20, 2, 1, 0), (28, 2, 1, 1),
                               (28, 1, 1, 0), (29, 0, 0, 0),
                               (38, 1, 1, (65 - 80) * (195 - 75) + 3),
                               (38, 2, 1, (195 - 80) * (169 - 75) + 3),
                               (39, -9, 0, -8 + 195 + 255), (40, 0, 0, 65 - 195),
                               (41, 0, 0, (65 - 195)**2 + (195 - 169)**2), (42, 0, 0, (65 - 195)**2),
                               (67, 1, 1, (65 - 128) * (169 - 64) + 7),
                               (68, 0, 1, (65 - 128)**2 + (195 - 128)**2),
                               (69, 1, 1, (195 + 3) * (169 - 1)), (69, -1, 1, (195 + 3) * (65 - 1))]:
                p = execute(exe, m, i, u, "Aé", timeout=5)
                assert (p.returncode, p.stdout, p.stderr) == (0, f"{w}\n", ""), p
            for i in (-1, 3, -9223372036854775808, imax):
                trap(exe, 7, i, 0, "StringView index out of bounds", [("index", core, None), ("main", sp, mainline(7))])
            for u in (8, umax):
                trap(exe, 8, 0, u, "String.byte_at out of bounds", [("byte_at", core, None), ("main", sp, mainline(8))])
            for i in (-1, 99):
                trap(exe, 9, i, 0, "ArgView.byte_at out of bounds",
                     [("byte_at", env, None), ("index", env, None), ("main", sp, mainline(9))])
            for u in (100, umax):
                trap(exe, 10, 0, u, "ArgView.byte_at out of bounds", [("byte_at", env, None), ("main", sp, mainline(10))])
            trap(exe, 11, 1, 99, "String.byte_at out of bounds",
                 [("byte_at", core, None), ("cond_byte", sp, line_of("fn cond_byte")), ("main", sp, mainline(11))])
            trap(exe, 12, imax, 1, "integer overflow", [("cond_ovf", sp, line_of("fn cond_ovf")), ("main", sp, mainline(12))])
            trap(exe, 13, 0, 0, "division by zero", [("trap_div", sp, line_of("fn trap_div")), ("main", sp, mainline(13))])
            trap(exe, 81, 0, 0, "division by zero",
                 [("distinct_length", sp, line_of("(i + 2) % t.size")), ("main", sp, mainline(81))])
            for i in (-imax - 1, -87, 0, 91, imax):
                p = execute(exe, 34, i, 0, "Aé")
                rem = abs(i) % 97 * (-1 if i < 0 else 1)
                expect = (65 - 97) * (195 - 53) + 65 * rem
                assert (p.returncode, p.stdout, p.stderr) == (0, f"{expect}\n", ""), p
            # The first product fits, the second may overflow. A magnitude
            # bound also says nothing about the sign of an array index.
            trap(exe, 35, 0, 0, "integer overflow",
                 [("byte_limit", sp, line_of("a[0] * 2147483647")), ("main", sp, mainline(35))])
            trap(exe, 36, 0, 0, "index out of bounds",
                 [("byte_key", sp, line_of("t[key]")), ("main", sp, mainline(36))], "A")
            trap(exe, 37, 0, 0, "integer overflow",
                 [("escaped_byte", sp, line_of("v = b * 2")), ("main", sp, mainline(37))])
            trap(exe, 42, imax, 0, "integer overflow",
                 [("byte_rebound", sp, line_of("  x * x")), ("main", sp, mainline(42))])
            trap(exe, 43, 0, 0, "index out of bounds",
                 [("guarded_pairs", sp, line_of("counts[i] = i")), ("main", sp, mainline(43))], "é" * 17 + "!")
            trap(exe, 60, 0, 0, "index out of bounds",
                 [("guarded_reads", sp, line_of("table[i] = s[i] - 53")), ("main", sp, mainline(60))], "é" * 8 + "!")
            # The second guard can overflow before either bounds check.
            for mode, name, i, j, site in (
                    (63, "guarded_offsets", imax, 0, "if (a + delta < end"),
                    (63, "guarded_offsets", -2, imax, "b + delta < end"),
                    (64, "guarded_unsigned", -1, 0, "if (i + 1usize < end"),
                    (64, "guarded_unsigned", 0, umax, "j + 1usize < end"),
                    (84, "guarded_header", imax, 0, "if (x + step < s.size"),
                    (84, "guarded_header", -2, imax, "y + step < s.size"),
                    (85, "guarded_foreign", -1, 0, "if (x + 1usize < s.len()"),
                    (85, "guarded_foreign", 0, umax, "y + 1usize < s.len()"),
                    (71, "repeated_read", imax, 6, "if (s[i + 1] < s[j]"),
                    (74, "outside_scan", -imax - 1, 0, "if i == 0 || s[i - 1] == 65"),
                    (65, "earlier_index", imax, 1, "if (s[c + d + 1]")):
                trap(exe, mode, i, j, "integer overflow",
                     [(name, sp, line_of(site)), ("main", sp, mainline(mode))])
            for mode, name, i, j, site in (
                    (71, "repeated_read", -2, 7, "if (s[i + 1] < s[j]"),
                    (71, "repeated_read", 4, 5, "s[i + 1] == s[j + 1]"),
                    (72, "different_reads", 5, 0, "other[i] == s[j]"),
                    (73, "changed_read", 0, 5, "      s[i] == s[j])"),
                    (74, "outside_scan", -1, 0, "if i == 0 || s[i - 1] == 65"),
                    (74, "outside_scan", 7, 0, "if i == 0 || s[i - 1] == 65"),
                    (75, "weak_floor", 0, 0, "i >= 0 && s[i - 1] == 65"),
                    (76, "or_body", 0, 0, "    return s[i - 1]"),
                    (78, "branch_update", 3, 0, "return s[i - 3] % 8"),
                    (63, "guarded_offsets", -2, 5, "s[a + delta] <="),
                    (63, "guarded_offsets", 0, 5, "s[b + delta])"),
                    (84, "guarded_header", -2, 0, "s[x + step] <"),
                    (84, "guarded_header", 0, umax - 1, "s[y + step])"),
                    (86, "guarded_windows", -1, 0, "s[a + k] != s[b + k]"),
                    (87, "guarded_prefix", -1, 1, "s[start + n] == s[split + n]"),
                    (66, "later_index", 5, 0, "s[a + b + 1] ==")):
                trap(exe, mode, i, j, "ArgView.byte_at out of bounds",
                     [("byte_at", env, None), ("index", env, None),
                      (name, sp, line_of(site)), ("main", sp, mainline(mode))])
            trap(exe, 85, 0, 1, "ArgView.byte_at out of bounds",
                 [("byte_at", env, None), ("guarded_foreign", sp, line_of("shorter.byte_at(y + 1usize)")),
                  ("main", sp, mainline(85))])
            for mode, name, site in ((59, "mixed_reads", "if s[i] < other[i]"),
                                     (61, "shortened_view", "v += s[i] - 1")):
                trap(exe, mode, 0, 0, "ArgView.byte_at out of bounds",
                     [("byte_at", env, None), ("index", env, None),
                      (name, sp, line_of(site)), ("main", sp, mainline(mode))])
            for mode, name, site in ((44, "mixed_bounds", "s[j + 1] + s[i + 1]"),
                                     (45, "stale_receiver", "data[i] = s[i]")):
                trap(exe, mode, 0, 0, "ArgView.byte_at out of bounds",
                     [("byte_at", env, None), ("index", env, None),
                      (name, sp, line_of(site)), ("main", sp, mainline(mode))])
            for mode, name, i, site in (
                    (47, "nested_tail", 0, "v += s[i + 1] + s[j + 1]"),
                    (49, "changed_step", 0, "v += s[i] + s[j]"),
                    (49, "changed_step", 1, "v += s[i] + s[j]"),
                    (50, "unknown_start", -1, "v += s[j] + s[i]"),
                    (51, "other_length", 0, "v += s[i + 1] + s[j]"),
                    (53, "split_changed", 0, "v += s[left + j - 1]"),
                    (54, "split_shrink", 0, "v += s[j + left - 1]"),
                    (55, "split_other", 0, "v += short[left + j - 1]"),
                    (56, "split_empty", 36, "    v += s[i - 1]"),
                    (83, "split_reassigned", 0, "v += i + s[left + j - 1]")):
                trap(exe, mode, i, 0, "ArgView.byte_at out of bounds",
                     [("byte_at", env, None), ("index", env, None),
                      (name, sp, line_of(site)), ("main", sp, mainline(mode))], "é" * 17 + "!")
            trap(exe, 50, imax, 0, "integer overflow",
                 [("unknown_start", sp, line_of("var j = i + delta")), ("main", sp, mainline(50))])
            trap(exe, 52, -imax - 1, 0, "integer overflow",
                 [("split_pressure", sp, line_of("right = length - left")), ("main", sp, mainline(52))])
            trap(exe, 82, -imax - 1, 0, "integer overflow",
                 [("split_direct", sp, line_of("right = s.size - left")), ("main", sp, mainline(82))])
            # Keep the left operand live through a checked right subscript,
            # including when the left call changed the view's data and length.
            for mode, name, i, j, site in (
                    (38, "byte_terms", 0, imax, "let b = a[i - 1]"),
                    (38, "byte_terms", 1, 6, "(a[j + i - 1] - 75)"),
                    (67, "byte_product", 0, imax, "((s[i - 1] - 128)"),
                    (67, "byte_product", 1, 5, "(s[j + 1] - 64)"),
                    (69, "reused_index", 4, 2, "i = (s[j] + 3)"),
                    (39, "byte_order", imax - 1, 5, "(a[j + 1] + 255)"),
                    (40, "after_advance", 5, 0, "take_byte(inout a) - a[i]")):
                trap(exe, mode, i, j, "ArgView.byte_at out of bounds",
                     [("byte_at", env, None), ("index", env, None),
                      (name, sp, line_of(site)), ("main", sp, mainline(mode))])
            for mode, name, i, j, site in (
                    (38, "byte_terms", -imax - 1, imax, "let b = a[i - 1]"),
                    (38, "byte_terms", 1, imax, "(a[j + i - 1] - 75)"),
                    (67, "byte_product", -imax - 1, imax, "((s[i - 1] - 128)"),
                    (67, "byte_product", 1, imax, "(s[j + 1] - 64)"),
                    (69, "reused_index", imax, 1, "i = (s[j] + 3)"),
                    (39, "byte_order", imax, imax, "  ((i + 1) +"),
                    (39, "byte_order", 0, imax, "(a[j + 1] + 255)"),
                    (39, "byte_order", imax - 1, 0, "  ((i + 1) +")):
                trap(exe, mode, i, j, "integer overflow",
                     [(name, sp, line_of(site)), ("main", sp, mainline(mode))])
            trap(exe, 14, 99, 0, "MyView index out of bounds",
                 [("index", sp, line_of('panic("MyView index out of bounds")')),
                  ("custom_view", sp, line_of("fn custom_view")), ("main", sp, mainline(14))])
            for i in (-1, 3):
                trap(exe, 15, i, 0, "StringView index out of bounds",
                     [("index", core, None), ("inline_view", sp, line_of("fn inline_view")),
                      ("call_inline_view", sp, line_of("fn call_inline_view")), ("main", sp, mainline(15))])
            trap(exe, 16, 0, 99, "String.byte_at out of bounds",
                 [("byte_at", core, None), ("inline_str", sp, line_of("fn inline_str")),
                  ("call_inline_str", sp, line_of("fn call_inline_str")), ("main", sp, mainline(16))])
            for i in (-1, 99):
                trap(exe, 17, i, 0, "ArgView.byte_at out of bounds",
                     [("byte_at", env, None), ("index", env, None), ("inline_arg", sp, line_of("fn inline_arg")),
                      ("call_inline_arg", sp, line_of("fn call_inline_arg")), ("main", sp, mainline(17))])
            trap(exe, 18, 99, 0, "ArgView.byte_at out of bounds",
                 [("byte_at", env, None), ("index", env, None), ("skip_trap", sp, line_of("fn skip_trap")), ("main", sp, mainline(18))])
            # Two invalid indices must still fail at the first source line.
            for i, u, site in [(-1, 99, "  if (a[i]"), (0, 6, "< a[j])")]:
                trap(exe, 19, i, u, "ArgView.byte_at out of bounds",
                     [("byte_at", env, None), ("index", env, None),
                      ("arg_cmp", sp, line_of(site)), ("main", sp, mainline(19))])
            for i, u, site in [(6, 99, "less = (a.byte_at(i)"), (5, 8, "< b.byte_at(j)")]:
                trap(exe, 20, i, u, "String.byte_at out of bounds",
                     [("byte_at", core, None), ("str_cmp", sp, line_of(site)), ("main", sp, mainline(20))])
            # Evaluate left arithmetic, left bounds, right arithmetic and
            # right bounds in source order, even when several would fail.
            for i, u, site in [(0, imax, "if (a[i - 1]"), (2, imax - 2, "> a[j + i - 1]")]:
                trap(exe, 28, i, u, "ArgView.byte_at out of bounds",
                     [("byte_at", env, None), ("index", env, None),
                      ("arg_pair", sp, line_of(site)), ("main", sp, mainline(28))])
            for i, u, site in [(-imax - 1, 0, "if (a[i - 1]"), (1, imax, "> a[j + i - 1]")]:
                trap(exe, 28, i, u, "integer overflow",
                     [("arg_pair", sp, line_of(site)), ("main", sp, mainline(28))])
            for i, u, site in [(5, umax, "if (s.byte_at(i +"), (0, 4, "< s.byte_at(j +")]:
                trap(exe, 29, i, u, "String.byte_at out of bounds",
                     [("byte_at", core, None), ("str_pair", sp, line_of(site)), ("main", sp, mainline(29))])
            for u in (umax, umax - 1):
                trap(exe, 29, 0, u, "integer overflow",
                      [("str_pair", sp, line_of("< s.byte_at(j +")), ("main", sp, mainline(29))])
            flags = [("byte_flags", sp, line_of("let high = s.byte_at")), ("main", sp, line_of("println(\"{byte_flags"))]
            trap(exe, 32, 0, 2, "String.byte_at out of bounds", [("byte_at", core, None), *flags])
            trap(exe, 32, 0, umax, "integer overflow", flags)
            for i, u, site in [(-1, 32, "if (s[p]"), (0, 33, "> s[j])")]:
                trap(exe, 22, i, u, "ArgView.byte_at out of bounds",
                     [("byte_at", env, None), ("index", env, None),
                      ("pivot_count", sp, line_of(site)), ("main", sp, mainline(22))], "é" * 16)
            # Overflow in the first vector or the scalar tail must report the original increment.
            for room in (0, 16):
                trap(exe, 23, imax - room, 0, "integer overflow",
                     [("signed_count", sp, line_of("if s.byte_at(j) !=")), ("main", sp, mainline(23))], "x" * 17)
                trap(exe, 24, 0, umax - room, "integer overflow",
                     [("unsigned_count", sp, line_of("if s[j] >=")), ("main", sp, mainline(24))], "é" * 9)
    print(f"Optimized views passed across {len(modes)} modes")


if __name__ == "__main__":
    main()
