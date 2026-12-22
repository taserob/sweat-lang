"""Check StringView ownership, byte ranges, parsing and allocation costs."""
import argparse
from pathlib import Path
import statistics
import subprocess
import tempfile

from test_backends import QEMU, run_wasm_wasi


SOURCE = r'''@forbid(unsafe)
module string_views
use std.core (StringView, unsigned_abs)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_int, to_u8, to_u64)
use std.strings (lines, split, split_ascii_whitespace)
use std.time (monotonic_ns)
use std.unicode (grapheme_iter, word_iter, words, grapheme_count, str_width, truncate_to_width, to_lowercase, normalize_nfc, normalize_nfd)

fn copy_within() {
  var empty = Bytes.empty()
  assert (inout empty).try_copy_within(0usize, 0usize, 0usize)
  assert !(inout empty).try_copy_within(1usize, 0usize, 0usize)
  var original = Bytes.filled(1031usize, 0u8)
  for i in 0usize..original.len() { original[i] = to_u8((i * 73usize + 11usize) & 255usize) }
  let sizes = List.from([1usize, 2usize, 7usize, 8usize, 9usize, 15usize, 16usize, 17usize, 63usize, 127usize, 128usize, 129usize, 256usize, 649usize])
  let gaps = List.from([1usize, 2usize, 7usize, 8usize, 13usize, 64usize, 127usize, 128usize, 129usize, 321usize])
  let n = original.len()
  var alias = original
  let before = heap_alloc_count()
  assert (inout alias).try_copy_within(n, 0usize, n)
  assert (inout alias).try_copy_within(0usize, n, 0usize)
  assert !(inout alias).try_copy_within(n, 1usize, 0usize)
  assert !(inout alias).try_copy_within(0usize, n, 1usize)
  assert !(inout alias).try_copy_within(0usize, USize.max, 0usize)
  assert !(inout alias).try_copy_within(USize.max, 2usize, 0usize)
  assert !(inout alias).try_copy_within(0usize, 0usize, USize.max)
  assert heap_alloc_count() == before
  for gap in gaps {
    for size in sizes {
      for right in 0..2 {
        let lo = n - gap - size
        let hi = lo + gap
        let from = if right == 0 { lo } else { hi }
        let dest = if right == 0 { hi } else { lo }
        var data = original
        assert (inout data).try_copy_within(from, size, dest)
        assert data.len() == n
        for j in 0usize..n {
          let src = if j >= dest && j < dest + size { from + (j - dest) } else { j }
          assert data[j] == original[src] && original[j] == to_u8((j * 73usize + 11usize) & 255usize)
        }
      }
    }
  }
  var own = Bytes.from_string("abcdef")
  let unique = heap_alloc_count()
  assert (inout own).try_copy_within(1usize, 5usize, 0usize)
  assert heap_alloc_count() == unique
  assert own.as_string() == "bcdeff"
}

fn trimmed() {
  let text = "x \t\ré\0π\n y"
  let view = text.view(1usize, text.len() - 1usize)
  let owned = "a" + "b"
  let before = heap_alloc_count()
  let middle = view.trim()
  assert middle.len() == 5usize && middle.starts_with("é") && middle.ends_with("π")
  assert middle.size == 5 && middle[0] == 195 && middle[1] == 169
  assert middle[2] == 0 && middle[4] == 128 && middle.subslice(3usize, 5usize)[0] == 207
  assert view.subslice(1usize, 3usize).trim().is_empty()
  assert view.subslice(2usize, 2usize).trim().is_empty()
  assert owned.trim() == "ab"
  assert heap_alloc_count() == before
  assert middle.to_string() == "é\0π" && view.to_string().trim() == middle.to_string()
  assert " \t\r\n".trim() == "" && " ".trim() == " "
}

fn newlines() {
  let binary = String.from_bytes(List.from([255u8, 0u8, 128u8]))
  let clean = binary + "\nπ\n\u{2028}"
  let raw = "\r\n" + binary + "\rπ\n\u{2028}\r\r\n\r"
  let expected = "\n" + clean + "\n\n\n"
  let mark = heap_alloc_count()
  assert "".normalize_newlines().is_empty()
  assert clean.normalize_newlines() == clean
  assert heap_alloc_count() == mark
  let text = raw.normalize_newlines()
  assert text == expected && text.normalize_newlines() == text
  assert heap_alloc_count() == mark + 1
  for len in 0usize..132usize {
    let prefix = "z".repeat(len)
    let body = prefix + "\r\n" + prefix + "\r"
    assert body.normalize_newlines() == prefix + "\n" + prefix + "\n"
  }
}

fn byte_ranges() {
  let empty = Bytes.empty()
  assert empty.sum_range(0usize, USize.max) == 0u64
  var data = Bytes.filled(4127usize, 255u8)
  assert data.sum_range(1usize, 4096usize) == 1044480u64
  for i in 0usize..data.len() { data[i] = to_u8((i * 187usize + i / 257usize) % 256usize) }
  let before = heap_alloc_count()
  for start in 0usize..16usize {
    var sum = 0u64
    var count = 0usize
    for n in 0usize..2067usize {
      if n < 35usize || n % 512usize < 10usize || n % 512usize >= 503usize {
        assert data.sum_range(start, n) == sum
        assert data.count_byte_range(255u8, start, n) == count
      }
      let byte = data[start + n]
      sum += to_u64(byte)
      if byte == 255u8 { count += 1usize }
    }
  }
  let last = data.len() - 1usize
  assert data.sum_range(last, USize.max) == to_u64(data[last])
  assert data.sum_range(data.len(), USize.max) == 0u64
  assert data.sum_range(USize.max, USize.max) == 0u64
  assert data.count_byte_range(0u8, USize.max, USize.max) == 0usize
  assert heap_alloc_count() == before
  for n in 0usize..130usize {
    let offset = data.len() - n
    let prefix = String.from_bytes_range(data, offset, n)
    let mark = heap_alloc_count()
    assert data.starts_with_at(prefix, offset)
    assert !data.starts_with_at(prefix, offset + 1usize)
    for i in offset..data.len() {
      let saved = data[i]
      data[i] = saved ^ 1u8
      assert !data.starts_with_at(prefix, offset)
      data[i] = saved
    }
    assert heap_alloc_count() == mark
  }
}

fn scalar_views() {
  var text = "ABC" + String.from_int(5) + "é🚀Z"
  let first = heap_alloc_count()
  var iter = text.view(3usize, text.len() - 1usize).codepoints()
  text = "gone"
  assert iter.offset() == 0usize
  assert iter.next().unwrap_or(0u32) == 53u32 && iter.offset() == 1usize
  let rest = iter.remaining()
  var copy = iter
  assert iter.next().unwrap_or(0u32) == 233u32 && iter.offset() == 3usize
  assert iter.next().unwrap_or(0u32) == 0x1f680u32 && iter.offset() == 7usize
  assert iter.next().is_none() && iter.next().is_none() && iter.remaining().is_empty()
  assert copy.next().unwrap_or(0u32) == 233u32 && rest.len() == 6usize
  var split = rest.subslice(1usize, 5usize).codepoints()
  assert split.next().unwrap_or(0u32) == 0xfffdu32 && split.offset() == 1usize
  assert split.next().unwrap_or(0u32) == 0xfffdu32 && split.offset() == 4usize
  assert split.next().is_none()
  var empty = "".codepoints()
  assert empty.next().is_none() && empty.offset() == 0usize
  var sum = 0u32
  for cp in "a\0é🚀".codepoints() { sum += cp }
  assert sum == 97u32 + 233u32 + 0x1f680u32
  assert heap_alloc_count() == first
  assert rest.to_string() == "é🚀"
}

fn unicode_spans() {
  let s = "A\u{301}\r\n🇳🇿👩\u{200d}💻Z"
  let before = heap_alloc_count()
  var it = grapheme_iter(s)
  let a = it.next() else { assert false; return }
  assert a.start == 0usize && a.end == 3usize
  var again = it
  let last = [5usize, 13usize, 24usize, 25usize]
  var at = a.end
  for end in last {
    let span = it.next() else { assert false; return }
    assert span.start == at && span.end == end
    at = end
  }
  assert it.next().is_none() && it.next().is_none()
  let crlf = again.next() else { assert false; return }
  assert crlf.end == 5usize
  assert grapheme_count(s) == 5usize && grapheme_count("") == 0usize
  assert str_width(s) == 6usize && heap_alloc_count() == before
  var split = word_iter("can't 3.14! אב\"ג")
  let ranges = [5usize, 6usize, 10usize, 11usize, 12usize, 19usize]
  var next = 0usize
  let copy = split
  for end in ranges {
    let piece = split.next() else { assert false; return }
    assert piece.start == next && piece.end == end
    next = piece.end
  }
  assert split.next().is_none() && split.next().is_none()
  var original = copy
  let first = original.next() else { assert false; return }
  assert first.start == 0usize && first.end == 5usize
  var empty = word_iter("")
  assert empty.next().is_none()
  assert str_width(" \t\u{1f}A\u{7f}Z!0\r\n") == 5usize
  assert grapheme_count("123\r\n45678") == 9usize
  assert heap_alloc_count() == before
  let full = words("ab.\u{301}cd \u{301}!")
  assert full.len() == 3usize && full[0usize] == "ab.\u{301}cd" && full[1usize] == " \u{301}" && full[2usize] == "!"
  assert truncate_to_width(s, 3usize) == "A\u{301}\r\n🇳🇿"
  assert to_lowercase("ΣΣ ΑΣ\u{301} ΣΑ") == "σς ας\u{301} σα"
  let above = "\u{315}".repeat(44usize)
  let below = "\u{316}".repeat(37usize)
  let in_order = below + above
  let permuted = above + below
  assert normalize_nfd("a" + permuted + "b" + permuted) == "a" + in_order + "b" + in_order
  assert normalize_nfc("A\u{30a}!" + permuted) == "Å!" + in_order
  assert normalize_nfd(above + "\u{301}\u{300}" + below) == below + "\u{301}\u{300}" + above
}

fn checked_utf8() {
  var data = Bytes.from_string("!Aé漢🚀\0?")
  let start = 1usize
  let width = data.len() - 2usize
  let before = heap_alloc_count()
  assert data.is_valid_utf8_range(start, width)
  assert data.is_valid_utf8_range(data.len(), 0usize)
  assert !data.is_valid_utf8_range(data.len() + 1usize, 0usize)
  assert !data.is_valid_utf8_range(1usize, 0xffffffffffffffffusize)
  assert String.from_utf8_range(data, 0xffffffffffffffffusize, 1usize).is_none()
  let empty = String.from_utf8_range(data, data.len(), 0usize) else panic("empty")
  assert empty == ""
  // Reject a truncated sequence even when the next field completes it.
  assert String.from_utf8_range(data, 2usize, 1usize).is_none()
  assert String.from_utf8_range(data, 3usize, 1usize).is_none()
  assert String.from_utf8_range(data, 4usize, 2usize).is_none()
  assert String.from_utf8_range(data, 7usize, 3usize).is_none()
  assert heap_alloc_count() == before
  let owned = String.from_utf8_range(data, start, width) else panic("missing")
  assert heap_alloc_count() == before + 1
  data[1usize] = 0xffu8
  assert owned == "Aé漢🚀\0" && owned.is_valid_utf8()
  assert !String.from_bytes(data).is_valid_utf8()
  assert String.from_utf8_range(data, start, width).is_none()
  assert data.is_valid_utf8_range(2usize, 9usize)
  let mark = heap_alloc_count()
  assert data.copy_range(USize.max, USize.max).is_empty()
  assert data.copy_range(0usize, 0usize).is_empty()
  assert String.from_bytes_range(data, USize.max, 1usize) == ""
  assert String.from_bytes_range(data, data.len(), USize.max) == ""
  assert heap_alloc_count() == mark
  var part = data.copy_range(1usize, USize.max)
  let raw = String.from_bytes_range(data, 1usize, USize.max)
  assert part.len() == data.len() - 1usize && raw == String.from_bytes(part)
  assert String.from_bytes_range(data, 2usize, 2usize) == "é"
  part[0usize] = 65u8
  assert data[1usize] == 0xffu8 && raw.byte_at(0usize) == 0xffu8
  assert String.from_bytes(part) == "Aé漢🚀\0?"
}

fn saved(n: Int) -> StringView {
  ("id=" + String.from_int(n)).view(3usize, 100usize)
}

fn saved_field(n: Int) -> StringView {
  var fields = split("id=" + String.from_int(n), "=")
  let _ = fields.next_range()
  fields.next_view() else panic("missing value")
}

fn saved_word(n: Int) -> StringView {
  var words = split_ascii_whitespace("\t " + String.from_int(n))
  words.next_view() else panic("missing word")
}

fn cursors() {
  assert saved_field(-17).parse_int().unwrap_or(0) == -17
  assert saved_word(42).parse_int().unwrap_or(0) == 42
  var fields = split("::a::::π::", "::")
  let leading = fields.next_view() else panic("leading field")
  let (a, b) = fields.next_range() else panic("inner field")
  assert leading.is_empty() && a == 2usize && b == 3usize
  assert fields.next().unwrap_or("-") == ""
  let pi = fields.next_view() else panic("pi")
  let trailing = fields.next_view() else panic("trailing field")
  assert trailing.is_empty() && fields.next_view().is_none() && fields.next().is_none()
  assert pi.len() == 2usize && pi.to_string() == "π"
  var empty = split("", "")
  let once = empty.next_view() else panic("empty field")
  assert once.is_empty() && empty.next_view().is_none()
  var rows = lines("42\r\n\n-3\r\n")
  let first = rows.next_view() else panic("first")
  let second = rows.next_view() else panic("second")
  assert first.parse_int().unwrap_or(0) == 42 && second.is_empty()
  assert rows.next().unwrap_or("") == "-3" && rows.next_view().is_none()
  var words = split_ascii_whitespace(" \t\nalpha\0z  beta\r\n gamma ")
  let word = words.next_view() else panic("word")
  assert word.to_string() == "alpha\0z" && words.next().unwrap_or("") == "beta"
  assert words.count() == 1usize && words.next_view().is_none()
}

fn lifetimes() {
  var views: List[StringView] = List.empty()
  for n in 0..128 { views.push(saved(n)) }
  let original = views
  views[0usize] = saved(-1)
  assert views[0usize].parse_int().unwrap_or(0) == -1
  for n in 0usize..original.len() {
    assert original[n].parse_int().unwrap_or(-1) == to_int(n)
  }
  var text = "a=" + String.from_int(123)
  let (key, value) = text.view(0usize, text.len()).split_once("=") else panic("split")
  text = "overwritten"
  assert key.to_string() == "a" && value.parse_int().unwrap_or(0) == 123
  let before = heap_alloc_count()
  let copy = value.to_string()
  assert heap_alloc_count() == before + 1u64
  assert copy == "123" && text == "overwritten"
  assert saved(-9223372036854775807 - 1).parse_int().unwrap_or(0) == Int.min
  assert "9223372036854775808".view(0usize, 99usize).parse_int().is_none()
  assert "-".view(0usize, 1usize).parse_int().is_none()
}

fn tagged(n: Int) -> StringView {
  let raw = "!<id:" + String.from_int(n) + ">?"
  let field = raw.view(1usize, raw.len() - 1usize)
  let value = field.strip_prefix("<id:") else panic("prefix")
  value.strip_suffix(">") else panic("suffix")
}

fn change(inout s: String) -> String {
  s = "changed"
  "123"
}

fn affixes() {
  // A by-value String receiver is evaluated before its argument.
  var s = String.from_int(1234)
  assert s.starts_with(change(inout s)) && s == "changed"
  s = String.from_int(4123)
  assert s.ends_with(change(inout s)) && s == "changed"
  assert tagged(-42).parse_int().unwrap_or(0) == -42
  let invalid = String.from_bytes(List.from([255u8, 0u8, 195u8]))
  let raw = "a" + invalid + invalid + "b"
  let middle = raw.view(1usize, raw.len() - 1usize)
  let left = invalid + invalid + "b"
  let right = "a" + invalid + invalid
  let bytes = Bytes.from_string(raw)
  let before = heap_alloc_count()
  assert bytes.starts_with_at(invalid, 1usize)
  assert bytes.starts_with_at(right, 0usize) && bytes.starts_with_at(left, 1usize)
  assert !bytes.starts_with_at(invalid, 2usize)
  assert !bytes.starts_with_at(invalid, bytes.len() - 1usize)
  assert !bytes.starts_with_at("b", USize.max)
  assert bytes.starts_with_at("", bytes.len())
  assert !bytes.starts_with_at("", bytes.len() + 1usize)
  assert raw.starts_with_at(invalid, 1usize)
  assert raw.starts_with_at(invalid, 1usize + invalid.len())
  assert !raw.starts_with_at(invalid, 2usize)
  assert !raw.starts_with_at(invalid, raw.len())
  assert raw.starts_with_at("", raw.len())
  assert !raw.starts_with_at("", raw.len() + 1usize)
  assert !raw.starts_with_at("!", 0xffffffffusize)
  assert !middle.starts_with(left) && !middle.ends_with(right)
  assert middle.strip_prefix(left).is_none() && middle.strip_suffix(right).is_none()
  let tail = middle.strip_prefix(invalid) else panic("raw prefix")
  let head = middle.strip_suffix(invalid) else panic("raw suffix")
  assert tail.len() == invalid.len() && head.len() == invalid.len()
  let empty = tail.strip_suffix(invalid) else panic("exact match")
  assert empty.is_empty() && empty.starts_with("") && empty.ends_with("")
  assert empty.strip_prefix(invalid).is_none() && empty.strip_suffix(invalid).is_none()
  assert before == heap_alloc_count()
  assert head.to_string() == invalid && tail.to_string() == invalid
}

fn joins() {
  let invalid = String.from_bytes(List.from([255u8, 0u8, 195u8]))
  let fields = List.from(["", invalid, "", "x", "π", ""])
  let none: List[String] = List.empty()
  let single = List.from([invalid])
  let blanks = List.filled(4usize, "")
  let before = heap_alloc_count()
  assert none.join(invalid) == "" && single.join(invalid) == invalid
  assert blanks.join("") == "" && heap_alloc_count() == before
  assert blanks.join("\0") == "\0\0\0"
  assert heap_alloc_count() == before + 1
  for sep in List.from(["", "\0", ",", "↔", invalid]) {
    let expected = sep + invalid + sep + sep + "x" + sep + "π" + sep
    let mark = heap_alloc_count()
    let got = fields.join(sep)
    assert heap_alloc_count() == mark + 1
    assert got == expected && got.starts_with(sep) && got.ends_with(sep)
  }
}

fn repeats() {
  var text = "π" + String.from_int(42)
  let before = heap_alloc_count()
  assert "".repeat(USize.max).is_empty() && text.repeat(0usize).is_empty()
  let single = text.repeat(1usize)
  text = ""
  assert single == "π42" && heap_alloc_count() == before
  let raw = String.from_bytes(List.from([255u8, 0u8, 195u8]))
  for part in List.from(["x", "λ\0🙂", raw, single, "12345678901234567"]) {
    for count in List.from([2usize, 3usize, 4usize, 7usize, 8usize, 9usize, 31usize, 127usize, 257usize]) {
      let mark = heap_alloc_count()
      let joined = part.repeat(count)
      assert heap_alloc_count() == mark + 1u64
      assert joined.len() == part.len() * count
      for i in 0usize..joined.len() { assert joined.byte_at(i) == part.byte_at(i % part.len()) }
    }
  }
}

fn owned_splits() {
  var text = "λ\0" + String.from_int(-12) + "\0z"
  let before = heap_alloc_count()
  let (left, rest) = text.split_once("\0") else panic("first")
  let (front, right) = text.rsplit_once("\0") else panic("last")
  assert heap_alloc_count() == before + 4u64
  text = ""
  assert left == "λ" && rest == "-12\0z" && front == "λ\0-12" && right == "z"
  let start = heap_alloc_count()
  let (a, b) = text.split_once("") else panic("empty")
  let (c, d) = "x".rsplit_once("x") else panic("exact")
  assert a.is_empty() && b.is_empty() && c.is_empty() && d.is_empty()
  assert heap_alloc_count() == start
}

fn decimals() {
  assert unsigned_abs(Int.min) == 9223372036854775808u64
  assert unsigned_abs(Int.max) == 9223372036854775807u64
  assert unsigned_abs(0) == 0u64 && unsigned_abs(42) == unsigned_abs(-42)
  assert String.from_int(-998).parse_int().unwrap_or(0) == -998
  assert String.from_int(998).parse_u64().unwrap_or(0u64) == 998u64
  let framed = "x18446744073709551615y"
  let lo = 1usize
  let hi = framed.len() - 1usize
  let before = heap_alloc_count()
  assert framed.parse_u64_range(lo, hi).unwrap_or(0u64) == U64.max
  assert framed.view(lo, hi).parse_u64().unwrap_or(0u64) == U64.max
  assert framed.parse_u64_range(hi, lo).is_none()
  assert framed.parse_u64_range(hi, hi).is_none()
  assert framed.parse_u64_range(lo, 0xffffffffffffffffusize).is_none()
  assert framed.parse_u64_range(0usize, hi).is_none()
  assert framed.parse_u64_range(lo, hi + 1usize).is_none()
  assert "00018446744073709551615".parse_u64().unwrap_or(0u64) == U64.max
  assert "00018446744073709551616".parse_u64().is_none()
  assert "18446744073709551609".parse_u64().unwrap_or(0u64) == 18446744073709551609u64
  assert "100000000000000000000".parse_u64().is_none()
  assert "-0009223372036854775808".parse_int().unwrap_or(0) == Int.min
  assert "+0009223372036854775807".parse_int().unwrap_or(0) == Int.max
  assert "-0009223372036854775809".parse_int().is_none()
  assert "+0009223372036854775808".parse_int().is_none()
  assert "000000000000000000000000".parse_u64().unwrap_or(1u64) == 0u64
  assert "000000000000000000000000".parse_int().unwrap_or(1) == 0
  assert heap_alloc_count() == before
  for sign in ["+", "-", "++1", "-+1", "+0", "-9", "+10", "-10"] {
    assert sign.parse_u64().is_none()
    assert sign.parse_int().is_some() == (sign.len() > 1usize && sign.byte_at(1usize) >= 48u8)
  }
  // Vary every byte in each lane, including high bits, NUL and punctuation.
  // Check both word widths after the first eight digits, plus the
  // three-digit shortcut. Every tested position must reject a sign.
  for group in [1usize, 4usize, 8usize] {
    let first = if group == 1usize { 3usize } else { 9usize }
    let hi = first + group
    for lane in 0usize..group {
      var raw = Bytes.from_string("900000000000000009")
      for code in 0..256 {
        raw[first + lane] = to_u8(code)
        let text = String.from_bytes(raw)
        let value = text.parse_int_range(1usize, hi)
        let magnitude = text.view(1usize, hi).parse_u64()
        if code >= 48 && code <= 57 {
          var expected = code - 48
          for _ in lane + 1usize..group { expected *= 10 }
          assert value.unwrap_or(-1) == expected
          assert magnitude.unwrap_or(U64.max) == to_u64(expected)
        } else {
          assert value.is_none() && magnitude.is_none()
        }
      }
    }
  }
}

fn reverse_fields() {
  var text = "xxababa" + String.from_int(42)
  let field = text.view(2usize, 7usize)
  let before = heap_alloc_count()
  let (left, right) = field.rsplit_once("aba") else panic("overlap")
  let (full, empty) = field.rsplit_once("") else panic("empty delimiter")
  assert field.rsplit_once("a4").is_none() && field.rsplit_once("x").is_none()
  assert left.len() == 2usize && right.is_empty() && empty.is_empty()
  assert heap_alloc_count() == before
  text = ""
  assert left.to_string() == "ab" && full.to_string() == "ababa"
  // A zero before a one byte can create a false high bit in subtraction-based scans.
  for n in 1usize..33usize {
    for i in 0usize..n {
      var bytes = List.filled(n, 1u8)
      bytes[i] = 0u8
      let s = String.from_bytes(bytes)
      assert bytes.last_index_of("\0".as_bytes()).unwrap_or(n) == i
      assert s.last_index_of("\0").unwrap_or(n) == i
      assert s.view(i + 1usize, n).last_index_of("\0").is_none()
    }
  }
}

fn ranges() {
  let text = "x:é\0🦊ab::42:"
  let n = text.len()
  let huge = 0xffffffffusize
  assert text.view(huge, huge).is_empty()
  assert text.view(1usize, huge).subslice(huge, 1usize).is_empty()
  // Include empty, reversed and oversized ranges, and cuts inside a code point.
  for lo in 0usize..(n + 2usize) {
    for hi in 0usize..(n + 2usize) {
      let owner = text.slice(lo, hi)
      let end = if hi < n { hi } else { n }
      let before = heap_alloc_count()
      let v = text.view(lo, hi)
      let len = if lo < end { end - lo } else { 0usize }
      assert v.len() == len && v.is_empty() == (len == 0usize)
      for i in 0usize..len {
        let byte = v.get(i) else panic("missing byte")
        assert byte == text.byte_at(lo + i)
      }
      assert v.get(len).is_none() && v.get(huge).is_none()
      assert v.find_byte(58u8, huge).is_none()
      for start in 0usize..(len + 2usize) {
        assert v.find_byte(58u8, start).unwrap_or(huge) == owner.find_byte(58u8, start).unwrap_or(huge)
      }
      for sep in ["", ":", "::", "é", "\0", "🦊", "42:"] {
        assert v.index_of(sep).unwrap_or(huge) == owner.index_of(sep).unwrap_or(huge)
        assert v.last_index_of(sep).unwrap_or(huge) == owner.last_index_of(sep).unwrap_or(huge)
        assert v.starts_with(sep) == owner.starts_with(sep)
        assert owner.starts_with_at(sep, 0usize) == owner.starts_with(sep)
        if hi == n && lo <= n { assert text.starts_with_at(sep, lo) == v.starts_with(sep) }
        assert v.ends_with(sep) == owner.ends_with(sep)
        assert v.strip_prefix(sep).is_some() == owner.starts_with(sep)
        assert v.strip_suffix(sep).is_some() == owner.ends_with(sep)
      }
      assert heap_alloc_count() == before
      assert v.to_string() == owner
      assert v.subslice(1usize, huge).to_string() == owner.slice(1usize, huge)
    }
  }
  let field = "xxab::yy".view(2usize, 5usize)
  assert field.split_once("::").is_none()
  let (empty, all) = field.split_once("") else panic("empty separator")
  assert empty.is_empty() && all.to_string() == "ab:"
  let (a, b) = "xxab::yy".view(2usize, 7usize).split_once("::") else panic("missing separator")
  assert a.to_string() == "ab" && b.to_string() == "y"
  // Repeated endpoint matches reach the fallback. Its byte probe can
  // miss, find a false positive or locate the last possible start.
  let prefix = List.filled(512usize, "ab").join("")
  for before in [prefix, prefix + "cc" + prefix] {
    for needle in ["ababcbab", "ababcbababab", "ababababababcbababababababab"] {
      let run = "!" + before + needle
      assert run.view(1usize, run.len() - 1usize).index_of(needle).is_none()
      assert run.view(1usize, run.len()).index_of(needle).unwrap_or(huge) == before.len()
      assert run.index_of_from(needle, 1usize).unwrap_or(huge) == before.len() + 1usize
      assert run.as_bytes().index_of(needle.as_bytes()).unwrap_or(huge) == before.len() + 1usize
    }
  }
  // A distant probe can precede the final byte of an equal-ended needle.
  let repeated = List.filled(256usize, "a").join("")
  let last = repeated + "aaacaaaa"
  assert last.index_of("aaacaaaa").unwrap_or(huge) == repeated.len()
  assert last.view(0usize, last.len() - 1usize).index_of("aaacaaaa").is_none()
}

fn measure[T](inout rows: T, own: Bool, label: String) io {
  var sum = 0
  let before = heap_alloc_count()
  let begin = monotonic_ns()
  loop {
    if own {
      let row = rows.next() else { break }
      let (name, n) = row.split_once("=") else panic("split")
      sum += to_int(name.len()) + n.parse_int().unwrap_or(-1)
    } else {
      let row = rows.next_view() else { break }
      let (name, n) = row.split_once("=") else panic("split")
      sum += to_int(name.len()) + n.parse_int().unwrap_or(-1)
    }
  }
  let elapsed = monotonic_ns() - begin
  let allocs = heap_alloc_count() - before
  assert sum == NROWS * (11 + 12345)
  if !own { assert allocs == 0u64 }
  println("{label} {own} {elapsed} {allocs}")
}

fn workload() io {
  let data = List.filled(NROWSusize, "unit.number=12345").join("\n")
  for i in 0..RUNS {
    for own in [i % 2 == 0, i % 2 != 0] {
      var rows = lines(data)
      measure(inout rows, own, "lines")
      var words = split_ascii_whitespace(data)
      measure(inout words, own, "words")
    }
  }
}

fn ascii_case() {
  let before = heap_alloc_count()
  assert "".is_ascii() && "".to_upper() == "" && "".to_lower() == ""
  assert "A\0z".is_ascii() && !"aé".is_ascii()
  assert heap_alloc_count() == before
  assert "0Zéπ\0a".to_lower() == "0zéπ\0a"
  assert "0Zéπ\0a".to_upper() == "0Zéπ\0A"
  // Move every byte value through every possible position in a word.
  for offset in 0usize..8usize {
    var bytes = Bytes.filled(256usize + offset, 255u8)
    for i in 0usize..256usize { bytes[offset + i] = to_u8(i) }
    let text = String.from_bytes(bytes)
    let mark = heap_alloc_count()
    let lower = text.to_lower()
    let upper = text.to_upper()
    assert !text.is_ascii() && !lower.is_ascii() && !upper.is_ascii()
    assert lower.to_lower() == lower && upper.to_upper() == upper
    assert heap_alloc_count() == mark + 2
    for i in 0usize..bytes.len() {
      let c = bytes[i]
      let lo = if c >= 65u8 && c <= 90u8 { c + 32u8 } else { c }
      let hi = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
      assert text.byte_at(i) == c && lower.byte_at(i) == lo && upper.byte_at(i) == hi
    }
  }
  for i in 0usize..18usize {
    let prefix = ".".repeat(i)
    let lower = prefix + "a"
    let upper = prefix + "A"
    assert lower.is_ascii() && upper.is_ascii() && !(prefix + "é").is_ascii()
    assert lower.to_upper() == upper && upper.to_lower() == lower
  }
}

fn quoted_fields() {
  let text = "!ab\\\"c\t\0é漢🚀!"
  let field = text.view(1usize, text.len() - 1usize)
  let before = heap_alloc_count()
  let quoted = field.json_quote()
  assert heap_alloc_count() == before + 1u64
  assert quoted == "\"ab\\\\\\\"c\\t\\u0000é漢🚀\""
  assert text.view(2usize, 1usize).json_quote() == "\"\""
  // A view may end within a code point or start on a continuation byte.
  let emoji = "a🙂b"
  for end in 2usize..5usize {
    assert emoji.view(0usize, end).json_quote() == "\"a\\ufffd\""
  }
  assert emoji.view(3usize, 6usize).json_quote() == "\"\\ufffd\\ufffdb\""
  let padded = "0123456789abcdef0123456789"
  for lane in 0usize..16usize {
    let prefix = padded.slice(0usize, lane)
    let raw = prefix + "\"\\" + String.from_byte(8u8) + "\t\n\r\0" + padded
    let expected = "\"" + prefix + "\\\"\\\\\\b\\t\\n\\r\\u0000" + padded + "\""
    assert raw.json_quote() == expected
    let framed = "!" + raw + "?"
    assert framed.view(1usize, framed.len() - 1usize).json_quote() == expected
  }
}

fn main() io {
  newlines()
  byte_ranges()
  copy_within()
  trimmed()
  checked_utf8()
  scalar_views()
  unicode_spans()
  ascii_case()
  quoted_fields()
  lifetimes()
  cursors()
  affixes()
  joins()
  repeats()
  owned_splits()
  decimals()
  reverse_fields()
  ranges()
  workload()
  assert heap_live_count() == 0
}
'''

HTTP = r'''@forbid(unsafe)
module http_status
use std.http (parse_http_response)
use std.rt (heap_live_count)
fn check(raw: String, status: Int, reason: String, body: String) {
  let r = parse_http_response(raw)
  assert r.status == status && r.status_text == reason && r.body == body
}
fn main() {
  check("HTTP/1.1 200 All good\r\nContent-Length: 2\r\n\r\nok", 200, "All good", "ok")
  check("HTTP/1.0 204\n\n", 204, "", "")
  check("\tHTTP/1.1 404  Not Found \t\nX-Test: 1\n\nbody", 404, " Not Found", "body")
  check("HTTP/1.1  200 extra", 0, "200 extra", "")
  check("HTTP/1.1 bad status", 0, "status", "")
  check("HTTP/1.1", 0, "", "")
  check("", 0, "", "")
  assert heap_live_count() == 0
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default='build/sweat-stage2')
    parser.add_argument('--bench', action='store_true', help='time 50,000 rows on native x86-64 and Wasm')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        source, exe = Path(tmp) / 'main.swt', Path(tmp) / 'run'
        for target in ('x86_64', 'aarch64', 'wasm32'):
            for mode in ('--no-opt', '--release'):
                bench = args.bench and target != 'aarch64' and mode == '--release'
                rows, runs = (50000, 10) if bench else (128, 1)
                source.write_text(SOURCE.replace('NROWS', str(rows)).replace('RUNS', str(runs)))
                build = [args.compiler, 'build', source, '--human', '--no-cache', mode,
                         '--target', target, '-o', exe]
                runner = [QEMU, exe] if target == 'aarch64' else [exe]
                subprocess.run(build, check=True, timeout=60)
                if target == 'wasm32':
                    proc = run_wasm_wasi(str(exe))
                else:
                    proc = subprocess.run(runner, capture_output=True, text=True, timeout=30)
                assert proc.returncode == 0, (target, mode, proc.stderr)
                samples = {(kind, own): [] for kind in ('lines', 'words') for own in ('true', 'false')}
                for line in proc.stdout.splitlines():
                    kind, own, ns, count = line.split()
                    samples[kind, own].append((int(ns), int(count)))
                for (kind, own), values in samples.items():
                    assert len(values) == runs, (target, mode, values)
                    if bench:
                        ns, counts = zip(*values[1:])
                        label = 'next' if own == 'true' else 'next_view'
                        print(f'{target} {kind}.{label} {rows} rows, median {statistics.median(ns)/1e6:.3f} ms, '
                              f'{statistics.median(counts)} allocations')
                if target != 'wasm32':
                    source.write_text(HTTP)
                    subprocess.run(build, check=True, timeout=60)
                    subprocess.run(runner, check=True, timeout=30)
                print(target, mode, 'StringView passed')


if __name__ == '__main__':
    main()
