#!/usr/bin/env python3
"""Campaign 8, Round 2-B: Runtime std.io Decimal Parse/Print, std.strings,
std.core & std.fs/std.linux Correctness, Edge-Case, Zero-Leak & A/B Benchmark Suite.

Usage:
  python3 tests/test_c8_r2_rt_io_strings.py --compiler ./build/sweat-stage2
  python3 tests/test_c8_r2_rt_io_strings.py --compiler ./build/sweat-stage2 \\
      --bench --baseline /tmp/sweat-pre-c8
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")

PORTABLE_CORRECTNESS_SRC = r'''@forbid(unsafe)
module c8_r2_portable_test

use std.core (StringView)
use std.io (BufWriter, StackBufWriter, STACK_WRITER_CAP, println)
use std.rt (heap_alloc_count, heap_live_count, to_int, to_u8, to_u64, to_usize)
use std.strings (Builder, count_substr, trim_ascii, split, lines, split_ascii_whitespace, split_once, rsplit_once)

fn test_decimal_parse() {
  // Exact 0, signs, small, medium, 18-digit, 19-digit, Int.min, Int.max
  assert ("0".parse_int() else panic("p0")) == 0
  assert ("-0".parse_int() else panic("pm0")) == 0
  assert ("+0".parse_int() else panic("pp0")) == 0
  assert ("1".parse_int() else panic("p1")) == 1
  assert ("-1".parse_int() else panic("pm1")) == -1
  assert ("+1".parse_int() else panic("pp1")) == 1
  assert ("42".parse_int() else panic("p42")) == 42
  assert ("-9999999".parse_int() else panic("pm7")) == -9999999
  assert ("100000000".parse_int() else panic("p9")) == 100000000
  assert ("999999999999999999".parse_int() else panic("p18")) == 999999999999999999
  assert ("-999999999999999999".parse_int() else panic("pm18")) == -999999999999999999
  assert ("+999999999999999999".parse_int() else panic("pp18")) == 999999999999999999
  assert ("9223372036854775807".parse_int() else panic("imax")) == Int.max
  assert ("+9223372036854775807".parse_int() else panic("pimax")) == Int.max
  assert ("-9223372036854775808".parse_int() else panic("imin")) == Int.min
  assert ("-9223372036854775807".parse_int() else panic("imin1")) == Int.min + 1

  // Overflow and out-of-range
  assert "9223372036854775808".parse_int().is_none()
  assert "+9223372036854775808".parse_int().is_none()
  assert "-9223372036854775809".parse_int().is_none()
  assert "9999999999999999999".parse_int().is_none()
  assert "-9999999999999999999".parse_int().is_none()
  assert "10000000000000000000".parse_int().is_none()
  assert "-10000000000000000000".parse_int().is_none()
  assert "18446744073709551615".parse_int().is_none()
  assert "99999999999999999999999999".parse_int().is_none()

  // Leading zeros (past 18 and 19 digits)
  assert ("00000000000000000000000000".parse_int() else panic("lz0")) == 0
  assert ("-00000000000000000000000000".parse_int() else panic("lzm0")) == 0
  assert ("+00000000000000000000000000".parse_int() else panic("lzp0")) == 0
  assert ("00000000000000000000000042".parse_int() else panic("lz42")) == 42
  assert ("-00000000000000000000000042".parse_int() else panic("lzm42")) == -42
  assert ("-0000009223372036854775808".parse_int() else panic("lzmin")) == Int.min
  assert ("+0000009223372036854775807".parse_int() else panic("lzmax")) == Int.max
  assert "-0000009223372036854775809".parse_int().is_none()
  assert "+0000009223372036854775808".parse_int().is_none()
  assert "00000000000000000000a".parse_int().is_none()
  assert "000000a00000000000000000".parse_int().is_none()
  assert "0000000000000000000010000000000000000000".parse_int().is_none()

  // Invalid inputs & signs
  for bad in ["", "+", "-", "+a", "-a", " 1", "1 ", "1_0", "12/3", "12:3", "++1", "--1", "123x", "-123x", "a", "/"] {
    assert bad.parse_int().is_none()
    assert bad.parse_u64().is_none()
  }
  assert "12\03".parse_int().is_none()
  assert "12\03".parse_u64().is_none()

  // Unsigned U64 edge cases
  assert ("0".parse_u64() else panic("u0")) == 0u64
  assert ("1234567".parse_u64() else panic("u7")) == 1234567u64
  assert ("12345678".parse_u64() else panic("u8")) == 12345678u64
  assert ("9999999999999999999".parse_u64() else panic("u19")) == 9999999999999999999u64
  assert ("18446744073709551615".parse_u64() else panic("umax")) == U64.max
  assert ("00000018446744073709551615".parse_u64() else panic("lzumax")) == U64.max
  assert ("0000000000000000000000000".parse_u64() else panic("lzu0")) == 0u64
  assert "18446744073709551616".parse_u64().is_none()
  assert "00000018446744073709551616".parse_u64().is_none()
  assert "100000000000000000000".parse_u64().is_none()
  assert "+1".parse_u64().is_none()
  assert "-1".parse_u64().is_none()

  // Range parsing
  let framed = "x-9223372036854775808y18446744073709551615z"
  assert (framed.parse_int_range(1usize, 21usize) else panic("rmin")) == Int.min
  assert (framed.parse_u64_range(22usize, 42usize) else panic("rumax")) == U64.max
  assert framed.parse_int_range(2usize, 21usize).is_none()
  assert framed.parse_int_range(5usize, 5usize).is_none()
  assert framed.parse_int_range(6usize, 5usize).is_none()
  assert framed.parse_int_range(0usize, 99usize).is_none()
}

fn test_decimal_format_and_hex() {
  let ints = [0, 1, -1, 9, -9, 10, -10, 42, -42, 99, -99, 100, -100, 999, -999,
              1000, -1000, 9999, -9999, 10000, -10000, 99999999, -99999999,
              100000000, -100000000, 100000001, -100000001,
              9999999999999999, -9999999999999999, 10000000000000000, -10000000000000000,
              Int.max - 1, Int.max, Int.min + 1, Int.min]
  for v in ints {
    let s = String.from_int(v)
    assert (s.parse_int() else panic("rt int")) == v
    var b = Bytes.empty()
    (inout b).push_int(v)
    assert b.as_string() == s
    var sb = Builder.new()
    (inout sb).append_int(v)
    assert sb.as_string() == s
  }
  assert String.from_int(Int.min) == "-9223372036854775808"
  assert String.from_int(Int.max) == "9223372036854775807"
  assert String.from_u64(0u64) == "0"
  assert String.from_u64(U64.max) == "18446744073709551615"

  let u64s = [0u64, 1u64, 9u64, 10u64, 99u64, 100u64, 9999u64, 10000u64,
              99999999u64, 100000000u64, 10000000000000000u64,
              9223372036854775808u64, U64.max - 1u64, U64.max]
  for v in u64s {
    let s = String.from_u64(v)
    assert (s.parse_u64() else panic("rt u64")) == v
    var b = Bytes.empty()
    (inout b).push_u64(v)
    assert b.as_string() == s
    var sb = Builder.new()
    (inout sb).append_u64(v)
    assert sb.as_string() == s
  }

  // Round-trip every 0..2048 and 99999900..100000100
  for i in 0..2048 {
    assert (String.from_int(i).parse_int() else panic("i")) == i
    assert (String.from_int(0 - i).parse_int() else panic("-i")) == 0 - i
  }
  for i in 99999900..100000100 {
    assert (String.from_int(i).parse_int() else panic("e8")) == i
  }

  // String.from_bytes_hex (0..255 across 4-byte SWAR + scalar tail)
  assert String.from_bytes_hex(Bytes.empty()) == ""
  var all_bytes: Bytes = Bytes.with_capacity(256usize)
  for k in 0..256 { (inout all_bytes).push(to_u8(k)) }
  let hex_all = String.from_bytes_hex(all_bytes)
  assert hex_all.len() == 512usize
  assert hex_all.starts_with("000102030405060708090a0b0c0d0e0f10")
  assert hex_all.ends_with("f8f9fafbfcfdfeff")
  for tlen in 1usize..12usize {
    let sub = all_bytes.copy_range(10usize, tlen)
    let hs = String.from_bytes_hex(sub)
    assert hs.len() == tlen * 2usize
    assert hs.starts_with("0a")
  }
}

fn test_strings_and_core() {
  // Builder
  var b = Builder.new()
  assert b.is_empty()
  for sz in 0usize..24usize {
    let chunk = "x".repeat(sz)
    (inout b).push_str(chunk)
  }
  assert b.len() == 276usize
  (inout b).clear()
  assert b.is_empty()
  (inout b).push_str("id=")
  (inout b).append_int(-9223372036854775808)
  (inout b).push_str(" hex=")
  (inout b).append_hex_u64(0xdeadbeef01234567u64)
  (inout b).push_str(" z=")
  (inout b).append_hex_u64(0u64)
  (inout b).push_str(" s=")
  (inout b).append_json_quoted("hi\n\"ok\"")
  assert b.as_string() == "id=-9223372036854775808 hex=deadbeef01234567 z=0 s=\"hi\\n\\\"ok\\\"\""
  var snap = b
  (inout b).push_str("!")
  assert snap.as_string() == "id=-9223372036854775808 hex=deadbeef01234567 z=0 s=\"hi\\n\\\"ok\\\"\""
  assert b.as_string().ends_with("!")

  // count_substr across all lengths 0..20 + overlaps + adversarial
  assert count_substr("abcdef", "") == 0usize
  assert count_substr("", "a") == 0usize
  assert count_substr("aaaaaa", "aa") == 3usize
  assert count_substr("aaaaaa", "aaa") == 2usize
  assert count_substr("abcdabcdabcd", "abcd") == 3usize
  assert count_substr("01234567_01234567_01234567", "01234567") == 3usize
  assert count_substr("xx_hello_world_12_yy_hello_world_12_zz", "hello_world_12") == 2usize
  assert count_substr("0123456789abcdef_0123456789abcdef", "0123456789abcdef") == 2usize
  assert count_substr("0123456789abcdefX_0123456789abcdefX", "0123456789abcdefX") == 2usize
  let adv_hay = "a".repeat(2000usize) + "b"
  let adv_ndl = "a".repeat(20usize) + "b"
  assert count_substr(adv_hay, adv_ndl) == 1usize
  assert count_substr("a".repeat(2000usize), adv_ndl) == 0usize

  // split_once & rsplit_once (1-byte, 2-byte, 3-byte, 4-byte, 8-byte, 12-byte, adversarial)
  match split_once("a::b::c", "::") {
    .some(p) { assert p.0 == "a" && p.1 == "b::c" }
    .none { panic("sp1") }
  }
  match rsplit_once("a::b::c", "::") {
    .some(p) { assert p.0 == "a::b" && p.1 == "c" }
    .none { panic("rsp1") }
  }
  match rsplit_once("::abc", "::") {
    .some(p) { assert p.0 == "" && p.1 == "abc" }
    .none { panic("rsp2") }
  }
  match rsplit_once("abc::", "::") {
    .some(p) { assert p.0 == "abc" && p.1 == "" }
    .none { panic("rsp3") }
  }
  assert rsplit_once("abcdef", "::").is_none()
  match rsplit_once("one -> two -> three -> four", " -> ") {
    .some(p) { assert p.0 == "one -> two -> three" && p.1 == "four" }
    .none { panic("rsp4") }
  }
  match rsplit_once("prefix_0123456789ab_mid_0123456789ab_tail", "0123456789ab") {
    .some(p) { assert p.0 == "prefix_0123456789ab_mid_" && p.1 == "_tail" }
    .none { panic("rsp12") }
  }
  // Adversarial rsplit_once (triggers Two-Way fallback)
  let radv = "ba" + "a".repeat(500usize)
  match rsplit_once(radv, "baaaa") {
    .some(p) { assert p.0 == "" && p.1.len() == 497usize }
    .none { panic("radv1") }
  }
  assert rsplit_once("a".repeat(500usize), "baaaa").is_none()

  // String.split (empty, 1-byte short & long >256B, multi-byte)
  let sp0 = "abc".split("")
  assert sp0.len() == 1usize && sp0[0usize] == "abc"
  let sp1 = "a,b,,c,".split(",")
  assert sp1.len() == 5usize && sp1[0usize] == "a" && sp1[2usize] == "" && sp1[4usize] == ""
  let long_csv = ("item,").repeat(100usize) + "end"
  let sp_long = long_csv.split(",")
  assert sp_long.len() == 101usize && sp_long[0usize] == "item" && sp_long[100usize] == "end"
  let no_sep = ("x").repeat(300usize).split(",")
  assert no_sep.len() == 1usize && no_sep[0usize].len() == 300usize
  let sp2 = "one::two::three".split("::")
  assert sp2.len() == 3usize && sp2[1usize] == "two"

  // trim_ascii vs String.trim
  let already = "hello world"
  let a0 = heap_alloc_count()
  assert trim_ascii(already) == "hello world"
  assert already.trim() == "hello world"
  assert heap_alloc_count() == a0
  assert trim_ascii("          \t\n\x0b\x0c\r  hello  \r\n\t          ") == "hello"
  assert trim_ascii("            \t\n\r   ") == ""
  assert trim_ascii("  \u{00a0}ok\u{00a0}  ") == "\u{00a0}ok\u{00a0}"
  assert "   \t\nhello\r\n   ".trim() == "hello"
  assert "\x0bhi\x0c".trim() == "\x0bhi\x0c"

  // split_ascii_whitespace (VT is data!)
  var ws = split_ascii_whitespace("          alpha   \t\n\x0c\r  beta\x0bgamma   delta  ")
  assert (ws.next() else panic("w1")) == "alpha"
  assert (ws.next() else panic("w2")) == "beta\x0bgamma"
  assert (ws.next() else panic("w3")) == "delta"
  assert ws.next().is_none()
  var ws2 = split_ascii_whitespace("   one   two   three   ")
  assert ws2.count() == 3usize

  // String.replace: 1->1 SWAR (all lengths 0..35, binary/UTF-8 safe), 1->0, 1->N, M->M, M->N
  let base_r = "a-b-c"
  let r0 = heap_alloc_count()
  assert base_r.replace("-", "-") == "a-b-c"
  assert base_r.replace("z", "q") == "a-b-c"
  assert heap_alloc_count() == r0
  for len in 0usize..35usize {
    let s = "a-".repeat(len) + "é-π"
    let got = s.replace("-", "_")
    let exp = "a_".repeat(len) + "é_π"
    assert got == exp
  }
  assert "a\0b\0c\0d\0e\0f".replace("\0", "X") == "aXbXcXdXeXf"
  assert "a,b,c,d".replace(",", "") == "abcd"
  assert "a\nb\nc".replace("\n", "\\n") == "a\\nb\\nc"
  assert "foo bar foo baz foo".replace("foo", "qux") == "qux bar qux baz qux"
  assert "foo bar foo".replace("foo", "longer") == "longer bar longer"
  assert "foo bar foo".replace("foo", "x") == "x bar x"
  assert "ab".replace("", "-") == "-a-b-"

  // String.to_lower / to_upper (aligned, unaligned slices, lengths 0..40, UTF-8 preserved)
  let low_already = "already_lower_0123456789_éπ"
  let l0 = heap_alloc_count()
  assert low_already.to_lower() == low_already
  assert heap_alloc_count() == l0
  let mixed = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_ÉéΠπ!@#"
  for off in 0usize..9usize {
    let sub = mixed.slice(off, mixed.len())
    let lo = sub.to_lower()
    let up = sub.to_upper()
    assert lo.to_lower() == lo
    assert up.to_upper() == up
    assert lo.contains("abcdefghijklmnopqrstuvwxyz")
    assert up.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    assert lo.contains("ÉéΠπ") && up.contains("ÉéΠπ")
  }
  assert "Hello World 123!".to_lower() == "hello world 123!"
  assert "Hello World 123!".to_upper() == "HELLO WORLD 123!"
}

fn test_writer_edge_cases() io fails IoError {
  // Invalid fd checks on StackBufWriter and BufWriter
  for fd in [-1, 2147483648] {
    var sw = StackBufWriter.new(fd)
    assert sw.write_int_line(0).is_err() && sw.buffered() == 0usize
    assert sw.write_u64_line(U64.max).is_err() && sw.buffered() == 0usize
    var bw = BufWriter.with_capacity(fd, 16usize)
    assert bw.write_int_line(Int.min).is_err() && bw.buffered() == 0usize
  }
  // Exact boundary fit vs flush-trigger on StackBufWriter (0 heap allocs!)
  let before = heap_alloc_count()
  var sw = StackBufWriter.new(1)
  sw.write_int_line(0)?
  sw.write_int_line(-1)?
  sw.write_int_line(Int.min)?
  sw.write_int_line(Int.max)?
  sw.write_u64_line(U64.max)?
  sw.flush()?
  assert heap_alloc_count() == before
}

fn main() io -> Unit {
  test_decimal_parse()
  test_decimal_format_and_hex()
  test_strings_and_core()
  match test_writer_edge_cases() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
  println("PORTABLE_ALL_PASS")
}
'''

LINUX_FS_OS_SRC = r'''@forbid(unsafe)
module c8_r2_linux_test

use std.fs (read_to_string, read_bounded, write_string, read_dir, file_size, stat_identity, remove_file, remove_dir, mkdir_all, walk_dir, Directory)
use std.io (BufReader, BufWriter, StackBufWriter, println)
use std.os (statvfs, parse_inotify_events)
use std.rt (heap_live_count, to_u8, to_u64, to_usize, zeroed_bytes)
use std.unix (UnixStream)

fn run(dir: String) io fails IoError {
  // 1. Empty, small, 4 KiB boundary, and 1 MiB regular files
  let f_empty = dir + "/empty.txt"
  write_string(f_empty, "")?
  assert file_size(f_empty)? == 0u64
  assert read_to_string(f_empty)? == ""
  assert read_bounded(f_empty, 0usize)? == ""

  let f_small = dir + "/small.txt"
  write_string(f_small, "hello sweat!\n")?
  assert file_size(f_small)? == 13u64
  assert read_to_string(f_small)? == "hello sweat!\n"
  assert read_bounded(f_small, 13usize)? == "hello sweat!\n"
  match read_bounded(f_small, 12usize) {
    .err(e) { assert e.code == 27 }
    .ok(_) { panic("expected EFBIG") }
  }
  let sid = stat_identity(f_small)?
  assert sid.contains(":13:")

  let f_4k = dir + "/b4k.txt"
  let data_4k = "abcd".repeat(1024usize) + "Z"
  write_string(f_4k, data_4k)?
  assert file_size(f_4k)? == 4097u64
  assert read_to_string(f_4k)? == data_4k

  let f_1m = dir + "/big1m.txt"
  let data_1m = "0123456789abcdef\n".repeat(61440usize) // 1,044,480 bytes
  write_string(f_1m, data_1m)?
  assert file_size(f_1m)? == to_u64(data_1m.len())
  let ra0 = std.rt.heap_alloc_count()
  let got_1m = read_to_string(f_1m)?
  let ra1 = std.rt.heap_alloc_count()
  assert ra1 - ra0 == 1u64
  assert got_1m.len() == data_1m.len() && got_1m == data_1m

  // 2. /proc zero-size pseudo-file fallback!
  let proc_ver = read_to_string("/proc/version")?
  assert proc_ver.len() > 10usize && proc_ver.contains("Linux")
  let proc_stat = read_to_string("/proc/self/stat")?
  assert proc_stat.len() > 10usize

  // 3. BufReader.read_line fast path + 4 KiB boundary + CRLF + BufWriter/StackBufWriter output
  let f_lines = dir + "/lines.txt"
  var bw = BufWriter.create_with_capacity(f_lines, 1024usize)?
  for i in 0..500 {
    if i % 3 == 0 {
      (inout bw).write("line_" + String.from_int(i) + "\r\n")?
    } else {
      (inout bw).write_int_line(i * 1000003 - 500000)?
    }
  }
  (inout bw).write("last_no_lf")?
  (inout bw).close()?

  var br = BufReader.open(f_lines)?
  var idx = 0
  loop {
    let line = (inout br).read_line()? else { break }
    if idx < 500 {
      if idx % 3 == 0 {
        assert line == "line_" + String.from_int(idx)
      } else {
        assert (line.parse_int() else panic("line int")) == idx * 1000003 - 500000
      }
    } else {
      assert line == "last_no_lf"
    }
    idx += 1
  }
  assert idx == 501
  (inout br).close()

  // 4. read_dir, Directory.next_entry, walk_dir on 220 files (no "." or "..")
  let sub = dir + "/many"
  mkdir_all(sub)?
  for i in 0..220 {
    write_string(sub + "/f_" + String.from_int(i), "x")?
  }
  let entries = read_dir(sub)?
  assert entries.len() == 220usize
  for e in entries { assert e != "." && e != ".." }
  var d = Directory.open(sub)?
  var dcnt = 0usize
  loop {
    let ent = (inout d).next_entry()? else { break }
    assert ent.name != "." && ent.name != ".."
    dcnt += 1usize
  }
  assert dcnt == 220usize
  (inout d).close()
  let walked = walk_dir(sub)?
  assert walked.len() == 220usize

  // 5. std.unix UnixStream.pair + std.os statvfs + parse_inotify_events
  let (s1, s2) = UnixStream.pair()?
  let payload = "unix_fast_path_payload_0123456789".repeat(32usize)
  assert s1.write(payload.as_bytes())? == payload.len()
  let got_u = s2.read(4096usize)?
  assert got_u.as_string() == payload
  assert s1.write("short".as_bytes())? == 5usize
  assert s2.read_string(4096usize)? == "short"
  let cred = s1.peer_cred()?
  assert cred.pid > 0i32
  let vfs = statvfs(dir)?
  assert vfs.bsize > 0u64 && vfs.total_bytes > 0u64

  // Truncated / valid inotify buffer parse
  var ibuf = zeroed_bytes(24usize)
  ibuf[0usize] = 7u8   // wd = 7
  ibuf[4usize] = 2u8   // mask = 2
  ibuf[12usize] = 8u8  // len = 8
  ibuf[16usize] = 97u8 // 'a'
  ibuf[17usize] = 98u8 // 'b'
  let evs = parse_inotify_events(ibuf)
  assert evs.len() == 1usize && evs[0usize].wd == 7i32 && evs[0usize].name == "ab"
}

fn main() io -> Unit {
  let args = std.env.args()
  assert args.len() >= 2usize
  let base_live = heap_live_count()
  match run(args[1usize]) {
    .ok(_) {}
    .err(e) { panic(e.message) }
  }
  assert heap_live_count() == base_live
  println("LINUX_ALL_PASS")
}
'''

BENCH_SRC = r'''@forbid(unsafe)
module c8_r2_bench

use std.fs (read_to_string, read_dir, file_size, write_string, mkdir_all)
use std.io (BufReader, BufWriter, StackBufWriter, println)
use std.rt (to_int, to_u8, to_u64, to_usize)
use std.strings (Builder, count_substr, trim_ascii, split_ascii_whitespace, rsplit_once)
use std.time (monotonic_ns)

fn bench_stack_write_int_line() io -> (U64, Int) {
  let flags = std.fs.OpenFlags(write: true, resolve_beneath: false)
  var f = std.fs.File.open("/dev/null", flags) else panic("open /dev/null")
  var sw = StackBufWriter.new(to_int(f.as_raw_fd()))
  let t0 = monotonic_ns()
  for i in 0..250000 {
    let _ = (inout sw).write_int_line(i & 8191)
    let _ = (inout sw).write_int_line(i * 31337 - 100000000)
    let _ = (inout sw).write_u64_line(to_u64(i) * 1000000007u64 + 123456789012345u64)
    let _ = (inout sw).write_int_line(0 - (i * 17 + 5))
  }
  let _ = (inout sw).flush()
  let dt = monotonic_ns() - t0
  (dt, 1000000)
}

fn bench_buf_write_int_line() io -> (U64, Int) {
  var bw = BufWriter.create("/dev/null") else panic("open /dev/null")
  let t0 = monotonic_ns()
  for i in 0..250000 {
    let _ = (inout bw).write_int_line(i & 8191)
    let _ = (inout bw).write_int_line(i * 31337 - 100000000)
    let _ = (inout bw).write_u64_line(to_u64(i) * 1000000007u64 + 123456789012345u64)
    let _ = (inout bw).write_int_line(0 - (i * 17 + 5))
  }
  let _ = (inout bw).close()
  let dt = monotonic_ns() - t0
  (dt, 1000000)
}

fn bench_parse_int_1m() io -> (U64, Int) {
  let samples = ["0", "7", "42", "-99", "12345", "-678901", "9876543", "-1234567",
                 "123456789", "-987654321", "12345678901234", "-98765432109876",
                 "999999999999999999", "-9223372036854775808", "9223372036854775807", "+420"]
  var sum = 0
  let t0 = monotonic_ns()
  for _r in 0..62500 {
    for s in samples {
      sum = std.rt.wrapping_add(sum, s.parse_int().unwrap_or(0))
    }
  }
  (monotonic_ns() - t0, sum)
}

fn bench_from_int_500k() io -> (U64, Int) {
  var acc = 0usize
  let t0 = monotonic_ns()
  for i in 0..125000 {
    acc += String.from_int(i & 8191).len()
    acc += String.from_int(i * 31337 - 100000000).len()
    acc += String.from_u64(to_u64(i) * 1000000007u64 + 123456789012345u64).len()
    acc += String.from_int(0 - (i * 17 + 5)).len()
  }
  (monotonic_ns() - t0, to_int(acc))
}

fn bench_bufreader_read_line(path: String) io -> (U64, Int) {
  var total = 0usize
  let t0 = monotonic_ns()
  for _ in 0..5 {
    var br = BufReader.open(path) else panic("open")
    loop {
      let line = (inout br).read_line() else panic("rl")
      match line {
        .some(s) { total += s.len() }
        .none { break }
      }
    }
    (inout br).close()
  }
  (monotonic_ns() - t0, to_int(total))
}

fn bench_builder_200k() io -> (U64, Int) {
  var b = Builder.with_capacity(65536usize)
  var acc = 0usize
  let t0 = monotonic_ns()
  for _r in 0..20 {
    (inout b).clear()
    for i in 0..10000 {
      (inout b).push_str("row=")
      (inout b).append_int(i)
      (inout b).push_str(" hex=")
      (inout b).append_hex_u64(to_u64(i) * 2654435761u64)
      (inout b).push_str("\n")
    }
    acc += b.len()
  }
  (monotonic_ns() - t0, to_int(acc))
}

fn bench_count_substr_1mb() io -> (U64, Int) {
  let hay = "2026-12-25 INFO worker-01 handled request /api/v1/items status=200 ok\n".repeat(15000usize)
  var total = 0usize
  let t0 = monotonic_ns()
  for _ in 0..10 {
    total += count_substr(hay, "worker-01")
    total += count_substr(hay, "/api/v1/items")
    total += count_substr(hay, "status=200")
  }
  (monotonic_ns() - t0, to_int(total))
}

fn bench_rsplit_once_1mb() io -> (U64, Int) {
  let hay = "alpha,beta,gamma,delta,".repeat(45000usize) + "marker::tail_value"
  var total = 0usize
  let t0 = monotonic_ns()
  for _ in 0..200 {
    match rsplit_once(hay, "marker::") {
      .some(p) { total += p.1.len() }
      .none {}
    }
  }
  (monotonic_ns() - t0, to_int(total))
}

fn bench_replace_1to1_1mb() io -> (U64, Int) {
  let hay = "foo-bar-baz-qux-0123456789-abcdef-".repeat(30000usize)
  var total = 0usize
  let t0 = monotonic_ns()
  for _ in 0..15 {
    let out = hay.replace("-", "_")
    total += out.len()
  }
  (monotonic_ns() - t0, to_int(total))
}

fn bench_to_lower_unaligned_1mb() io -> (U64, Int) {
  let full = "X" + "The Quick Brown Fox Jumps Over The Lazy Dog 0123456789!\n".repeat(18000usize)
  let hay = full.slice(1usize, full.len())
  var total = 0usize
  let t0 = monotonic_ns()
  for _ in 0..15 {
    let out = hay.to_lower()
    total += out.len()
  }
  (monotonic_ns() - t0, to_int(total))
}

fn bench_split_1mb() io -> (U64, Int) {
  let hay = "alpha,beta,gamma,delta,epsilon,zeta,eta,theta\n".repeat(10000usize)
  var total = 0usize
  let t0 = monotonic_ns()
  for _ in 0..5 {
    let parts = hay.split(",")
    total += parts.len()
  }
  (monotonic_ns() - t0, to_int(total))
}

fn bench_trim_and_ws() io -> (U64, Int) {
  let padded = "                hello_sweat_world                "
  let text = "   alpha   beta   gamma   delta   epsilon   zeta   eta   theta   \n".repeat(4000usize)
  var total = 0usize
  let t0 = monotonic_ns()
  for _ in 0..100000 {
    total += trim_ascii(padded).len()
  }
  for _ in 0..10 {
    var ws = split_ascii_whitespace(text)
    loop {
      let r = ws.next_range() else { break }
      total += r.1 - r.0
    }
  }
  (monotonic_ns() - t0, to_int(total))
}

fn bench_from_bytes_hex_1mb() io -> (U64, Int) {
  let bs = "0123456789abcdef".repeat(65536usize).as_bytes()
  var total = 0usize
  let t0 = monotonic_ns()
  for _ in 0..10 {
    total += String.from_bytes_hex(bs).len()
  }
  (monotonic_ns() - t0, to_int(total))
}

fn bench_fs_read_1mb(path: String) io -> (U64, Int) {
  var total = 0usize
  let t0 = monotonic_ns()
  for _ in 0..40 {
    let s = read_to_string(path) else panic("read")
    total += s.len()
  }
  (monotonic_ns() - t0, to_int(total))
}

fn bench_fs_readdir_stat(dir: String, file: String) io -> (U64, Int) {
  var total = 0u64
  let t0 = monotonic_ns()
  for _ in 0..40 {
    let es = read_dir(dir) else panic("rd")
    total += to_u64(es.len())
  }
  for _ in 0..5000 {
    total += file_size(file) else panic("fsz")
  }
  (monotonic_ns() - t0, to_int(total))
}

fn main() io -> Unit {
  let args = std.env.args()
  assert args.len() >= 4usize
  let f_1m = args[1usize]
  let f_lines = args[2usize]
  let d_many = args[3usize]

  let (t14, c14) = bench_fs_read_1mb(f_1m)
  println("fs_read_1mb_x40 {t14} {c14}")
  let (t15, c15) = bench_fs_readdir_stat(d_many, f_1m)
  println("fs_readdir_stat {t15} {c15}")
  let (t1, c1) = bench_stack_write_int_line()
  println("stack_write_int_1m {t1} {c1}")
  let (t2, c2) = bench_buf_write_int_line()
  println("buf_write_int_1m {t2} {c2}")
  let (t3, c3) = bench_parse_int_1m()
  println("parse_int_1m {t3} {c3}")
  let (t4, c4) = bench_from_int_500k()
  println("from_int_500k {t4} {c4}")
  let (t5, c5) = bench_bufreader_read_line(f_lines)
  println("bufreader_lines {t5} {c5}")
  let (t6, c6) = bench_builder_200k()
  println("builder_200k {t6} {c6}")
  let (t7, c7) = bench_count_substr_1mb()
  println("count_substr_1mb {t7} {c7}")
  let (t8, c8) = bench_rsplit_once_1mb()
  println("rsplit_once_1mb {t8} {c8}")
  let (t9, c9) = bench_replace_1to1_1mb()
  println("replace_1to1_1mb {t9} {c9}")
  let (t10, c10) = bench_to_lower_unaligned_1mb()
  println("to_lower_1mb {t10} {c10}")
  let (t11, c11) = bench_split_1mb()
  println("split_1mb {t11} {c11}")
  let (t12, c12) = bench_trim_and_ws()
  println("trim_and_ws {t12} {c12}")
  let (t13, c13) = bench_from_bytes_hex_1mb()
  println("from_bytes_hex_1mb {t13} {c13}")
}
'''


def run_cmd(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def compile_swt(compiler: str, src: Path, out: Path, extra: list[str]) -> subprocess.CompletedProcess:
    return run_cmd([compiler, "build", str(src), "--no-cache", *extra, "-o", str(out)])


def run_correctness(compiler: str) -> int:
    passed = 0
    failed = 0

    def check(cond: bool, label: str, detail: str = "") -> None:
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  [PASS] {label}")
        else:
            failed += 1
            print(f"  [FAIL] {label}" + (f" :: {detail}" if detail else ""))

    with tempfile.TemporaryDirectory(prefix="c8_r2_test_") as td:
        work = Path(td)
        psrc = work / "portable.swt"
        psrc.write_text(PORTABLE_CORRECTNESS_SRC)
        lsrc = work / "linux_fs.swt"
        lsrc.write_text(LINUX_FS_OS_SRC)

        # 1. Portable suite across x86-64 --release, x86-64 --no-opt, AArch64 QEMU, WASM32 Node
        targets: list[tuple[str, list[str], list[str]]] = [
            ("x86-64 --release", ["--release"], []),
            ("x86-64 --no-opt", ["--no-opt"], []),
        ]
        if QEMU:
            targets.append(("aarch64 --release (QEMU)", ["--target", "aarch64-linux", "--release"], [QEMU]))
        if NODE:
            targets.append(("wasm32 --release (Node WASI)", ["--target", "wasm32-wasi", "--release"], []))

        for label, flags, runner in targets:
            out = work / ("p_" + label.split()[0].replace("-", "_") + "_" + ("rel" if "--release" in flags else "noopt"))
            rc = compile_swt(compiler, psrc, out, flags)
            check(rc.returncode == 0, f"build portable {label}", rc.stderr)
            if rc.returncode != 0:
                continue
            if "wasm32" in label:
                wasi_js = work / "run_wasi.mjs"
                wasi_js.write_text(
                    "import fs from 'node:fs';\n"
                    "import { WASI } from 'node:wasi';\n"
                    "const wasi = new WASI({ version: 'preview1', args: process.argv.slice(2) });\n"
                    "const wasm = await WebAssembly.compile(fs.readFileSync(process.argv[2]));\n"
                    "const inst = await WebAssembly.instantiate(wasm, wasi.getImportObject());\n"
                    "wasi.start(inst);\n"
                )
                rr = run_cmd([NODE, str(wasi_js), str(out)])
            else:
                rr = run_cmd([*runner, str(out)])
            check(rr.returncode == 0 and "PORTABLE_ALL_PASS" in rr.stdout, f"run portable {label} (0 leaks)", f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")

        # 2. Linux std.fs / std.io / std.unix / std.os suite (x86-64 --release, --no-opt, AArch64 QEMU)
        linux_targets = [
            ("x86-64 --release", ["--release"], []),
            ("x86-64 --no-opt", ["--no-opt"], []),
        ]
        if QEMU:
            linux_targets.append(("aarch64 --release (QEMU)", ["--target", "aarch64-linux", "--release"], [QEMU]))

        for label, flags, runner in linux_targets:
            out = work / ("l_" + label.split()[0].replace("-", "_") + "_" + ("rel" if "--release" in flags else "noopt"))
            rc = compile_swt(compiler, lsrc, out, flags)
            check(rc.returncode == 0, f"build linux fs/os {label}", rc.stderr)
            if rc.returncode != 0:
                continue
            sub = work / ("fs_" + out.name)
            sub.mkdir(exist_ok=True)
            rr = run_cmd([*runner, str(out), str(sub)])
            check(rr.returncode == 0 and "LINUX_ALL_PASS" in rr.stdout, f"run linux fs/os {label} (0 leaks)", f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")

        # 3. examples/hello exact binary sizes across x86-64, AArch64, WASM32
        hello_checks = [
            ("examples/hello x86-64 --strip == 840 B", ["--release", "--strip"], 840, True),
            ("examples/hello aarch64 --strip == 792 B", ["--target", "aarch64-linux", "--release", "--strip"], 792, True),
            ("examples/hello wasm32 --strip <= 226 B", ["--target", "wasm32-wasi", "--release", "--strip"], 226, False),
        ]
        for label, flags, limit, exact in hello_checks:
            out = work / ("hello_" + label.split()[1])
            rc = compile_swt(compiler, ROOT / "examples" / "hello", out, flags)
            sz = out.stat().st_size if out.exists() else -1
            ok = rc.returncode == 0 and (sz == limit if exact else 0 < sz <= limit)
            check(ok, f"{label} (got {sz} B)", rc.stderr)

    print(f"\nC8 R2-B correctness summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def parse_bench_out(txt: str) -> dict[str, tuple[float, int]]:
    out: dict[str, tuple[float, int]] = {}
    for line in txt.splitlines():
        parts = line.strip().split()
        if len(parts) == 3:
            out[parts[0]] = (int(parts[1]) / 1e6, int(parts[2]))
    return out


def run_bench(compiler: str, baseline: str) -> None:
    print("\n=== C8 R2-B Interleaved A/B Benchmark & Helper Code Size Report ===")
    with tempfile.TemporaryDirectory(prefix="c8_r2_bench_") as td:
        work = Path(td)
        # Prepare deterministic benchmark fixtures
        f_1m = work / "data_1m.txt"
        f_1m.write_bytes(b"0123456789abcdef\n" * 61440)
        f_lines = work / "lines_50k.txt"
        f_lines.write_text("\n".join(f"record_key_{i}: value={i * 7} status=ok" for i in range(50000)) + "\n")
        d_many = work / "dir_500"
        d_many.mkdir()
        for i in range(500):
            (d_many / f"entry_{i:04d}.dat").write_bytes(b"x")

        bsrc = work / "bench.swt"
        bsrc.write_text(BENCH_SRC)
        b_base = work / "bench_base"
        b_new = work / "bench_new"
        r1 = compile_swt(baseline, bsrc, b_base, ["--release"])
        r2 = compile_swt(compiler, bsrc, b_new, ["--release"])
        if r1.returncode != 0 or r2.returncode != 0:
            print("Bench build failed:", r1.stderr, r2.stderr)
            sys.exit(1)

        # Interleaved A/B runs (5 iterations each)
        base_runs: dict[str, list[float]] = {}
        new_runs: dict[str, list[float]] = {}
        base_chk: dict[str, int] = {}
        new_chk: dict[str, int] = {}
        args = [str(f_1m), str(f_lines), str(d_many)]
        for it in range(5):
            order = [("base", b_base), ("new", b_new)] if it % 2 == 0 else [("new", b_new), ("base", b_base)]
            for tag, exe in order:
                rr = run_cmd([str(exe), *args])
                if rr.returncode != 0:
                    print(f"Bench run failed ({tag}):", rr.stderr)
                    sys.exit(1)
                parsed = parse_bench_out(rr.stdout)
                for k, (ms, chk) in parsed.items():
                    if tag == "base":
                        base_runs.setdefault(k, []).append(ms)
                        base_chk[k] = chk
                    else:
                        new_runs.setdefault(k, []).append(ms)
                        new_chk[k] = chk

        print(f"\n{'benchmark':<24s} {'base ms':>10s} {'new ms':>10s} {'speedup':>9s}  checksum")
        for k in base_runs:
            bm = median(base_runs[k])
            nm = median(new_runs[k])
            sp = bm / nm if nm > 0 else 0.0
            chk_ok = "OK" if base_chk[k] == new_chk[k] else f"MISMATCH({base_chk[k]}!={new_chk[k]})"
            print(f"{k:<24s} {bm:10.3f} {nm:10.3f} {sp:8.2f}x  {chk_ok}")
            assert base_chk[k] == new_chk[k], f"Checksum mismatch on {k}"

        # Measure suite helper sizes & stripped size delta if language-index is present
        li = Path("/data/paseoprojects/language-index")
        if li.exists():
            sys.path.insert(0, str(li))
            from evaluation.matched.catalogue import sweat as li_sweat  # type: ignore

            ssrc = work / "suite.swt"
            ssrc.write_text(li_sweat.files()["suite.swt"])
            print("\n=== Language Index `suite` Code Size Breakdown ===")
            for label, comp in [("BASE", baseline), ("NEW ", compiler)]:
                su = work / f"suite_{label.strip()}"
                ss = work / f"suite_{label.strip()}_strip"
                compile_swt(comp, ssrc, su, ["--release"])
                compile_swt(comp, ssrc, ss, ["--release", "--strip"])
                nm_out = run_cmd(["nm", "-S", "--numeric-sort", str(su)]).stdout
                p0_rt = 0
                helpers = []
                for line in nm_out.splitlines():
                    ps = line.split()
                    if len(ps) < 4:
                        continue
                    addr, sz, sym = int(ps[0], 16), int(ps[1], 16), ps[3]
                    if any(t in sym for t in ("decimal", "write_int", "flush", "io_write", "pack_8")):
                        loc = "P0" if addr < 0x1000 else "COLD"
                        helpers.append((loc, addr, sz, sym))
                        if addr < 0x1000:
                            p0_rt += sz
                print(f"  {label}: stripped={ss.stat().st_size:,} B  Page-0 I/O+decimal={p0_rt} B")
                for loc, addr, sz, sym in helpers:
                    print(f"    [{loc:4s}] 0x{addr:04x}  {sz:4d} B  {sym}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--baseline", default="/tmp/sweat-pre-c8")
    args = ap.parse_args()

    rc = run_correctness(args.compiler)
    if rc != 0:
        return rc
    if args.bench:
        run_bench(args.compiler, args.baseline)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
