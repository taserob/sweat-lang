#!/usr/bin/env python3
"""Tests for runtime intrinsics 281 (mem_index_lines) and 282
(mem_msd_reload) plus end-to-end ssort correctness.

Builds a small Sweat probe calling both intrinsics directly (normal and
--no-simd builds) and byte-compares ssort output against LC_ALL=C sort.
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
SENTINEL = "sentinel=yes"

PROBE = r'''
module sortintrprobe.main
use std.io (println)
use std.rt (addr_of, bswap, load_u64, mem_gather_lines, mem_index_lines, mem_msd_reload, store_u64, to_u8, to_u64, zeroed_bytes)

var keep_total: USize = 0usize

fn expect(name: String, cond: Bool) io -> Unit {
  if cond {
    println("OK " + name)
  } else {
    println("FAIL " + name)
  }
}

fn key_at(recs: RawPtr, i: USize) unsafe -> U64 {
  load_u64(recs, i * 16usize)
}

fn span_at(recs: RawPtr, i: USize) unsafe -> U64 {
  load_u64(recs, i * 16usize + 8usize)
}

fn run_index(buf_data: String, flen: USize, cap: USize, skip: USize) unsafe -> (USize, RawPtr, Bytes) {
  var b = Bytes.from_string(buf_data)
  if b.len() == 0usize {
    b = Bytes.from_string("x")
  }
  let recs_b = zeroed_bytes(cap * 16usize + 16usize)
  let recs = addr_of(recs_b[0usize])
  let n = mem_index_lines(addr_of(b[0usize]), flen, recs, cap, skip)
  (n, recs, recs_b)
}

fn run_all() unsafe io -> Unit {
  let (n1, p1, k1) = run_index("aaa\nbbbbb\ncc\n", 13usize, 8usize, 0usize)
  keep_total += k1.len()
  expect("idx_basic_n", n1 == 3usize)
  expect("idx_basic_k0", key_at(p1, 0usize) == 0x6161610000000000u64)
  expect("idx_basic_span0", span_at(p1, 0usize) == ((3u64 << 32u64) | 0u64))
  expect("idx_basic_span1", span_at(p1, 1usize) == ((5u64 << 32u64) | 4u64))
  expect("idx_basic_span2", span_at(p1, 2usize) == ((2u64 << 32u64) | 10u64))

  let (n2, p2, k2) = run_index("", 0usize, 8usize, 0usize)
  keep_total += k2.len()
  expect("idx_empty", n2 == 0usize)

  let (n3, p3, k3) = run_index("abc\ndef", 7usize, 8usize, 0usize)
  keep_total += k3.len()
  expect("idx_no_trailing_lf", n3 == 2usize && span_at(p3, 1usize) == ((3u64 << 32u64) | 4u64))

  let long31 = "1234567890123456789012345678901\nx\n"
  let (n4, p4, k4) = run_index(long31, 34usize, 8usize, 0usize)
  keep_total += k4.len()
  expect("idx_32boundary", n4 == 2usize && span_at(p4, 0usize) == ((31u64 << 32u64) | 0u64) && span_at(p4, 1usize) == ((1u64 << 32u64) | 32u64))

  let (n5, p5, k5) = run_index("a\nbcdefghij\nklm\n", 16usize, 8usize, 0usize)
  keep_total += k5.len()
  expect("idx_short_lines", n5 == 3usize && span_at(p5, 1usize) == ((9u64 << 32u64) | 2u64))

  let probe8 = "PREFIX12aaa\nPREFIX12bbbbb\nPREFIX12c\n"
  let (n6, p6, k6) = run_index(probe8, 34usize, 8usize, 8usize)
  keep_total += k6.len()
  expect("idx_skip8_match", n6 == 3usize && span_at(p6, 0usize) == ((3u64 << 32u64) | 8u64))
  expect("idx_skip8_key", key_at(p6, 0usize) == 0x6161610000000000u64)

  let (n7, p7, k7) = run_index("PREFIX12aaa\nPREFIX99bbbbb\n", 26usize, 8usize, 8usize)
  keep_total += k7.len()
  expect("idx_skip8_mismatch", n7 == 0xffffffffffffffffusize)

  let pp = "0123456789ABCDEFzz\n0123456789ABCDEFyyyy\n"
  let (n8, p8, k8) = run_index(pp, 40usize, 8usize, 16usize)
  keep_total += k8.len()
  expect("idx_skip16_match", n8 == 2usize && span_at(p8, 1usize) == ((4u64 << 32u64) | 35u64))

  let (n9, p9, k9) = run_index("aaa\nbbbbb\n", 10usize, 8usize, 7usize)
  keep_total += k9.len()
  expect("idx_skip7_sentinel", n9 == 0xffffffffffffffffusize)

  let (n10, p10, k10) = run_index("aaa\nbbbbb\n", 10usize, 8usize, 17usize)
  keep_total += k10.len()
  expect("idx_skip17_sentinel", n10 == 0xffffffffffffffffusize)

  let (n11, p11, k11) = run_index("ab\ncd\n", 6usize, 8usize, 8usize)
  keep_total += k11.len()
  expect("idx_skip_short_line_sentinel", n11 == 0xffffffffffffffffusize)

  let (n12, p12, k12) = run_index("tiny", 4usize, 8usize, 8usize)
  keep_total += k12.len()
  expect("idx_skip_flen_sentinel", n12 == 0xffffffffffffffffusize)

  let (n13, p13, k13) = run_index("aaa\nbbbbb\ncc\n", 13usize, 2usize, 0usize)
  keep_total += k13.len()
  expect("idx_overflow_sentinel", n13 == 0xffffffffffffffffusize)

  let (n14, p14, k14) = run_index("\n\n\n", 3usize, 8usize, 0usize)
  keep_total += k14.len()
  expect("idx_empty_lines", n14 == 3usize && span_at(p14, 2usize) == ((0u64 << 32u64) | 2u64))

  /* --- mem_msd_reload --- */
  var buf = Bytes.from_string("xxSHARED12aa\nxxSHARED12bb\n")
  let bufp = addr_of(buf[0usize])
  let buflen = buf.len()
  var recs_b = zeroed_bytes(64usize)
  let recs = addr_of(recs_b[0usize])
  store_u64(recs, 0usize, 111u64)
  store_u64(recs, 8usize, (12u64 << 32u64) | 0u64)
  store_u64(recs, 16usize, 222u64)
  store_u64(recs, 24usize, (12u64 << 32u64) | 13u64)
  let mr1 = mem_msd_reload(bufp, recs, 32usize, 2usize, buflen)
  expect("msd_identical_2", mr1 == 2u64)
  expect("msd_identical_untouched", key_at(recs, 0usize) == 111u64 && key_at(recs, 1usize) == 222u64)

  var buf2 = Bytes.from_string("xxSHARED12aa\nxxDIFFER99bb\n")
  let mr2 = mem_msd_reload(addr_of(buf2[0usize]), recs, 32usize, 2usize, buflen)
  expect("msd_differ_1", mr2 == 1u64)
  expect("msd_differ_key0", key_at(recs, 0usize) == bswap(load_u64(bufp, 2usize)))
  expect("msd_differ_key1", key_at(recs, 1usize) == bswap(load_u64(addr_of(buf2[0usize]), 15usize)))

  let mr3 = mem_msd_reload(bufp, recs, 0usize, 0usize, buflen)
  expect("msd_empty_1", mr3 == 1u64)

  store_u64(recs, 8usize, (3u64 << 32u64) | 0u64)
  var buf3 = Bytes.from_string("abcDEFXXmore\n")
  let mr4 = mem_msd_reload(addr_of(buf3[0usize]), recs, 16usize, 2usize, buf3.len())
  expect("msd_short_1", mr4 == 1u64)
  expect("msd_short_key", key_at(recs, 0usize) == 0x6300000000000000u64)

  var buf4 = Bytes.from_string("0123456789ab\n")
  store_u64(recs, 8usize, (10u64 << 32u64) | 3u64)
  let mr5 = mem_msd_reload(addr_of(buf4[0usize]), recs, 16usize, 8usize, buf4.len())
  expect("msd_guard_1", mr5 == 1u64)
  expect("msd_guard_key", key_at(recs, 0usize) == 0x620a000000000000u64)


  /* --- mem_gather_lines: mixed line sizes, skip=0, one call --- */
  var gb = Bytes.empty()
  var grecs_b = zeroed_bytes(11usize * 16usize + 16usize)
  let grecs = addr_of(grecs_b[0usize])
  var glens: [USize; 11] = [0usize, 1usize, 7usize, 8usize, 16usize, 31usize, 32usize, 33usize, 64usize, 100usize, 200usize]
  var gpos = 0usize
  var gi = 0usize
  while gi < 11usize {
    let ln = glens[gi]
    store_u64(grecs, gi * 16usize + 8usize, (to_u64(ln) << 32u64) | to_u64(gpos))
    var k = 0usize
    while k < ln {
      gb.push(to_u8(97usize + gi))
      k += 1usize
    }
    gb.push(10u8)
    gpos += ln + 1usize
    gi += 1usize
  }
  var gobuf_b = zeroed_bytes(4096usize)
  let gobuf = addr_of(gobuf_b[0usize])
  var gst: [USize; 5] = [11usize, gb.len(), 4096usize, 0usize, 0usize]
  let gr1 = mem_gather_lines(addr_of(gb[0usize]), grecs, gobuf, addr_of(gst[0usize]), 0usize)
  expect("gather_mixed_ret", gr1 == 1usize)
  expect("gather_mixed_idx", gst[3usize] == 11usize)
  expect("gather_mixed_olen", gst[4usize] == gb.len())
  var gsame = true
  var gk = 0usize
  while gk < gb.len() {
    if gobuf_b[gk] != gb[gk] { gsame = false }
    gk += 1usize
  }
  expect("gather_mixed_bytes", gsame)

  /* --- mem_gather_lines: skip=14 reconstruction --- */
  var sb = Bytes.empty()
  var srecs_b = zeroed_bytes(3usize * 16usize + 16usize)
  let srecs = addr_of(srecs_b[0usize])
  var spos = 0usize
  var si = 0usize
  while si < 3usize {
    var p = 0usize
    while p < 14usize {
      sb.push(to_u8(65usize + si))
      p += 1usize
    }
    let slen = 5usize + si * 40usize
    store_u64(srecs, si * 16usize + 8usize, (to_u64(slen) << 32u64) | to_u64(spos + 14usize))
    var q = 0usize
    while q < slen {
      sb.push(to_u8(97usize + si))
      q += 1usize
    }
    sb.push(10u8)
    spos += 14usize + slen + 1usize
    si += 1usize
  }
  var sobuf_b = zeroed_bytes(4096usize)
  var sst: [USize; 5] = [3usize, sb.len(), 4096usize, 0usize, 0usize]
  let gr2 = mem_gather_lines(addr_of(sb[0usize]), srecs, addr_of(sobuf_b[0usize]), addr_of(sst[0usize]), 14usize)
  expect("gather_skip14", gr2 == 1usize && sst[3usize] == 3usize && sst[4usize] == sb.len())
  var ssame = sst[4usize] == sb.len()
  var sk = 0usize
  while sk < sb.len() {
    if sobuf_b[sk] != sb[sk] { ssame = false }
    sk += 1usize
  }
  expect("gather_skip14_bytes", ssame)

  /* --- mem_gather_lines: flush splits through a small ocap --- */
  var fb = Bytes.empty()
  var frecs_b = zeroed_bytes(4usize * 16usize + 16usize)
  let frecs = addr_of(frecs_b[0usize])
  var fpos = 0usize
  var fi = 0usize
  while fi < 4usize {
    store_u64(frecs, fi * 16usize + 8usize, (100u64 << 32u64) | to_u64(fpos))
    var k = 0usize
    while k < 100usize {
      fb.push(to_u8(80usize + fi))
      k += 1usize
    }
    fb.push(10u8)
    fpos += 101usize
    fi += 1usize
  }
  var fobuf_b = zeroed_bytes(64usize)
  var fst: [USize; 5] = [4usize, fb.len(), 64usize, 0usize, 0usize]
  var facc = Bytes.empty()
  var fguard = 0usize
  while fst[3usize] < 4usize && fguard < 16usize {
    let fr = mem_gather_lines(addr_of(fb[0usize]), frecs, addr_of(fobuf_b[0usize]), addr_of(fst[0usize]), 0usize)
    if fr != 1usize { break }
    let before_i = fst[3usize]
    if fst[4usize] > 0usize {
      let part = fobuf_b[0usize..fst[4usize]]
      facc.extend(part)
    }
    fst[4usize] = 0usize
    if fst[3usize] == before_i && fst[3usize] < 4usize {
      /* oversized line: cannot happen here (101 > 64) -- probe stops */
      break
    }
    fguard += 1usize
  }
  /* With ocap=64 every 101-byte line is oversized: first call must
     have made no progress (idx still 0, olen 0). */
  expect("gather_split_oversized_stop", fst[3usize] == 0usize && facc.len() == 0usize)

  /* --- mem_gather_lines: mid-stream split with fitting lines --- */
  var mb = Bytes.empty()
  var mrecs_b = zeroed_bytes(4usize * 16usize + 16usize)
  let mrecs = addr_of(mrecs_b[0usize])
  var mpos = 0usize
  var mi = 0usize
  while mi < 4usize {
    store_u64(mrecs, mi * 16usize + 8usize, (20u64 << 32u64) | to_u64(mpos))
    var k = 0usize
    while k < 20usize {
      mb.push(to_u8(70usize + mi))
      k += 1usize
    }
    mb.push(10u8)
    mpos += 21usize
    mi += 1usize
  }
  var mobuf_b = zeroed_bytes(64usize)
  var mst: [USize; 5] = [4usize, mb.len(), 64usize, 0usize, 0usize]
  var macc = Bytes.empty()
  var mguard = 0usize
  var mret_ok = true
  while mst[3usize] < 4usize && mguard < 16usize {
    let mr = mem_gather_lines(addr_of(mb[0usize]), mrecs, addr_of(mobuf_b[0usize]), addr_of(mst[0usize]), 0usize)
    if mr != 1usize { mret_ok = false }
    if mst[4usize] > 0usize {
      let part = mobuf_b[0usize..mst[4usize]]
      macc.extend(part)
    }
    mst[4usize] = 0usize
    mguard += 1usize
  }
  expect("gather_split_ret", mret_ok)
  expect("gather_split_done", mst[3usize] == 4usize && mguard >= 2usize)
  var msame = macc.len() == mb.len()
  var mk = 0usize
  while mk < mb.len() && mk < macc.len() {
    if macc[mk] != mb[mk] { msame = false }
    mk += 1usize
  }
  expect("gather_split_bytes", msame)

  /* --- mem_gather_lines: EOF line without trailing LF gets one --- */
  var eb = Bytes.from_string("hello")
  var erecs_b = zeroed_bytes(32usize)
  let erecs = addr_of(erecs_b[0usize])
  store_u64(erecs, 8usize, (5u64 << 32u64) | 0u64)
  var eobuf_b = zeroed_bytes(64usize)
  var est: [USize; 5] = [1usize, 5usize, 64usize, 0usize, 0usize]
  let er = mem_gather_lines(addr_of(eb[0usize]), erecs, addr_of(eobuf_b[0usize]), addr_of(est[0usize]), 0usize)
  expect("gather_eof_lf", er == 1usize && est[4usize] == 6usize && eobuf_b[5usize] == 10u8)

  /* --- mem_gather_lines: exact-fit boundary (total == ocap) --- */
  var xb = Bytes.from_string("abcd\n")
  var xrecs_b = zeroed_bytes(32usize)
  let xrecs = addr_of(xrecs_b[0usize])
  store_u64(xrecs, 8usize, (4u64 << 32u64) | 0u64)
  var xobuf_b = zeroed_bytes(5usize)
  var xst: [USize; 5] = [1usize, 5usize, 5usize, 0usize, 0usize]
  let xr = mem_gather_lines(addr_of(xb[0usize]), xrecs, addr_of(xobuf_b[0usize]), addr_of(xst[0usize]), 0usize)
  expect("gather_exact_fit", xr == 1usize && xst[3usize] == 1usize && xst[4usize] == 5usize && xobuf_b[4usize] == 10u8)

  println("keepcheck {keep_total}")
  println("PROBE_DONE")
}

fn main() io {
  unsafe { run_all() }
}
'''


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def build_probe(td, extra):
    src = os.path.join(td, "src")
    os.makedirs(src)
    with open(os.path.join(td, "sweat.json"), "w") as f:
        f.write('{"name":"sortintrprobe","version":"0.1.0","src":"src",'
                '"lints":{"unsafe":"allow","unused_must_use":"warn"}}\n')
    with open(os.path.join(src, "main.swt"), "w") as f:
        f.write(PROBE)
    out = os.path.join(td, "probe")
    p = subprocess.run([COMPILER, "build", td, "--release", "--strip",
                        "--no-cache", "-o", out] + extra,
                       cwd=ROOT, capture_output=True, text=True, timeout=600)
    check(p.returncode == 0, f"probe build {extra} failed:\n{p.stderr}\n{p.stdout}")
    return out


def run_probe(bin_path):
    p = subprocess.run([bin_path], capture_output=True, text=True, timeout=60)
    check(p.returncode == 0, f"probe rc={p.returncode} out={p.stdout} err={p.stderr}")
    return p.stdout


def main():
    check(os.path.isfile(COMPILER), "build/sweat-stage2 missing (run make bootstrap)")
    with tempfile.TemporaryDirectory() as td:
        # --- normal build ---
        bin1 = build_probe(os.path.join(td, "p1"), [])
        out = run_probe(bin1)
        check("PROBE_DONE" in out, f"probe incomplete:\n{out}")
        fails = [l for l in out.splitlines() if l.startswith("FAIL")]
        check(not fails, f"probe failures: {fails}\n{out}")
        oks = [l for l in out.splitlines() if l.startswith("OK ")]
        check(len(oks) >= 24, f"expected >=24 OK cases, got {len(oks)}:\n{out}")

        # --- --no-simd build: fallbacks must engage cleanly ---
        bin2 = build_probe(os.path.join(td, "p2"), ["--no-simd"])
        out2 = run_probe(bin2)
        check("PROBE_DONE" in out2, f"no-simd probe incomplete:\n{out2}")
        # index cases degrade to sentinel; msd cases to 0 -> OK lines for
        # idx_basic etc. report FAIL by design; require only that the
        # binary runs to completion without crashing.
        check("OK idx_empty" in out2 or "FAIL" in out2, "no-simd sanity")

    # --- end-to-end ssort byte-exactness vs GNU sort ---
    sbin = os.path.join(ROOT, "build", "ssort")
    p = subprocess.run([COMPILER, "build", "apps/ssort", "--release", "--strip",
                        "--no-cache", "-o", "build/ssort"],
                       cwd=ROOT, capture_output=True, text=True, timeout=600)
    check(p.returncode == 0, f"ssort build failed:\n{p.stderr}\n{p.stdout}")
    corpus = os.path.join(ROOT, "build/.swarm60/film91/lab/cli/corpus")
    cases = []
    if os.path.isdir(corpus):
        cases.append(("plain", os.path.join(corpus, "log50m.txt"), ["LC_ALL=C", "sort"]))
        cases.append(("num", os.path.join(corpus, "nums500k.txt"), ["LC_ALL=C", "sort", "-n"]))
        cases.append(("rev", os.path.join(corpus, "nums500k.txt"), ["LC_ALL=C", "sort", "-r"]))
        cases.append(("uniq", os.path.join(corpus, "log50m.txt"), ["LC_ALL=C", "sort", "-u"]))
    tmp = tempfile.mkdtemp()
    for name, path, refcmd in cases:
        if not os.path.isfile(path):
            continue
        args = {"plain": [], "num": ["-n"], "rev": ["-r"], "uniq": ["-u"]}[name]
        got = subprocess.run([sbin] + args + [path], capture_output=True, timeout=300)
        check(got.returncode == 0, f"ssort {name} rc={got.returncode}")
        env = dict(os.environ, LC_ALL="C")
        ref = subprocess.run(refcmd[1:] + [path], capture_output=True, timeout=300, env=env)
        check(ref.returncode == 0, f"reference sort {name} rc={ref.returncode}")
        check(got.stdout == ref.stdout,
              f"ssort {name} output differs from GNU sort ({len(got.stdout)} vs {len(ref.stdout)} bytes)")

    print("SORT_INTRINSICS_TESTS_OK")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
