#!/usr/bin/env python3
"""std.flac: RFC 9639 FLAC decoder/encoder verification.

Cross-checks the zero-libc decoder bit-exactly against the reference `flac -d`
(and ffmpeg-encoded streams), checks encoder output with `flac -t`, `flac -d`
and ffmpeg, covers variable-blocksize streams, streaming input in tiny chunks,
hostile-input fuzzing with heap-balance checks, and AArch64/Wasm32 builds.
Reference-tool checks are skipped when `flac`/`ffmpeg` are not installed.
"""

import argparse
import hashlib
import math
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

from elf_checks import assert_zero_libc_pie

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLAC = shutil.which("flac")
FFMPEG = shutil.which("ffmpeg")
METAFLAC = shutil.which("metaflac")
NODE = shutil.which("node")
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def skip(name, why):
    print(f"  [SKIP] {name}: {why}")


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, **kw)


HARNESS = r"""module main
use std.io (println)
use std.fs (read_to_string, write_string)
use std.env (args)
use std.rt (wrapping_add, wrapping_mul, to_u8, to_u32, to_u64, to_usize, heap_live_count)
use std.flac (flac_decode, flac_encode, flac_read_metadata, FlacDecoder, FlacEncoder, FlacEncodeOptions, FlacFormat)

fn rd(p: String) io fails String -> Bytes {
  let s = read_to_string(p) else { fail "read" }
  Bytes.from_string(s)
}

fn num(s: String) fails String -> U32 {
  let v = s.parse_int() else { fail "num" }
  to_u32(v)
}

fn lcg(inout st: U64) -> U64 {
  st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
  st >> 33u64
}

fn stream_decode(ref d: Bytes, chunk: USize) fails String -> Bytes {
  var dec = FlacDecoder.new()
  var out = Bytes.empty()
  var p = 0usize
  loop {
    let r = dec.decode_into(inout out)?
    match r {
      .some(_) {
        continue
      }
      .none {
        if dec.is_finished() {
          break
        }
        if p >= d.len() {
          dec.finish_input()
          continue
        }
        var c = Bytes.empty()
        var k = 0usize
        while k < chunk && p < d.len() {
          c.push(d[p])
          p += 1usize
          k += 1usize
        }
        dec.feed(c)
      }
    }
  }
  out
}

fn decodes(ref d: Bytes) -> Bool {
  match flac_decode(d) {
    .ok(_) {
      true
    }
    .err(_) {
      false
    }
  }
}

fn fuzz_run(path: String, iters: U32, seed: U64) io fails String -> U32 {
  var st = seed
  var errs = 0u32
  var it = 0u32
  let d = rd(path)?
  let n = d.len()
  while it < iters {
    var m = d
    let kind = lcg(inout st) % 4u64
    if kind == 0u64 || kind == 3u64 {
      let flips = lcg(inout st) % 8u64 + 1u64
      var f = 0u64
      while f < flips {
        let pos = to_usize(lcg(inout st) % to_u64(n))
        let bit = to_u8(lcg(inout st) % 8u64)
        m[pos] = m[pos] ^ (1u8 << bit)
        f += 1u64
      }
    }
    if kind == 1u64 || kind == 3u64 {
      let cut = to_usize(lcg(inout st) % to_u64(n))
      var t = Bytes.empty()
      var i = 0usize
      while i < cut {
        t.push(m[i])
        i += 1usize
      }
      m = t
    }
    if kind == 2u64 {
      let pos = to_usize(lcg(inout st) % to_u64(n))
      let len = to_usize(lcg(inout st) % 16u64 + 1u64)
      var i = pos
      while i < n && i < pos + len {
        m[i] = to_u8(lcg(inout st) % 256u64)
        i += 1usize
      }
    }
    if !decodes(m) {
      errs += 1u32
    }
    if it % 5u32 == 0u32 {
      match stream_decode(m, to_usize(lcg(inout st) % 3000u64 + 1u64)) {
        .ok(_) {}
        .err(_) {}
      }
    }
    it += 1u32
  }
  errs
}

fn expect_fail(ok: Bool, what: String) io -> Unit {
  if ok {
    println("UNEXPECTED-OK {what}")
  } else {
    println("rejected {what}")
  }
}

fn negative() io fails String -> Unit {
  let o = FlacEncodeOptions.defaults()
  expect_fail(FlacEncoder.new(44100u32, 9u32, 16u32, o).is_ok(), "9 channels")
  expect_fail(FlacEncoder.new(44100u32, 2u32, 3u32, o).is_ok(), "3-bit")
  expect_fail(FlacEncoder.new(0u32, 2u32, 16u32, o).is_ok(), "rate 0")
  expect_fail(FlacEncoder.new(44100u32, 2u32, 16u32, FlacEncodeOptions.with_level(9u32)).is_ok(), "level 9")
  var ob = FlacEncodeOptions.defaults()
  ob.block_size = 8u32
  expect_fail(FlacEncoder.new(44100u32, 2u32, 16u32, ob).is_ok(), "block 8")
  var ot = FlacEncodeOptions.defaults()
  ot.tags.push("NOEQUALS")
  expect_fail(FlacEncoder.new(44100u32, 1u32, 16u32, ot).is_ok(), "bad tag")
  var e = FlacEncoder.new(8000u32, 1u32, 4u32, o)?
  var big = List[I32]()
  big.push(8i32)
  expect_fail(e.write_samples(big).is_ok(), "4-bit sample 8")
  var e2 = FlacEncoder.new(8000u32, 2u32, 16u32, o)?
  var odd = Bytes.empty()
  odd.push(1u8)
  e2.write_pcm(odd)?
  expect_fail(e2.finish().is_ok(), "partial sample")
  expect_fail(flac_read_metadata(Bytes.from_string("fLaC")).is_ok(), "empty metadata")
  expect_fail(decodes(Bytes.from_string("RIFF")), "not flac")
}

fn main() io fails String -> Unit {
  let a = args()
  let mode = a[1usize]
  if mode == "d" {
    let au = flac_decode(rd(a[2usize])?)?
    write_string(a[3usize], String.from_bytes(au.pcm)) else { fail "write" }
    let n = au.format.total_samples
    let nt = au.metadata.tags.len()
    let np = au.metadata.pictures.len()
    let ns = au.metadata.seek_points.len()
    println("samples={n} tags={nt} pictures={np} seekpoints={ns}")
    return
  }
  if mode == "s" {
    let out = stream_decode(rd(a[2usize])?, to_usize(num(a[4usize])?))?
    write_string(a[3usize], String.from_bytes(out)) else { fail "write" }
    return
  }
  if mode == "e" {
    let pcm = rd(a[2usize])?
    let fmt = FlacFormat.new(num(a[4usize])?, num(a[5usize])?, num(a[6usize])?)
    var o = FlacEncodeOptions.with_level(num(a[7usize])?)
    o.block_size = num(a[8usize])?
    var i = 9usize
    while i < a.len() {
      o.tags.push(a[i])
      i += 1usize
    }
    let f = flac_encode(pcm, fmt, o)?
    write_string(a[3usize], String.from_bytes(f)) else { fail "write" }
    return
  }
  if mode == "z" {
    let iters = num(a[3usize])?
    let base = heap_live_count()
    let errs = fuzz_run(a[2usize], iters, to_u64(num(a[4usize])?))?
    let live = heap_live_count()
    println("errors={errs} heap_base={base} heap_after={live}")
    return
  }
  if mode == "n" {
    negative()?
    return
  }
  fail "unknown mode"
}
"""


def gen_pcm(rate, ch, bits, frames, kind, seed):
    rnd = random.Random(seed)
    lim = (1 << (bits - 1)) - 1
    bps = (bits + 7) // 8
    out = bytearray()
    st = [0] * ch
    for i in range(frames):
        for c in range(ch):
            if kind == "sine":
                v = int(lim * 0.8 * math.sin(2 * math.pi * (220 * (c + 1)) * i / rate))
            elif kind == "noise":
                v = rnd.randint(-lim - 1, lim)
            elif kind == "silence":
                v = 0
            elif kind == "walk":
                st[c] = max(-lim - 1, min(lim, st[c] + rnd.randint(-(lim >> 6) - 1, (lim >> 6) + 1)))
                v = st[c]
            elif kind == "mix":
                v = int(lim * 0.5 * math.sin(2 * math.pi * 330 * i / rate) + rnd.randint(-(lim >> 4), lim >> 4))
                v = max(-lim - 1, min(lim, v)) // (2 if c == 1 else 1)
            elif kind == "extreme":
                v = lim if (i // 7 + c) % 2 else -lim - 1
            else:  # wasted low bits
                v = (int(lim * 0.6 * math.sin(2 * math.pi * 100 * i / rate)) >> 4) << 4
            out += int(v).to_bytes(bps, "little", signed=True)
    return bytes(out)


def wav_extensible(pcm, rate, ch, bits):
    """Left-justified WAVE_FORMAT_EXTENSIBLE for bit depths that raw input cannot express."""
    bb = (bits + 7) // 8
    cont = bb * 8
    data = bytearray()
    for i in range(0, len(pcm), bb):
        v = int.from_bytes(pcm[i:i + bb], "little", signed=True) << (cont - bits)
        data += (v + 128).to_bytes(1, "little") if bb == 1 else v.to_bytes(bb, "little", signed=True)
    fmt = struct.pack("<HHIIHHHHIH14s", 0xFFFE, ch, rate, rate * ch * bb, ch * bb, cont, 22, bits, 0, 1,
                      b"\x00\x00\x00\x00\x10\x00\x80\x00\x00\xaa\x00\x38\x9b\x71")
    return (b"RIFF" + struct.pack("<I", 4 + 8 + len(fmt) + 8 + len(data)) + b"WAVE" + b"fmt " +
            struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(data)) + bytes(data))


def ref_encode(td, name, pcm, rate, ch, bits, extra=(), ffmpeg_args=None):
    raw = os.path.join(td, name + ".raw")
    out = os.path.join(td, name + ".flac")
    with open(raw, "wb") as f:
        f.write(pcm)
    if ffmpeg_args is not None:
        fmt = {8: "s8", 16: "s16le", 24: "s24le", 32: "s32le"}[bits]
        r = run([FFMPEG, "-v", "error", "-y", "-f", fmt, "-ar", str(rate), "-ac", str(ch), "-i", raw] + ffmpeg_args + [out])
    elif bits % 8:
        wav = os.path.join(td, name + ".wav")
        with open(wav, "wb") as f:
            f.write(wav_extensible(pcm, rate, ch, bits))
        r = run([FLAC, "-s", "-f", "-o", out, wav] + list(extra))
    else:
        r = run([FLAC, "-s", "-f", "--force-raw-format", "--endian=little", "--sign=signed", f"--channels={ch}",
                 f"--bps={bits}", f"--sample-rate={rate}", "-o", out, raw] + list(extra))
    if r.returncode != 0:
        raise RuntimeError(f"reference encode failed for {name}: {r.stderr!r}")
    return out


def ref_decode(path):
    """Reference PCM via `flac -d`; WAV output is used for depths raw output cannot express."""
    r = run([FLAC, "-s", "-d", "-c", "--force-raw-format", "--endian=little", "--sign=signed", path])
    if r.returncode == 0:
        return r.stdout
    r = run([FLAC, "-s", "-d", "-c", path])
    if r.returncode != 0:
        return None
    w = r.stdout
    p, bits, cont, data = 12, None, None, None
    while p + 8 <= len(w):
        cid = w[p:p + 4]
        n = struct.unpack("<I", w[p + 4:p + 8])[0]
        body = w[p + 8:p + 8 + n]
        if cid == b"fmt ":
            cont = struct.unpack("<H", body[14:16])[0]
            ext = struct.unpack("<H", body[0:2])[0] == 0xFFFE and len(body) >= 20
            bits = struct.unpack("<H", body[18:20])[0] if ext else cont
        elif cid == b"data":
            data = body
        p += 8 + n + (n & 1)
    bb = cont // 8
    out = bytearray()
    for i in range(0, len(data), bb):
        v = int.from_bytes(data[i:i + bb], "little", signed=cont > 8)
        if cont == 8:
            v -= 128
        out += (v >> (cont - bits)).to_bytes(bb, "little", signed=True)
    return bytes(out)


def ffmpeg_decode(path, bits):
    fm, cont = ("u8", 8) if bits <= 8 else ("s16le", 16) if bits <= 16 else ("s32le", 32)
    r = run([FFMPEG, "-v", "error", "-i", path, "-f", fm, "-"])
    if r.returncode != 0:
        return None
    bb, ob = cont // 8, (bits + 7) // 8
    out = bytearray()
    for i in range(0, len(r.stdout), bb):
        v = int.from_bytes(r.stdout[i:i + bb], "little", signed=cont > 8)
        if cont == 8:
            v -= 128
        out += (v >> (cont - bits)).to_bytes(ob, "little", signed=True)
    return bytes(out)


def crc8(d):
    c = 0
    for b in d:
        c ^= b
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if c & 0x80 else (c << 1) & 0xFF
    return c


def crc16(d):
    c = 0
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x8005) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def utf8_num(v):
    if v < 0x80:
        return bytes([v])
    n = 2
    while v >= (1 << (5 * n + 1)):
        n += 1
    tail = [0x80 | ((v >> (6 * k)) & 0x3F) for k in range(n - 1)][::-1]
    return bytes([((0xFF00 >> n) & 0xFF) | (v >> (6 * (n - 1)))] + tail)


def make_vbs(harness, td, name, pcm, rate, ch, bits, sizes):
    """Splices single-frame encodes into a variable-blocksize stream (blocking bit set, sample numbers)."""
    fb = (bits + 7) // 8 * ch
    total = len(pcm) // fb
    seg_raw = os.path.join(td, "seg.raw")
    seg_flac = os.path.join(td, "seg.flac")
    frames, used, pos, i = [], [], 0, 0
    while pos < total:
        n = min(sizes[i % len(sizes)], total - pos)
        i += 1
        with open(seg_raw, "wb") as f:
            f.write(pcm[pos * fb:(pos + n) * fb])
        r = run([harness, "e", seg_raw, seg_flac, str(rate), str(ch), str(bits), "5", str(max(n, 16))])
        if r.returncode != 0:
            raise RuntimeError(r.stderr)
        f = open(seg_flac, "rb").read()[42:]
        bsc, src = f[2] >> 4, f[2] & 15
        hl = 5 + (1 if bsc == 6 else 2 if bsc == 7 else 0) + (1 if src == 12 else 2 if src in (13, 14) else 0)
        hdr = bytes([0xFF, 0xF9, f[2], f[3]]) + utf8_num(pos) + f[5:hl]
        body = hdr + bytes([crc8(hdr)]) + f[hl + 1:-2]
        frames.append(body + struct.pack(">H", crc16(body)))
        used.append(n)
        pos += n
    mn = min(used[:-1]) if len(used) > 1 else used[0]
    fs = [len(x) for x in frames]
    si = (mn << 16 | max(used)).to_bytes(4, "big") + min(fs).to_bytes(3, "big") + max(fs).to_bytes(3, "big")
    si += ((rate << 44) | ((ch - 1) << 41) | ((bits - 1) << 36) | total).to_bytes(8, "big")
    si += hashlib.md5(pcm[:total * fb]).digest()
    out = os.path.join(td, name + ".flac")
    with open(out, "wb") as f:
        f.write(b"fLaC" + bytes([0x80, 0, 0, 34]) + si + b"".join(frames))
    return out


def build(sweat, src_dir_or_file, out, extra=()):
    r = run([sweat, "build", src_dir_or_file, "-o", out, "--release", "--human"] + list(extra))
    return r.returncode == 0, (r.stdout + r.stderr).decode(errors="replace")


CORPUS = [
    # name, rate, ch, bits, frames, kind, flac args
    ("s16_sine", 44100, 2, 16, 30000, "sine", []),
    ("s16_noise", 48000, 2, 16, 12000, "noise", []),
    ("s16_silence", 44100, 2, 16, 9000, "silence", []),
    ("s16_mix_l8", 44100, 2, 16, 20000, "mix", ["-8"]),
    ("s16_mix_l0", 44100, 2, 16, 20000, "mix", ["-0"]),
    ("m8_walk", 8000, 1, 8, 9000, "walk", []),
    ("s24_mix", 96000, 2, 24, 12000, "mix", ["-8"]),
    ("s24_noise", 192000, 2, 24, 5000, "noise", []),
    ("c6_walk", 48000, 6, 16, 8000, "walk", ["-5"]),
    ("c8_mix", 44100, 8, 24, 5000, "mix", []),
    ("m12_walk", 32000, 1, 12, 7000, "walk", []),
    ("s20_sine", 88200, 2, 20, 6000, "sine", []),
    ("s4_walk", 11025, 2, 4, 5000, "walk", ["--lax"]),
    ("s16_extreme", 44100, 2, 16, 6000, "extreme", []),
    ("s16_wasted", 44100, 2, 16, 6000, "wasted", []),
    ("s32_mix", 44100, 2, 32, 5000, "mix", ["-8"]),
    ("s32_noise", 44100, 2, 32, 3000, "noise", []),
    ("s16_bs_odd", 37800, 2, 16, 9000, "mix", ["--blocksize=1000", "-l", "32", "-r", "15", "--lax"]),
    ("m16_bs_tiny", 44100, 1, 16, 2000, "mix", ["--blocksize=16"]),
    ("s16_bs_max", 44100, 2, 16, 70000, "mix", ["--blocksize=65535", "--lax"]),
    ("s16_rice_esc", 44100, 2, 16, 9000, "noise", ["-l", "32", "-r", "8", "--lax", "-p"]),
    ("rate_odd", 12345, 2, 16, 8000, "mix", []),
    ("rate_big", 700000, 1, 16, 8000, "mix", ["--lax"]),
    ("one_sample", 44100, 2, 16, 1, "mix", []),
]

FF_CORPUS = [
    ("ff_s16", 44100, 2, 16, 20000, "mix", ["-compression_level", "12"]),
    ("ff_cholesky", 44100, 2, 16, 20000, "mix", ["-compression_level", "12", "-lpc_type", "cholesky",
                                                 "-min_partition_order", "0", "-max_partition_order", "8"]),
    ("ff_s24", 48000, 2, 24, 12000, "mix", ["-compression_level", "8"]),
    ("ff_exact_rice", 44100, 2, 16, 20000, "walk", ["-compression_level", "12", "-exact_rice_parameters", "1",
                                                    "-multi_dim_quant", "1"]),
]


def test_decoder(harness, td, corpus):
    print("\n--- decoder vs reference ---")
    if not FLAC:
        skip("decoder bit-exactness", "flac not installed")
        return
    for name, rate, ch, bits, frames, kind, extra in CORPUS:
        pcm = gen_pcm(rate, ch, bits, frames, kind, zlib.crc32(name.encode()))
        path = ref_encode(td, name, pcm, rate, ch, bits, extra)
        corpus.append((name, path, pcm, rate, ch, bits))
    if FFMPEG:
        for name, rate, ch, bits, frames, kind, ff in FF_CORPUS:
            pcm = gen_pcm(rate, ch, bits, frames, kind, zlib.crc32(name.encode()))
            corpus.append((name, ref_encode(td, name, pcm, rate, ch, bits, ffmpeg_args=ff), pcm, rate, ch, bits))
    else:
        skip("ffmpeg-encoded streams", "ffmpeg not installed")
    # Tags, a PICTURE, a SEEKTABLE and PADDING.
    pic = os.path.join(td, "pic.png")
    with open(pic, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    pcm = gen_pcm(44100, 2, 16, 8000, "mix", 9)
    path = ref_encode(td, "meta", pcm, 44100, 2, 16,
                      ["-T", "TITLE=Sweat", "-T", "ARTIST=std.flac", "--picture=3|image/png|cover|8x8x24|" + pic,
                       "-S", "1000x"])
    corpus.append(("meta", path, pcm, 44100, 2, 16))
    out = os.path.join(td, "dec.raw")
    for name, path, pcm, rate, ch, bits in corpus:
        r = run([harness, "d", path, out])
        got = open(out, "rb").read() if r.returncode == 0 else None
        ref = ref_decode(path)
        check(r.returncode == 0 and got == ref == pcm, f"decode {name} bit-exact vs flac -d ({bits}-bit, {ch} ch, {rate} Hz)",
              r.stderr.decode(errors="replace")[:300])
        if name == "meta":
            check(b"tags=2 pictures=1 seekpoints=" in r.stdout and b"seekpoints=0" not in r.stdout,
                  "VORBIS_COMMENT, PICTURE and SEEKTABLE parsed", r.stdout.decode())


def test_vbs_and_streaming(harness, td, corpus):
    print("\n--- variable blocksize + streaming ---")
    out = os.path.join(td, "vbs.raw")
    for name, rate, ch, bits in [("s16", 44100, 2, 16), ("c6", 48000, 6, 24), ("m8", 8000, 1, 8)]:
        pcm = gen_pcm(rate, ch, bits, 12000, "mix", 3)
        path = make_vbs(harness, td, "vbs_" + name, pcm, rate, ch, bits, [4096, 1152, 17, 333, 4608, 192, 1000])
        if FLAC:
            check(run([FLAC, "-s", "-t", path]).returncode == 0, f"spliced variable-blocksize {name} passes flac -t")
        r = run([harness, "d", path, out])
        check(r.returncode == 0 and open(out, "rb").read() == pcm, f"variable-blocksize {name} decodes bit-exact",
              r.stderr.decode(errors="replace")[:300])
        corpus.append(("vbs_" + name, path, pcm, rate, ch, bits))
    whole = os.path.join(td, "whole.raw")
    for name, path, pcm, *_ in [c for c in corpus if c[0] in ("s16_sine", "c8_mix", "vbs_c6", "s16_bs_max", "meta")]:
        for chunk in (1, 7, 4096):
            r = run([harness, "s", path, out, str(chunk)])
            check(r.returncode == 0 and open(out, "rb").read() == pcm, f"streaming {name} in {chunk}-byte chunks",
                  r.stderr.decode(errors="replace")[:300])
    data = open(corpus[0][1], "rb").read()
    trunc = os.path.join(td, "trunc.flac")
    with open(trunc, "wb") as f:
        f.write(data[:len(data) * 2 // 3])
    r1 = run([harness, "d", trunc, out])
    r2 = run([harness, "s", trunc, out, "100"])
    check(r1.returncode == 1 and r2.returncode == 1 and b"error" in r1.stderr + r1.stdout,
          "truncated stream returns an error (whole and streaming)")
    bad = bytearray(data)
    bad[26] ^= 0x01  # inside the STREAMINFO MD5
    with open(trunc, "wb") as f:
        f.write(bad)
    r = run([harness, "d", trunc, out])
    check(r.returncode == 1 and b"MD5" in r.stderr + r.stdout, "MD5 mismatch detected")


def test_encoder(harness, td):
    print("\n--- encoder ---")
    if not FLAC:
        skip("encoder reference checks", "flac not installed")
        return
    cases = [
        ("s16_mix", 44100, 2, 16, 30000, "mix"), ("s16_sine", 48000, 2, 16, 20000, "sine"),
        ("s16_silence", 44100, 2, 16, 5000, "silence"), ("m8_walk", 8000, 1, 8, 9000, "walk"),
        ("s24_noise", 96000, 2, 24, 6000, "noise"), ("c6_walk", 48000, 6, 24, 6000, "walk"),
        ("m12", 32000, 1, 12, 7000, "walk"), ("s20", 88200, 2, 20, 6000, "sine"), ("s4", 11025, 2, 4, 4000, "walk"),
        ("s32_mix", 44100, 2, 32, 5000, "mix"), ("s32_extreme", 44100, 2, 32, 3000, "extreme"),
        ("s16_wasted", 44100, 2, 16, 6000, "wasted"), ("odd_rate", 12345, 2, 16, 6000, "mix"),
        ("big_rate", 700000, 1, 16, 5000, "mix"), ("c8", 44100, 8, 16, 3000, "mix"), ("one", 44100, 1, 16, 1, "mix"),
    ]
    raw = os.path.join(td, "enc_in.raw")
    out = os.path.join(td, "enc_out.flac")
    for name, rate, ch, bits, frames, kind in cases:
        pcm = gen_pcm(rate, ch, bits, frames, kind, 17)
        with open(raw, "wb") as f:
            f.write(pcm)
        levels = range(9) if name == "s16_mix" else (0, 5, 8)
        for lv in levels:
            r = run([harness, "e", raw, out, str(rate), str(ch), str(bits), str(lv), "0", "TITLE=" + name])
            ok = r.returncode == 0 and run([FLAC, "-s", "-t", out]).returncode == 0
            ok = ok and ref_decode(out) == pcm
            if ok and FFMPEG:
                ok = ffmpeg_decode(out, bits) == pcm
            check(ok, f"encode {name} level {lv}: flac -t ok, flac -d{' + ffmpeg' if FFMPEG else ''} bit-exact",
                  r.stderr.decode(errors="replace")[:300])
    pcm = gen_pcm(44100, 2, 16, 20000, "mix", 5)
    with open(raw, "wb") as f:
        f.write(pcm)
    for bs in (16, 192, 576, 1000, 4608, 32768, 65535):
        r = run([harness, "e", raw, out, "44100", "2", "16", "6", str(bs)])
        ok = r.returncode == 0 and run([FLAC, "-s", "-t", out]).returncode == 0 and ref_decode(out) == pcm
        check(ok, f"encode block size {bs} round-trips through flac -d")
    r = run([harness, "e", raw, out, "44100", "2", "16", "5", "0", "TITLE=Hello w\u00f6rld", "ARTIST=Sweat"])
    if METAFLAC and r.returncode == 0:
        m = run([METAFLAC, "--export-tags-to=-", out]).stdout.decode()
        check("TITLE=Hello w\u00f6rld" in m and "ARTIST=Sweat" in m, "VORBIS_COMMENT tags readable by metaflac", m)
        md5 = run([METAFLAC, "--show-md5sum", out]).stdout.decode().strip()
        check(md5 == hashlib.md5(pcm).hexdigest(), "STREAMINFO MD5 equals MD5 of input PCM", md5)
    r = run([harness, "n"])
    lines = r.stdout.decode().splitlines()
    check(r.returncode == 0 and len(lines) == 10 and all(l.startswith("rejected") for l in lines),
          "invalid encoder parameters / samples / inputs are rejected", r.stdout.decode() + r.stderr.decode())


def test_fuzz(harness, corpus):
    print("\n--- hostile input fuzz ---")
    picks = [c for c in corpus if c[0] in ("s16_mix_l8", "m8_walk", "s20_sine", "s4_walk", "c8_mix", "meta",
                                           "vbs_m8", "s16_rice_esc", "ff_exact_rice", "s32_noise", "one_sample")]
    total = 0
    for i, (name, path, *_) in enumerate(picks):
        iters = 700
        r = run([harness, "z", path, str(iters), str(1000 + i)], timeout=600)
        out = r.stdout.decode()
        total += iters
        ok = r.returncode == 0 and "errors=" in out
        if ok:
            fields = dict(kv.split("=") for kv in out.split())
            ok = fields["heap_base"] == fields["heap_after"] and int(fields["errors"]) > 0
        check(ok, f"fuzz {name}: {iters} mutations without a crash, heap balanced", out + r.stderr.decode()[:300])
    print(f"  ({total} mutated streams total, plus streaming-decoder passes)")


def test_targets(sweat, harness_src, td, corpus):
    print("\n--- targets ---")
    a64 = os.path.join(td, "harness_a64")
    ok, log = build(sweat, harness_src, a64, ["--target", "aarch64-linux"])
    check(ok, "AArch64 cross-build", log[:300])
    if ok and QEMU_A64 and corpus:
        name, path, pcm, *_ = next(c for c in corpus if c[0] == "s16_mix_l8")
        out = os.path.join(td, "a64.raw")
        r = run([QEMU_A64, a64, "d", path, out])
        check(r.returncode == 0 and open(out, "rb").read() == pcm, "AArch64 decode bit-exact under qemu")
    elif ok:
        skip("AArch64 run", "qemu-aarch64 not installed")
    wasm = os.path.join(td, "flac.wasm")
    wsrc = os.path.join(td, "wasm_main.swt")
    # std.fs/std.env are unavailable on wasm32; stdin-only variant of the harness.
    body = harness_src_text_for_wasm()
    with open(wsrc, "w") as f:
        f.write(body)
    ok, log = build(sweat, wsrc, wasm, ["--target", "wasm32"])
    check(ok, "Wasm32 build", log[:300])
    if ok and NODE and corpus:
        name, path, pcm, *_ = next(c for c in corpus if c[0] == "s16_mix_l8")
        js = ("const {WASI}=require('node:wasi');const fs=require('node:fs');"
              "const w=new WASI({version:'preview1',returnOnExit:true});"
              "const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));"
              "process.exitCode=w.start(new WebAssembly.Instance(m,w.getImportObject()));")
        r = run([NODE, "--no-warnings", "-e", js, wasm], input=open(path, "rb").read(), timeout=120)
        check(r.returncode == 0 and b"samples=20000 roundtrip_len_ok=true" in r.stdout,
              "Wasm32 decode + encode round-trip under node WASI", (r.stdout + r.stderr).decode()[:300])
    elif ok:
        skip("Wasm32 run", "node not installed")


def harness_src_text_for_wasm():
    return """module main
use std.io (BufReader, println)
use std.rt (heap_live_count)
use std.flac (flac_decode, flac_encode, FlacEncodeOptions)

fn run() io fails String -> Unit {
  var r = BufReader.new(0)
  let s = r.read_all() else { fail "stdin" }
  let au = flac_decode(Bytes.from_string(s))?
  let enc = flac_encode(au.pcm, au.format, FlacEncodeOptions.defaults())?
  let back = flac_decode(enc)?
  let n = au.format.total_samples
  var same = back.pcm.len() == au.pcm.len()
  var i = 0usize
  while same && i < au.pcm.len() {
    same = back.pcm[i] == au.pcm[i]
    i += 1usize
  }
  println("samples={n} roundtrip_len_ok={same}")
}

fn main() io {
  match run() {
    .ok(_) {}
    .err(e) { panic(e) }
  }
  assert heap_live_count() == 0u64
}
"""


def test_example(sweat, td):
    print("\n--- examples/flac2raw ---")
    exe = os.path.join(td, "flac2raw")
    ok, log = build(sweat, os.path.join(REPO, "examples", "flac2raw"), exe, ["--strip"])
    check(ok, "examples/flac2raw builds (forbid unsafe)", log[:300])
    if not ok:
        return
    pie_ok, err = assert_zero_libc_pie(exe)
    check(pie_ok, "flac2raw is a zero-libc static PIE", err)
    pcm = gen_pcm(44100, 2, 16, 10000, "mix", 1)
    raw = os.path.join(td, "ex.raw")
    fl = os.path.join(td, "ex.flac")
    back = os.path.join(td, "ex_back.raw")
    with open(raw, "wb") as f:
        f.write(pcm)
    r1 = run([exe, "-e", raw, fl, "44100", "2", "16", "8"])
    r2 = run([exe, fl, back])
    check(r1.returncode == 0 and r2.returncode == 0 and open(back, "rb").read() == pcm
          and b"MD5 verified" in r2.stdout, "flac2raw -e / decode round trip")
    r = run([exe, os.path.join(td, "missing.flac"), back])
    check(r.returncode == 1, "flac2raw reports a missing input with exit code 1")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    sweat = os.path.abspath(args.compiler)
    os.makedirs(os.path.join(REPO, "build"), exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat_flac_", dir=os.path.join(REPO, "build")) as td:
        src = os.path.join(td, "harness.swt")
        with open(src, "w") as f:
            f.write(HARNESS)
        harness = os.path.join(td, "harness")
        ok, log = build(sweat, src, harness)
        check(ok, "std.flac harness builds", log[:2000])
        if not ok:
            print(f"\nSummary: {PASS} passed, {FAIL} failed")
            sys.exit(1)
        pie_ok, err = assert_zero_libc_pie(harness)
        check(pie_ok, "harness is a zero-libc static PIE", err)
        corpus = []
        test_decoder(harness, td, corpus)
        test_vbs_and_streaming(harness, td, corpus)
        test_encoder(harness, td)
        test_fuzz(harness, corpus)
        test_targets(sweat, src, td, corpus)
        test_example(sweat, td)
    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
