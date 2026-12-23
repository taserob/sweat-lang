#!/usr/bin/env python3
"""Live duplex (capture -> @realtime DSP -> playback) checks for std.audio.

Offline and hardware-independent: no audio device is ever opened. The
embedded Sweat fixture exercises FrameRing/DuplexBridge exact data in
S16/S32/FLOAT and device bytes, underrun silence padding, playback
overrun accounting, ring wrap-around, block-capacity clamps, queue-copy
sharing (the stream-adoption pattern), and a @realtime-owned heap
allocation counter delta of zero. Negative programs must be rejected
with E1901. The runnable example in docs/AUDIO_PERFORMANCE.md is
extracted, built and run. Native and AArch64 (qemu when available)
outputs must match exactly."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
from elf_checks import assert_zero_libc_pie, parse_elf64

SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
if "--compiler" in sys.argv[1:-1]:
    SWEAT = os.path.abspath(sys.argv[sys.argv.index("--compiler") + 1])

FAILED = 0


def check(name, ok, detail=""):
    global FAILED
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILED += 1
        if detail:
            print("      " + str(detail)[:2000].replace("\n", "\n      "))


def run(cmd, cwd, timeout=180):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, cwd=cwd, timeout=timeout)


def diags(sweat, path, cwd):
    r = run([sweat, "check", path, "--json"], cwd)
    out = []
    for line in (r.stdout + "\n" + r.stderr).splitlines():
        line = line.strip()
        if line.startswith("{") and '"code"' in line:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return r.returncode, out


def errors_of(ds):
    return [d for d in ds if d.get("severity") == "error"]


FIXTURE = r"""use std.audio (
  AudioConfig, FrameRing, DuplexBridge, AUDIO_FORMAT_S16_LE, AUDIO_FORMAT_S32_LE,
  AUDIO_FORMAT_FLOAT_LE, DUPLEX_BLOCK_SAMPLES, DUPLEX_SCRATCH_BYTES
)
use std.dsp (Biquad, BiquadCoeffs)
use std.io (println)
use std.rt (heap_alloc_count, to_int, to_usize)

@realtime
fn tick_biquad(inout b: DuplexBridge, inout buf: [F32; DUPLEX_BLOCK_SAMPLES], inout fq: Biquad, frames: Int, ch: Int) -> Int {
  let _got = b.take_capture(inout buf, frames)
  var i = 0
  let n = frames * ch
  while i < n {
    let v = fq.process(buf[to_usize(i)])
    buf[to_usize(i)] = v * 0.5f32
    i += 1
  }
  b.put_playback(buf, 0, frames)
}

fn main() io -> Unit {
  let cfg16 = AudioConfig.new(AUDIO_FORMAT_S16_LE, 2, 48000)

  /* invalid construction */
  let badfmt = FrameRing.new(AudioConfig.new(999, 2, 48000), 16)
  let badch0 = FrameRing.new(AudioConfig.new(AUDIO_FORMAT_S16_LE, 0, 48000), 16)
  let badch257 = FrameRing.new(AudioConfig.new(AUDIO_FORMAT_S16_LE, 257, 48000), 16)
  assert FrameRing.new(AudioConfig.new(AUDIO_FORMAT_S16_LE, 9223372036854775807, 48000), 16).is_none()
  let badrate = FrameRing.new(AudioConfig.new(AUDIO_FORMAT_S16_LE, 2, 0), 16)
  let badframes = FrameRing.new(cfg16, 0)
  let huge = FrameRing.new(cfg16, 16777216)
  let badbridge = DuplexBridge.new(AudioConfig.new(999, 2, 48000), 16)
  println("invalid fmt={badfmt.is_none()} ch0={badch0.is_none()} ch257={badch257.is_none()} rate={badrate.is_none()} frames={badframes.is_none()} huge={huge.is_none()} bridge={badbridge.is_none()}")

  /* S16 stereo exact roundtrip, partial pop leaves tail untouched */
  var q = FrameRing.new(cfg16, 16) else panic("ring")
  var src: [F32; DUPLEX_BLOCK_SAMPLES] = [0.0f32; DUPLEX_BLOCK_SAMPLES]
  var dst: [F32; DUPLEX_BLOCK_SAMPLES] = [9.0f32; DUPLEX_BLOCK_SAMPLES]
  src[0usize] = 0.5f32
  src[1usize] = -0.25f32
  src[2usize] = 0.125f32
  src[3usize] = -1.0f32
  src[4usize] = -0.5f32
  src[5usize] = 0.0f32
  let w = q.push_from(src, 0, 3)
  let r = q.pop_into(inout dst, 4)
  println("s16 w={w} r={r} cap={q.capacity_frames()} wf={q.writable_frames()} v={dst[0usize]} {dst[1usize]} {dst[2usize]} {dst[3usize]} {dst[4usize]} {dst[5usize]} tail={dst[6usize]}")
  let w2 = q.push_from(src, 1, 1)
  let r2 = q.pop_into(inout dst, 4)
  println("offset w={w2} r={r2} v={dst[0usize]} {dst[1usize]}")
  println("clamp negstart={q.push_from(src, -1, 1)} negframes={q.push_from(src, 0, -2)} farstart={q.push_from(src, 2000, 1)} zeroframes={q.pop_into(inout dst, 0)} empty={q.pop_into(inout dst, 8)}")

  /* full queue and partial push */
  let fill = q.push_from(src, 0, 16)
  let again = q.push_from(src, 0, 1)
  let drain3 = q.pop_into(inout dst, 3)
  let partial = q.push_from(src, 0, 5)
  println("full fill={fill} again={again} drain3={drain3} partial={partial} wf={q.writable_frames()}")

  /* wrap-around sequence exactness */
  var wq = FrameRing.new(cfg16, 16) else panic("wrap ring")
  let vals: [F32; 8] = [-0.5f32, -0.25f32, 0.0f32, 0.125f32, 0.25f32, 0.375f32, 0.5f32, 0.625f32]
  var sbuf: [F32; DUPLEX_BLOCK_SAMPLES] = [0.0f32; DUPLEX_BLOCK_SAMPLES]
  var dbuf: [F32; DUPLEX_BLOCK_SAMPLES] = [9.0f32; DUPLEX_BLOCK_SAMPLES]
  var bad = 0
  var moved = 0
  var round = 0
  while round < 200 {
    var i = 0
    while i < 16 {
      sbuf[to_usize(i)] = vals[to_usize((round + i) % 8)]
      i += 1
    }
    let pw = wq.push_from(sbuf, 0, 8)
    let pr = wq.pop_into(inout dbuf, 8)
    if pw != 8 || pr != 8 {
      bad += 1000
    }
    var j = 0
    while j < 16 {
      if dbuf[to_usize(j)] != vals[to_usize((round + j) % 8)] {
        bad += 1
      }
      j += 1
    }
    moved += 8
    round += 1
  }
  println("wrap moved={moved} bad={bad} readable={wq.readable_frames()}")

  /* FLOAT mono bit-exact passthrough */
  var fq = FrameRing.new(AudioConfig.new(AUDIO_FORMAT_FLOAT_LE, 1, 48000), 8) else panic("float ring")
  src[0usize] = 0.1f32
  src[1usize] = -0.7f32
  src[2usize] = 1234.5f32
  let fw = fq.push_from(src, 0, 3)
  let fr = fq.pop_into(inout dst, 3)
  assert dst[0usize] == 0.1f32 && dst[1usize] == -0.7f32 && dst[2usize] == 1234.5f32
  println("float w={fw} r={fr} v={dst[0usize]} {dst[1usize]} {dst[2usize]}")

  /* S32 stereo exact */
  var tq = FrameRing.new(AudioConfig.new(AUDIO_FORMAT_S32_LE, 2, 44100), 8) else panic("s32 ring")
  src[0usize] = 0.5f32
  src[1usize] = -0.25f32
  let tw = tq.push_from(src, 0, 1)
  let tr = tq.pop_into(inout dst, 1)
  println("s32 w={tw} r={tr} v={dst[0usize]} {dst[1usize]}")

  /* device bytes path, whole-frame flooring */
  var bsrc: [U8; DUPLEX_SCRATCH_BYTES] = [0u8; DUPLEX_SCRATCH_BYTES]
  var bdst: [U8; DUPLEX_SCRATCH_BYTES] = [77u8; DUPLEX_SCRATCH_BYTES]
  bsrc[0usize] = 1u8
  bsrc[1usize] = 0u8
  bsrc[2usize] = 255u8
  bsrc[3usize] = 127u8
  bsrc[4usize] = 0u8
  bsrc[5usize] = 128u8
  bsrc[6usize] = 0u8
  bsrc[7usize] = 0u8
  var bq = FrameRing.new(cfg16, 16) else panic("bytes ring")
  let pb = bq.push_bytes_from(bsrc, 0, 8)
  let rb = bq.pop_bytes_into(inout bdst, 1024)
  let pb2 = bq.push_bytes_from(bsrc, 0, 3)
  let pb3 = bq.push_bytes_from(bsrc, 0, 4)
  let rb0 = bq.pop_bytes_into(inout bdst, 3)
  let rb2 = bq.pop_bytes_into(inout bdst, 1024)
  println("bytes push={pb} pop={rb} b={to_int(bdst[0usize])} {to_int(bdst[1usize])} {to_int(bdst[2usize])} {to_int(bdst[3usize])} partial={pb2} one={pb3} short={rb0} rest={rb2}")

  /* bridge pump identity */
  var b1 = DuplexBridge.new(cfg16, 16) else panic("bridge1")
  src[0usize] = 0.5f32
  src[1usize] = -0.25f32
  src[2usize] = 0.125f32
  src[3usize] = -1.0f32
  let fed1 = b1.capture.push_from(src, 0, 2)
  var buf: [F32; DUPLEX_BLOCK_SAMPLES] = [0.0f32; DUPLEX_BLOCK_SAMPLES]
  let qp = b1.pump(inout buf, 2)
  let pp = b1.playback.pop_into(inout dst, 2)
  println("pump fed={fed1} q={qp} pop={pp} u={b1.underruns} pad={b1.padded} ov={b1.overruns} proc={b1.processed} v={dst[0usize]} {dst[1usize]} {dst[2usize]} {dst[3usize]}")

  /* bridge underrun: silence padding */
  var b2 = DuplexBridge.new(cfg16, 16) else panic("bridge2")
  let qs = b2.pump(inout buf, 4)
  let ps = b2.playback.pop_into(inout dst, 4)
  println("silence q={qs} pop={ps} u={b2.underruns} pad={b2.padded} proc={b2.processed} v={dst[0usize]} {dst[1usize]} {dst[2usize]} {dst[3usize]} {dst[4usize]} {dst[5usize]} {dst[6usize]} {dst[7usize]}")

  /* bridge @realtime biquad tick with zero allocation, short capture */
  var b3 = DuplexBridge.new(cfg16, 16) else panic("bridge3")
  src[0usize] = 0.5f32
  src[1usize] = 0.25f32
  src[2usize] = 0.0f32
  src[3usize] = 0.0f32
  let fed3 = b3.capture.push_from(src, 0, 1)
  var ident = Biquad.new(BiquadCoeffs.identity())
  let before = heap_alloc_count()
  let qd = tick_biquad(inout b3, inout buf, inout ident, 4, 2)
  let pd = b3.playback.pop_into(inout dst, 4)
  let allocs = heap_alloc_count() - before
  println("biquad fed={fed3} q={qd} pop={pd} allocs={to_int(allocs)} u={b3.underruns} pad={b3.padded} ov={b3.overruns} proc={b3.processed} v={dst[0usize]} {dst[1usize]} {dst[2usize]} {dst[3usize]} cfgch={b3.capture.config().channels}")

  /* bridge overrun: playback full, partial queue */
  var b4 = DuplexBridge.new(cfg16, 4) else panic("bridge4")
  let o1 = b4.put_playback(src, 0, 4)
  let o2 = b4.put_playback(src, 0, 4)
  let drain1 = b4.playback.pop_into(inout dst, 1)
  let o3 = b4.put_playback(src, 0, 3)
  println("overrun q1={o1} q2={o2} drain={drain1} q3={o3} ov={b4.overruns} proc={b4.processed} wf={b4.writable_frames()}")

  /* block-capacity clamp on pop */
  var big = FrameRing.new(cfg16, 2048) else panic("big ring")
  let bp1 = big.push_from(src, 0, 1024)
  let bp2 = big.push_from(src, 0, 1024)
  let br1 = big.pop_into(inout dst, 99999)
  let br2 = big.pop_into(inout dst, 99999)
  let br3 = big.pop_into(inout dst, 99999)
  println("bigcap cap={big.capacity_frames()} p={bp1}+{bp2} r={br1}+{br2}+{br3}")

  /* copied queue shares storage (the stream-adoption pattern) */
  var q1 = FrameRing.new(cfg16, 16) else panic("share ring")
  let q2 = q1
  src[0usize] = -0.375f32
  src[1usize] = 0.625f32
  let sw = q2.push_from(src, 0, 1)
  let sr = q1.pop_into(inout dst, 1)
  println("share w={sw} r={sr} v={dst[0usize]} {dst[1usize]}")
}"""

EXPECTED = [
    "invalid fmt=true ch0=true ch257=true rate=true frames=true huge=true bridge=true",
    "s16 w=3 r=3 cap=16 wf=16 v=0.500000 -0.250000 0.125000 -1.000000 -0.500000 0.000000 tail=9.000000",
    "offset w=1 r=1 v=0.125000 -1.000000",
    "clamp negstart=0 negframes=0 farstart=0 zeroframes=0 empty=0",
    "full fill=16 again=0 drain3=3 partial=3 wf=0",
    "wrap moved=1600 bad=0 readable=0",
    "float w=3 r=3 v=0.100000 -0.700000 1234.500000",
    "s32 w=1 r=1 v=0.500000 -0.250000",
    "bytes push=8 pop=8 b=1 0 255 127 partial=0 one=4 short=0 rest=4",
    "pump fed=2 q=2 pop=2 u=0 pad=0 ov=0 proc=2 v=0.500000 -0.250000 0.125000 -1.000000",
    "silence q=4 pop=4 u=1 pad=4 proc=4 v=0.000000 0.000000 0.000000 0.000000 0.000000 0.000000 0.000000 0.000000",
    "biquad fed=1 q=4 pop=4 allocs=0 u=1 pad=3 ov=0 proc=4 v=0.250000 0.125000 0.000000 0.000000 cfgch=2",
    "overrun q1=4 q2=0 drain=1 q3=1 ov=6 proc=5 wf=0",
    "bigcap cap=2048 p=1024+1024 r=1024+1024+0",
    "share w=1 r=1 v=-0.375000 0.625000",
]

DOCS_EXPECTED = [
    "fed=2 queued=4 played=4 allocs=0 underruns=1 padded=2 overruns=0 processed=4",
    "samples 0.250000 -0.125000 0.062500 -0.500000 0.000000 0.000000 0.000000 0.000000",
]

# Check-only: stream adoption API must typecheck/effects-check. Never run:
# it would open real devices.
ADOPT_SRC = r"""
use std.audio (AudioConfig, AudioStream, DuplexBridge, open_pcm, AUDIO_CAPTURE, AUDIO_PLAYBACK, AUDIO_FORMAT_S16_LE)
use std.io (println)

fn wire() io fails IoError -> Unit {
  let cfg = AudioConfig.new(AUDIO_FORMAT_S16_LE, 2, 48000)
  var bridge = DuplexBridge.new(cfg, 8192) else panic("bridge")
  let cap_pcm = open_pcm(0, 0, AUDIO_CAPTURE, cfg)?
  var cap = AudioStream.capture_with_queue(cap_pcm, bridge.capture) else panic("capture config")
  let play_pcm = open_pcm(0, 0, AUDIO_PLAYBACK, cfg)?
  var play = AudioStream.playback_with_queue(play_pcm, bridge.playback) else panic("playback config")
  let q = cap.queue()
  println("{q.capacity_frames()} {play.queue().capacity_frames()}")
  (inout cap).stop()
  (inout play).stop()
}

fn main() io -> Unit {
  match wire() {
    .ok(_) {}
    .err(e) {
      println("err {e.code}")
    }
  }
}
"""

NEGATIVES = [
    ("allocating conversion in tick", r"""
use std.audio (DuplexBridge, DUPLEX_BLOCK_SAMPLES, samples_to_bytes, AUDIO_FORMAT_S16_LE)
use std.rt (to_int)
@realtime
fn tick(inout b: DuplexBridge, inout buf: [F32; DUPLEX_BLOCK_SAMPLES], ref xs: List[F32]) -> Int {
  let raw = samples_to_bytes(xs, AUDIO_FORMAT_S16_LE)
  to_int(raw.len()) + b.processed
}
fn main() -> Unit { }
""", "samples_to_bytes"),
    ("List.push in tick", r"""
use std.audio (DuplexBridge, DUPLEX_BLOCK_SAMPLES)
@realtime
fn tick(inout b: DuplexBridge, inout buf: [F32; DUPLEX_BLOCK_SAMPLES], inout xs: List[F32]) -> Int {
  xs.push(1.0f32)
  b.readable_frames()
}
fn main() -> Unit { }
""", "List.push"),
    ("io effect in tick", r"""
use std.audio (DuplexBridge, DUPLEX_BLOCK_SAMPLES, list_devices)
use std.rt (to_int)
@realtime
fn tick(inout b: DuplexBridge, inout buf: [F32; DUPLEX_BLOCK_SAMPLES]) io -> Int {
  let ds = list_devices()
  to_int(ds.len()) + b.processed
}
fn main() -> Unit { }
""", "io"),
    ("bridge by value in tick", r"""
use std.audio (DuplexBridge)
@realtime
fn tick(b: DuplexBridge) -> Int {
  b.processed
}
fn main() -> Unit { }
""", "heap-owning"),
    ("AudioStream handle in tick", r"""
use std.audio (AudioStream)
@realtime
fn tick(ref s: AudioStream) -> Int {
  s.readable_frames()
}
fn main() -> Unit { }
""", "AudioStream.drop"),
    ("unmarked extern in tick", r"""
use std.audio (DuplexBridge)
use std.rt (to_int)
extern "C" {
  fn usleep(us: U32) -> I32
}
@realtime
fn tick(inout b: DuplexBridge) unsafe -> Int {
  to_int(usleep(10u32)) + b.processed
}
fn main() -> Unit { }
""", "usleep"),
]


def build(sweat, src, exe, cwd, *flags):
    return run([sweat, "build", src, "--no-cache", "-o", exe, *flags], cwd)


def main():
    if not os.path.exists(SWEAT):
        print(f"compiler not found: {SWEAT}")
        return 1
    work = tempfile.mkdtemp(prefix="audio-duplex-")
    try:
        print("=== std.audio duplex (@realtime capture/playback queues) ===")
        src = os.path.join(work, "fixture.swt")
        with open(src, "w") as f:
            f.write(FIXTURE)

        exe = os.path.join(work, "fixture")
        b = build(SWEAT, src, exe, work)
        check("build duplex fixture (native)", b.returncode == 0, b.stdout + b.stderr)
        if b.returncode == 0:
            r = run([exe], work)
            got = r.stdout.splitlines()
            check("exact data, underrun/overrun counters, clamps, wrap, zero allocs",
                  r.returncode == 0 and got == EXPECTED,
                  f"rc={r.returncode}\n" + "\n".join(got) + r.stderr)

        a64 = os.path.join(work, "fixture-a64")
        b = build(SWEAT, src, a64, work, "--target", "aarch64-linux")
        ok = b.returncode == 0
        detail = b.stdout + b.stderr
        if ok:
            _, machine, _, _ = parse_elf64(a64)
            zl, why = assert_zero_libc_pie(a64)
            ok = machine == 183 and zl
            detail = why
        check("AArch64 cross-compile (EM_AARCH64, zero-libc)", ok, detail)
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if ok and qemu:
            r = run([qemu, a64], work)
            check("AArch64 (qemu) output identical to native",
                  r.returncode == 0 and r.stdout.splitlines() == EXPECTED,
                  f"rc={r.returncode} " + r.stdout + r.stderr)
        elif ok:
            print("  [SKIP] AArch64 execution (no qemu-aarch64)")

        adopt = os.path.join(work, "adopt.swt")
        with open(adopt, "w") as f:
            f.write(ADOPT_SRC)
        _, ds = diags(SWEAT, adopt, work)
        check("capture_with_queue/playback_with_queue/queue() check clean (no device opened)",
              not errors_of(ds), str(errors_of(ds))[:1500])

        docs_path = os.path.join(ROOT, "docs", "AUDIO_PERFORMANCE.md")
        text = open(docs_path).read()
        m = re.search(r"<!-- BEGIN duplex-example -->\n```swt\n(.*?)\n```\n<!-- END duplex-example -->", text, re.S)
        check("docs example markers present", m is not None)
        if m:
            ex = os.path.join(work, "doc_example.swt")
            with open(ex, "w") as f:
                f.write(m.group(1) + "\n")
            exbin = os.path.join(work, "doc_example")
            b = build(SWEAT, ex, exbin, work)
            ok = b.returncode == 0
            detail = b.stdout + b.stderr
            if ok:
                r = run([exbin], work)
                ok = r.returncode == 0 and r.stdout.splitlines() == DOCS_EXPECTED
                detail = r.stdout + r.stderr
            check("docs duplex example builds, runs and matches documented output", ok, detail)
            sec = text.split("## Live duplex")[1].split("## Kernel comparison")[0]
            fences = re.findall(r"```swt\n(.*?)\n```", sec, re.S)
            live = os.path.join(work, "doc_live.swt")
            with open(live, "w") as f:
                f.write(fences[0] + "\n")
            _, ds = diags(SWEAT, live, work)
            check("docs live-wiring snippet checks clean", not errors_of(ds),
                  str(errors_of(ds))[:1500])

        for name, nsrc, needle in NEGATIVES:
            p = os.path.join(work, "neg.swt")
            with open(p, "w") as f:
                f.write(nsrc)
            _, ds = diags(SWEAT, p, work)
            rt = [d for d in ds if d.get("code") == "E1901"]
            other = [d.get("code") for d in errors_of(ds) if d.get("code") != "E1901"]
            ok = (bool(rt) and not other
                  and any(needle in d.get("message", "") for d in rt))
            check(f"negative @realtime: {name} rejected with E1901 ({needle})", ok,
                  str(errors_of(ds))[:1500])

        print(f"\nResults: {'FAIL' if FAILED else 'PASS'} ({FAILED} failures)")
        return 1 if FAILED else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
