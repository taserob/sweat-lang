#!/usr/bin/env python3
"""std.audio checks: kernel ABI vs <sound/asound.h> (gcc), /proc parsers, sample
conversion vs FFmpeg, RIFF/WAVE round trips vs Python's `wave` and FFmpeg,
malformed-file rejection, the SPSC ByteRing, AArch64 cross-compilation and an
opt-in (SWEAT_AUDIO_HW=1) real-device check that plays digital silence only and
discards any captured samples.

The automated part never opens an audio device."""
import math
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import wave

from elf_checks import assert_zero_libc_pie, parse_elf64

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
if "--compiler" in sys.argv[1:-1]:
    SWEAT = os.path.abspath(sys.argv[sys.argv.index("--compiler") + 1])
TOOL_SRC = os.path.join(ROOT, "tests", "fixtures", "std_audio_tool.swt")
TONE = os.path.join(ROOT, "examples", "tone")

FAILED = 0


def check(name, ok, detail=""):
    global FAILED
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILED += 1
        if detail:
            print("      " + str(detail)[:2000].replace("\n", "\n      "))


def run(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


# --------------------------------------------------------------------------
# ABI reference: compiled against the installed kernel UAPI header.
C_ABI = r"""
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sound/asound.h>
#define P(name, v) printf("%s=%llu\n", name, (unsigned long long)(v))
static unsigned iv_flag(int which) {
  struct snd_interval iv; unsigned w[3];
  memset(&iv, 0, sizeof iv);
  if (which == 0) iv.openmin = 1;
  if (which == 1) iv.openmax = 1;
  if (which == 2) iv.integer = 1;
  if (which == 3) iv.empty = 1;
  memcpy(w, &iv, sizeof w);
  return w[2];
}
int main(void) {
  P("SNDRV_PCM_ACCESS_RW_INTERLEAVED", SNDRV_PCM_ACCESS_RW_INTERLEAVED);
  P("SNDRV_PCM_FORMAT_S16_LE", (int)SNDRV_PCM_FORMAT_S16_LE);
  P("SNDRV_PCM_FORMAT_S32_LE", (int)SNDRV_PCM_FORMAT_S32_LE);
  P("SNDRV_PCM_FORMAT_FLOAT_LE", (int)SNDRV_PCM_FORMAT_FLOAT_LE);
  P("SNDRV_PCM_STREAM_PLAYBACK", SNDRV_PCM_STREAM_PLAYBACK);
  P("SNDRV_PCM_STREAM_CAPTURE", SNDRV_PCM_STREAM_CAPTURE);
  P("SNDRV_PCM_HW_PARAM_ACCESS", SNDRV_PCM_HW_PARAM_ACCESS);
  P("SNDRV_PCM_HW_PARAM_FORMAT", SNDRV_PCM_HW_PARAM_FORMAT);
  P("SNDRV_PCM_HW_PARAM_SUBFORMAT", SNDRV_PCM_HW_PARAM_SUBFORMAT);
  P("SNDRV_PCM_HW_PARAM_SAMPLE_BITS", SNDRV_PCM_HW_PARAM_SAMPLE_BITS);
  P("SNDRV_PCM_HW_PARAM_CHANNELS", SNDRV_PCM_HW_PARAM_CHANNELS);
  P("SNDRV_PCM_HW_PARAM_RATE", SNDRV_PCM_HW_PARAM_RATE);
  P("SNDRV_PCM_HW_PARAM_PERIOD_SIZE", SNDRV_PCM_HW_PARAM_PERIOD_SIZE);
  P("SNDRV_PCM_HW_PARAM_PERIODS", SNDRV_PCM_HW_PARAM_PERIODS);
  P("SNDRV_PCM_HW_PARAM_BUFFER_SIZE", SNDRV_PCM_HW_PARAM_BUFFER_SIZE);
  P("SNDRV_PCM_HW_PARAM_TICK_TIME", SNDRV_PCM_HW_PARAM_TICK_TIME);
  P("sizeof_hw_params", sizeof(struct snd_pcm_hw_params));
  P("off_hw_masks", offsetof(struct snd_pcm_hw_params, masks));
  P("sizeof_mask", sizeof(struct snd_mask));
  P("off_hw_intervals", offsetof(struct snd_pcm_hw_params, intervals));
  P("sizeof_interval", sizeof(struct snd_interval));
  P("off_hw_rmask", offsetof(struct snd_pcm_hw_params, rmask));
  P("off_hw_cmask", offsetof(struct snd_pcm_hw_params, cmask));
  P("off_hw_info", offsetof(struct snd_pcm_hw_params, info));
  P("off_hw_msbits", offsetof(struct snd_pcm_hw_params, msbits));
  P("off_hw_rate_num", offsetof(struct snd_pcm_hw_params, rate_num));
  P("off_hw_rate_den", offsetof(struct snd_pcm_hw_params, rate_den));
  P("off_hw_fifo_size", offsetof(struct snd_pcm_hw_params, fifo_size));
  P("interval_openmin", iv_flag(0));
  P("interval_openmax", iv_flag(1));
  P("interval_integer", iv_flag(2));
  P("interval_empty", iv_flag(3));
  P("sizeof_sw_params", sizeof(struct snd_pcm_sw_params));
  P("off_sw_tstamp_mode", offsetof(struct snd_pcm_sw_params, tstamp_mode));
  P("off_sw_period_step", offsetof(struct snd_pcm_sw_params, period_step));
  P("off_sw_sleep_min", offsetof(struct snd_pcm_sw_params, sleep_min));
  P("off_sw_avail_min", offsetof(struct snd_pcm_sw_params, avail_min));
  P("off_sw_xfer_align", offsetof(struct snd_pcm_sw_params, xfer_align));
  P("off_sw_start_threshold", offsetof(struct snd_pcm_sw_params, start_threshold));
  P("off_sw_stop_threshold", offsetof(struct snd_pcm_sw_params, stop_threshold));
  P("off_sw_silence_threshold", offsetof(struct snd_pcm_sw_params, silence_threshold));
  P("off_sw_silence_size", offsetof(struct snd_pcm_sw_params, silence_size));
  P("off_sw_boundary", offsetof(struct snd_pcm_sw_params, boundary));
  P("off_sw_proto", offsetof(struct snd_pcm_sw_params, proto));
  P("off_sw_tstamp_type", offsetof(struct snd_pcm_sw_params, tstamp_type));
  P("sizeof_xferi", sizeof(struct snd_xferi));
  P("off_xferi_result", offsetof(struct snd_xferi, result));
  P("off_xferi_buf", offsetof(struct snd_xferi, buf));
  P("off_xferi_frames", offsetof(struct snd_xferi, frames));
  P("SNDRV_PCM_IOCTL_PVERSION", SNDRV_PCM_IOCTL_PVERSION);
  P("SNDRV_PCM_IOCTL_HW_REFINE", SNDRV_PCM_IOCTL_HW_REFINE);
  P("SNDRV_PCM_IOCTL_HW_PARAMS", SNDRV_PCM_IOCTL_HW_PARAMS);
  P("SNDRV_PCM_IOCTL_HW_FREE", SNDRV_PCM_IOCTL_HW_FREE);
  P("SNDRV_PCM_IOCTL_SW_PARAMS", SNDRV_PCM_IOCTL_SW_PARAMS);
  P("SNDRV_PCM_IOCTL_DELAY", SNDRV_PCM_IOCTL_DELAY);
  P("SNDRV_PCM_IOCTL_PREPARE", SNDRV_PCM_IOCTL_PREPARE);
  P("SNDRV_PCM_IOCTL_RESET", SNDRV_PCM_IOCTL_RESET);
  P("SNDRV_PCM_IOCTL_START", SNDRV_PCM_IOCTL_START);
  P("SNDRV_PCM_IOCTL_DROP", SNDRV_PCM_IOCTL_DROP);
  P("SNDRV_PCM_IOCTL_DRAIN", SNDRV_PCM_IOCTL_DRAIN);
  P("SNDRV_PCM_IOCTL_RESUME", SNDRV_PCM_IOCTL_RESUME);
  P("SNDRV_PCM_IOCTL_WRITEI_FRAMES", SNDRV_PCM_IOCTL_WRITEI_FRAMES);
  P("SNDRV_PCM_IOCTL_READI_FRAMES", SNDRV_PCM_IOCTL_READI_FRAMES);
  return 0;
}
"""


def kv_lines(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = int(v)
    return out


def test_abi(work, tool):
    gcc = shutil.which("gcc") or shutil.which("cc")
    if not gcc or not os.path.exists("/usr/include/sound/asound.h"):
        check("kernel ABI vs <sound/asound.h> (gcc/kernel headers unavailable: skipped)", True)
        return
    src = os.path.join(work, "abi.c")
    exe = os.path.join(work, "abi")
    with open(src, "w") as f:
        f.write(C_ABI)
    r = run([gcc, "-O0", "-o", exe, src])
    if r.returncode != 0:
        check("compile ABI reference with gcc", False, r.stderr.decode())
        return
    ref = kv_lines(run([exe]).stdout.decode())
    got = kv_lines(run([tool, "abi"]).stdout.decode())
    missing = sorted(set(ref) ^ set(got))
    diffs = {k: (got.get(k), ref[k]) for k in ref if got.get(k) != ref[k]}
    check(f"{len(ref)} sizes/offsets/ioctl numbers/bitfields match <sound/asound.h>",
          not diffs and not missing, f"diff={diffs} missing={missing}")


# --------------------------------------------------------------------------
CARDS = """ 0 [Generic        ]: HDA-Intel - HD-Audio Generic
                      HD-Audio Generic at 0xf6b88000 irq 101
 1 [Generic_1      ]: HDA-Intel - HD-Audio Generic
                      HD-Audio Generic at 0xf6b80000 irq 102
12 [USB            ]: USB-Audio - Scarlett 2i2: USB
                      Focusrite Scarlett at usb-0000:00:14.0-1, high speed
garbage line without bracket
"""
PCM = """00-03: HDMI 0 : HDMI 0 : playback 1
01-00: ALC269VC Analog : ALC269VC Analog : playback 1 : capture 1
01-02: ALC269VC Alt Analog : ALC269VC Alt Analog : capture 1
12-00: USB Audio : USB Audio : playback 1 : capture 1
bogus
xx-yy: nope
"""


def test_proc(work, tool):
    c = os.path.join(work, "cards.txt")
    p = os.path.join(work, "pcm.txt")
    open(c, "w").write(CARDS)
    open(p, "w").write(PCM)
    out = run([tool, "proc", c, p]).stdout.decode().splitlines()
    expect = [
        "card 0 id=Generic driver=HDA-Intel name=HD-Audio Generic",
        "card 1 id=Generic_1 driver=HDA-Intel name=HD-Audio Generic",
        "card 12 id=USB driver=USB-Audio name=Scarlett 2i2: USB",
        "pcm 0 3 id=HDMI 0 name=HDMI 0 p=true c=false",
        "pcm 1 0 id=ALC269VC Analog name=ALC269VC Analog p=true c=true",
        "pcm 1 2 id=ALC269VC Alt Analog name=ALC269VC Alt Analog p=false c=true",
        "pcm 12 0 id=USB Audio name=USB Audio p=true c=true",
        "node pcmC0D3p 0 3 0",
        "node pcmC12D0c 12 0 1",
        "node pcmC1D2 none",
        "node controlC0 none",
        "node pcmCxD0p none",
        "node pcmC1D0px none",
        "node pcmC1D02p none",
    ]
    check("/proc/asound/{cards,pcm} and /dev/snd node parsing", out == expect,
          "\n".join(out))


# --------------------------------------------------------------------------
def f32(x):
    return struct.unpack("<f", struct.pack("<f", x))[0]


def ref_scale(x, scale, lo, hi):
    if math.isnan(x):
        return 0
    v = x * scale
    if v <= lo:
        return lo
    if v >= hi:
        return hi
    return round(v)  # Python rounds half to even, like lrint()


def conversion_vectors():
    rnd = random.Random(1234)
    xs = [0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, -1.5, 2.0, -7.0, 1e-9, -1e-9,
          32767.5 / 32768, -32768.5 / 32768, 0.99999994, -0.99999994,
          float("inf"), float("-inf")]
    for k in range(-40, 40):
        xs.append((2 * k + 1) / 65536.0)  # exact s16 ties
    for _ in range(4000):
        xs.append(rnd.uniform(-1.2, 1.2))
    for _ in range(500):
        xs.append(rnd.uniform(-1.0, 1.0) * 10 ** rnd.uniform(-8, 0))
    return [f32(x) for x in xs]


def ffmpeg_conv(inp, in_fmt, out_fmt, codec):
    r = run(["ffmpeg", "-v", "error", "-f", in_fmt, "-ar", "48000", "-ac", "1", "-i", inp,
             "-f", out_fmt, "-acodec", codec, "-"])
    return r.stdout if r.returncode == 0 else None


def test_conversions(work, tool):
    xs = conversion_vectors()
    raw = os.path.join(work, "in.f32")
    with open(raw, "wb") as f:
        f.write(struct.pack(f"<{len(xs)}f", *xs))
    have_ffmpeg = shutil.which("ffmpeg") is not None
    for name, fmt, scale, lo, hi, codec, pk in (
        ("s16", "s16le", 32768.0, -32768, 32767, "pcm_s16le", "h"),
        ("s32", "s32le", 2147483648.0, -2147483648, 2147483647, "pcm_s32le", "i"),
    ):
        out = os.path.join(work, f"out.{name}")
        r = run([tool, "enc", name, raw, out])
        got = open(out, "rb").read() if r.returncode == 0 else b""
        ref = struct.pack(f"<{len(xs)}{pk}", *[ref_scale(x, scale, lo, hi) for x in xs])
        check(f"F32 -> {name.upper()} rounds half-to-even and clips ({len(xs)} samples)",
              got == ref, r.stderr.decode())
        if have_ffmpeg:
            finite = [x for x in xs if math.isfinite(x)]
            fin = os.path.join(work, "fin.f32")
            open(fin, "wb").write(struct.pack(f"<{len(finite)}f", *finite))
            fo = os.path.join(work, f"fin.{name}")
            run([tool, "enc", name, fin, fo])
            ff = ffmpeg_conv(fin, "f32le", fmt, codec)
            check(f"F32 -> {name.upper()} is bit-identical to FFmpeg/libswresample",
                  ff is not None and open(fo, "rb").read() == ff)
        # integer -> float
        ints = list(range(lo, lo + 300)) + list(range(hi - 300, hi + 1)) + \
            [random.Random(7 + len(name)).randint(lo, hi) for _ in range(3000)]
        iraw = os.path.join(work, f"ints.{name}")
        open(iraw, "wb").write(struct.pack(f"<{len(ints)}{pk}", *ints))
        dout = os.path.join(work, f"dec.{name}.f32")
        r = run([tool, "dec", name, iraw, dout])
        got = open(dout, "rb").read() if r.returncode == 0 else b""
        ref = struct.pack(f"<{len(ints)}f", *[f32(v / -lo) for v in ints])
        check(f"{name.upper()} -> F32 equals v / 2^{int(math.log2(-lo))}", got == ref)
        if have_ffmpeg:
            ff = ffmpeg_conv(iraw, fmt, "f32le", "pcm_f32le")
            check(f"{name.upper()} -> F32 is bit-identical to FFmpeg", ff == got)
    # NaN -> 0 and float passthrough
    nan = os.path.join(work, "nan.f32")
    open(nan, "wb").write(struct.pack("<3f", float("nan"), 0.25, -0.75))
    outs = os.path.join(work, "nan.s16")
    run([tool, "enc", "s16", nan, outs])
    check("NaN converts to 0", open(outs, "rb").read() == struct.pack("<3h", 0, 8192, -24576))
    outf = os.path.join(work, "pass.f32")
    run([tool, "enc", "f32", raw, outf])
    check("FLOAT_LE encode/decode is bit-exact (incl. inf, -0.0)", open(outf, "rb").read() == open(raw, "rb").read())
    r = run([tool, "scalar"]).stdout.decode().split("\n")
    check("scalar helpers clip at the rails",
          r[0] == "32767 -32768 32767 -32768 16384" and r[1] == "2147483647 -2147483648 536870912"
          and r[2] == "-1.000000 0.500000", r)


# --------------------------------------------------------------------------
def quant(x, bits, fl):
    """Expected decoded value of F32 sample x stored as `bits` (std.audio == FFmpeg rules)."""
    if fl:
        return f32(x)
    if bits == 8:
        return f32((ref_scale(x, 128.0, -128, 127)) / 128.0)
    scale = float(1 << (bits - 1))
    return f32(ref_scale(x, scale, -int(scale), int(scale) - 1) / scale)


def write_wav_py(path, ch, rate, width, frames):
    with wave.open(path, "wb") as w:
        w.setnchannels(ch)
        w.setsampwidth(width)
        w.setframerate(rate)
        w.writeframes(frames)


def read_f32(path):
    data = open(path, "rb").read()
    return list(struct.unpack(f"<{len(data) // 4}f", data))


def ffmpeg_f32(path):
    r = run(["ffmpeg", "-v", "error", "-i", path, "-f", "f32le", "-acodec", "pcm_f32le", "-"])
    if r.returncode != 0:
        return None
    return list(struct.unpack(f"<{len(r.stdout) // 4}f", r.stdout))


def test_wav(work, tool):
    rnd = random.Random(99)
    have_ffmpeg = shutil.which("ffmpeg") is not None
    # 1. Python `wave` writes integer PCM -> std.audio decodes == FFmpeg decode.
    for width in (1, 2, 3, 4):
        for ch in (1, 2, 6):
            n = 257
            raw = bytes(rnd.randrange(256) for _ in range(n * ch * width))
            p = os.path.join(work, f"py_{width}_{ch}.wav")
            write_wav_py(p, ch, 22050, width, raw)
            info = run([tool, "wavinfo", p]).stdout.decode().strip()
            ok_info = info == (f"channels={ch} rate=22050 bits={width * 8} float=false "
                               f"valid={width * 8} mask=0 ext=false frames={n}")
            o = os.path.join(work, f"py_{width}_{ch}.f32")
            r = run([tool, "wav2f32", p, o])
            got = read_f32(o) if r.returncode == 0 else None
            if width == 1:
                ref = [f32((b - 128) / 128.0) for b in raw]
            else:
                ref = []
                for i in range(0, len(raw), width):
                    v = int.from_bytes(raw[i:i + width], "little", signed=True)
                    ref.append(f32(v / float(1 << (width * 8 - 1))))
            ok = ok_info and got == ref
            if have_ffmpeg:
                ok = ok and ffmpeg_f32(p) == got
            check(f"decode Python-wave {width * 8}-bit {ch}ch (vs {'FFmpeg' if have_ffmpeg else 'reference'})",
                  ok, info + " " + r.stderr.decode())
    # 2. std.audio encodes every layout -> Python `wave` / FFmpeg read it back.
    xs = [f32(math.sin(i * 0.05) * 1.1) for i in range(1200)] + [1.0, -1.0, 0.0, f32(0.5)] * 6
    src = os.path.join(work, "src.f32")
    open(src, "wb").write(struct.pack(f"<{len(xs)}f", *xs))
    layouts = [(1, 8, False, False), (2, 16, False, False), (2, 24, False, False),
               (1, 32, False, False), (2, 32, True, False), (1, 64, True, False),
               (6, 16, False, False), (2, 24, False, True), (4, 32, True, False),
               (3, 8, False, False)]
    for ch, bits, fl, ext in layouts:
        tag = f"{ch}ch {bits}-bit {'float' if fl else 'PCM'}{' ext' if ext else ''}"
        p = os.path.join(work, f"sw_{ch}_{bits}_{int(fl)}_{int(ext)}.wav")
        r = run([tool, "f322wav", src, p, str(ch), "44100", str(bits), "1" if fl else "0", "1" if ext else "0"])
        if r.returncode != 0:
            check(f"encode {tag}", False, r.stdout.decode() + r.stderr.decode())
            continue
        frames = len(xs) // ch
        want = [quant(x, bits, fl) for x in xs[:frames * ch]]
        data = open(p, "rb").read()
        is_ext = struct.unpack_from("<H", data, 20)[0] == 0xFFFE
        ok_hdr = (data[:4] == b"RIFF" and struct.unpack_from("<I", data, 4)[0] == len(data) - 8
                  and is_ext == (ext or ch > 2))
        ok = ok_hdr
        detail = ""
        if not fl:
            try:
                with wave.open(p, "rb") as w:
                    ok = ok and (w.getnchannels(), w.getsampwidth(), w.getframerate(), w.getnframes()) == \
                        (ch, bits // 8, 44100, frames)
            except Exception as e:  # noqa: BLE001
                ok = False
                detail = f"wave: {e}"
        if have_ffmpeg:
            got = ffmpeg_f32(p)
            ok = ok and got == want
            if got != want:
                detail += f" ffmpeg mismatch ({None if got is None else len(got)} vs {len(want)})"
        o = os.path.join(work, "back.f32")
        r2 = run([tool, "wav2f32", p, o])
        ok = ok and r2.returncode == 0 and read_f32(o) == want
        check(f"encode {tag} (read by {'wave + ' if not fl else ''}{'FFmpeg' if have_ffmpeg else 'std.audio'})", ok, detail)
    # 3. FFmpeg-written files (float, f64, u8, 24-bit, 6ch extensible, LIST chunk) decode identically.
    if have_ffmpeg:
        for codec, ach in (("pcm_s16le", 2), ("pcm_s24le", 2), ("pcm_s32le", 1), ("pcm_u8", 1),
                           ("pcm_f32le", 2), ("pcm_f64le", 1), ("pcm_s16le", 6), ("pcm_f32le", 6)):
            p = os.path.join(work, f"ff_{codec}_{ach}.wav")
            r = run(["ffmpeg", "-v", "error", "-y", "-f", "f32le", "-ar", "48000", "-ac", "1", "-i", src,
                     "-ac", str(ach), "-acodec", codec, p])
            o = os.path.join(work, "ff.f32")
            r2 = run([tool, "wav2f32", p, o])
            ok = r.returncode == 0 and r2.returncode == 0 and read_f32(o) == ffmpeg_f32(p)
            check(f"decode FFmpeg {codec} {ach}ch", ok, r2.stdout.decode() + r2.stderr.decode())
            c = os.path.join(work, "copy.wav")
            r3 = run([tool, "wavcopy", p, c])
            ok = r3.returncode == 0 and ffmpeg_f32(c) == ffmpeg_f32(p)
            check(f"re-encode FFmpeg {codec} {ach}ch is sample-exact", ok, r3.stdout.decode())


def riff(chunks, riff_size=None):
    body = b"WAVE" + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body) if riff_size is None else riff_size) + body


def chunk(cid, payload, size=None, pad=True):
    out = cid + struct.pack("<I", len(payload) if size is None else size) + payload
    if pad and len(payload) % 2:
        out += b"\0"
    return out


def fmt(tag=1, ch=2, rate=8000, bits=16, align=None, extra=b""):
    align = ch * bits // 8 if align is None else align
    return chunk(b"fmt ", struct.pack("<HHIIHH", tag, ch, rate, rate * align, align, bits) + extra)


GUID_TAIL = bytes([0, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0xAA, 0, 0x38, 0x9B, 0x71])


def ext_fmt(sub=1, ch=2, bits=16, valid=16, cb=22, tail=GUID_TAIL, trunc=0):
    extra = struct.pack("<HHIH", cb, valid, 3, sub) + tail
    c = fmt(0xFFFE, ch, 8000, bits, extra=extra)
    if trunc:
        payload = c[8:8 + 40 - trunc]
        c = chunk(b"fmt ", payload)
    return c


def test_malformed(work, tool):
    data = chunk(b"data", b"\1\0\2\0\3\0\4\0")
    good = riff([fmt(), data])
    cases = {
        "empty file": b"",
        "short header": b"RIFF\x04\0\0\0WAV",
        "not RIFF": b"RIFX" + good[4:],
        "not WAVE": good[:8] + b"AVI " + good[12:],
        "RIFF size past EOF": riff([fmt(), data], riff_size=len(good) - 8 + 10),
        "chunk size past RIFF end": riff([fmt(), chunk(b"data", b"\0" * 8, size=4000, pad=False)]),
        "huge chunk size (wrap)": riff([fmt(), chunk(b"data", b"\0" * 8, size=0xFFFFFFFF, pad=False)]),
        "missing fmt": riff([data]),
        "missing data": riff([fmt()]),
        "data before fmt": riff([data, fmt()]),
        "duplicate fmt": riff([fmt(), fmt(), data]),
        "duplicate data": riff([fmt(), data, data]),
        "fmt too short": riff([chunk(b"fmt ", b"\1\0\2\0"), data]),
        "bad block align": riff([fmt(align=3), data]),
        "12-bit PCM": riff([fmt(bits=12, align=4), data]),
        "16-bit float": riff([fmt(tag=3, bits=16), data]),
        "zero channels": riff([fmt(ch=0, align=0), data]),
        "zero rate": riff([fmt(rate=0), data]),
        "ADPCM tag": riff([fmt(tag=2), data]),
        "extensible fmt too short": riff([ext_fmt(trunc=4), data]),
        "extensible cbSize < 22": riff([ext_fmt(cb=10), data]),
        "extensible bad GUID": riff([ext_fmt(tail=b"\x01" * 14), data]),
        "extensible unknown subformat": riff([ext_fmt(sub=2), data]),
        "extensible valid bits > bits": riff([ext_fmt(valid=24), data]),
        "truncated chunk header": riff([fmt(), data, b"LIS"]),
        "2000 channels": riff([fmt(ch=2000), data]),
    }
    ok_all = True
    bad = []
    for name, blob in cases.items():
        p = os.path.join(work, "bad.wav")
        open(p, "wb").write(blob)
        r = run([tool, "wavinfo", p])
        out = r.stdout.decode()
        if r.returncode != 3 or not out.startswith("ERR wav:"):
            ok_all = False
            bad.append(f"{name}: rc={r.returncode} {out.strip()}")
    check(f"rejects {len(cases)} malformed WAV files with an error", ok_all, "\n".join(bad))
    # Valid edge cases that must be accepted.
    accepts = {
        "odd data chunk without pad as last chunk": (riff([fmt(ch=1, bits=8), chunk(b"data", b"\x80\x81\x82", pad=False)]), 3),
        "unknown chunks are skipped": (riff([chunk(b"JUNK", b"xyz"), fmt(), chunk(b"LIST", b"abcd"), data]), 2),
        "partial trailing frame is floored": (riff([fmt(), chunk(b"data", b"\1\0\2\0\3\0")]), 1),
        "extensible PCM": (riff([ext_fmt(), data]), 2),
        "trailing bytes after RIFF": (good + b"garbage", 2),
    }
    for name, (blob, frames) in accepts.items():
        p = os.path.join(work, "ok.wav")
        open(p, "wb").write(blob)
        out = run([tool, "wavinfo", p]).stdout.decode()
        check(f"accepts {name}", out.strip().endswith(f"frames={frames}"), out)
    # Mutation fuzz: no crashes, only clean accept/reject.
    rnd = random.Random(5)
    base = open(os.path.join(work, "sw_2_16_0_0.wav"), "rb").read()[:600] if os.path.exists(
        os.path.join(work, "sw_2_16_0_0.wav")) else good
    crashes = []
    for i in range(300):
        b = bytearray(base)
        for _ in range(rnd.randint(1, 6)):
            k = rnd.randrange(min(len(b), 80))
            b[k] = rnd.randrange(256)
        if rnd.random() < 0.3:
            b = b[:rnd.randrange(len(b))]
        p = os.path.join(work, "fz.wav")
        open(p, "wb").write(bytes(b))
        r = run([tool, "wavinfo", p])
        if r.returncode not in (0, 3):
            crashes.append((i, r.returncode))
    check("300 mutated WAV headers: no crash (accept or clean error only)", not crashes, crashes[:5])


# --------------------------------------------------------------------------
def test_ring(tool):
    out = run([tool, "ring"], timeout=120).stdout.decode().strip()
    check("ByteRing SPSC: 3 MB across threads through a 4 KiB ring, in order",
          out == "ring sent=3000000 bad=0 readable=0 cap=4096", out)


# --------------------------------------------------------------------------
def py_rt_errno(policy_prio):
    """errno of SCHED_FIFO|SCHED_RESET_ON_FORK at `policy_prio` in a child Python process (0 = granted)."""
    code = ("import os\n"
            "try:\n"
            f"    os.sched_setscheduler(0, os.SCHED_FIFO | os.SCHED_RESET_ON_FORK, os.sched_param({policy_prio}))\n"
            "    print(0)\n"
            "except OSError as e:\n"
            "    print(e.errno)\n")
    return int(run([sys.executable, "-c", code]).stdout.decode().strip())


def parse_rt(line):
    tag, *fields = line.split()
    kv = dict(f.split("=", 1) for f in fields)
    return tag, kv


def test_realtime(tool):
    """AudioStream.request_realtime / audio_request_realtime: best effort, never fatal, no hardware needed."""
    import resource
    r = run([tool, "rt", "80", "1"], timeout=60)
    lines = {l.split()[0]: l for l in r.stdout.decode().splitlines() if l.strip()}
    ok = r.returncode == 0 and {"main", "main-sched", "main-vmlck", "thread", "thread-sched", "off"} <= set(lines)
    check("rt request returns normally on main and spawned threads", ok, r.stdout.decode() + r.stderr.decode())
    if not ok:
        return
    ref = py_rt_errno(80)
    _, m = parse_rt(lines["main"])
    _, t = parse_rt(lines["thread"])
    _, ms = parse_rt(lines["main-sched"])
    _, ts = parse_rt(lines["thread-sched"])
    for name, st, sched in (("main", m, ms), ("thread", t, ts)):
        granted = st["granted"] == "true"
        want_policy = "1" if granted else "0"
        check(f"rt {name}: SCHED_FIFO outcome matches Python reference (errno {ref})",
              st["requested"] == "true" and st["priority"] == "80"
              and granted == (ref == 0) and int(st["sched_error"]) == ref
              and sched["policy"] == want_policy,
              f"{st} {sched}")
    locked = m["locked"] == "true"
    vmlck = int(lines["main-vmlck"].split()[1])
    check("rt lock_memory: locked <=> VmLck > 0 (else ENOMEM/EPERM/EAGAIN reported)",
          (locked and vmlck > 0 and m["lock_error"] == "0")
          or (not locked and vmlck == 0 and int(m["lock_error"]) in (1, 11, 12)),
          f"{m} VmLck={vmlck}")
    _, off = parse_rt(lines["off"])
    check("rt priority 0 / no lock: nothing requested", off == {
        "requested": "false", "priority": "0", "granted": "false", "sched_error": "0",
        "lock_requested": "false", "locked": "false", "lock_error": "0"}, str(off))

    r = run([tool, "rt", "150", "1"], timeout=60,
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_MEMLOCK, (0, resource.getrlimit(resource.RLIMIT_MEMLOCK)[1])))
    out = r.stdout.decode()
    _, m = parse_rt(out.splitlines()[0]) if out else ("", {})
    privileged = os.geteuid() == 0
    check("rt priority clamped to 99; RLIMIT_MEMLOCK=0 -> lock fails with EPERM, not fatal",
          r.returncode == 0 and m.get("priority") == "99"
          and (privileged or (m.get("locked") == "false" and m.get("lock_error") == "1")), out)


def test_tone(work):
    exe = os.path.join(work, "tone")
    r = run([SWEAT, "build", TONE, "-o", exe])
    if r.returncode != 0:
        check("build examples/tone", False, r.stdout.decode() + r.stderr.decode())
        return
    ok, why = assert_zero_libc_pie(exe)
    check("examples/tone is a zero-libc static PIE", ok, why)
    out = os.path.join(work, "tone.wav")
    r = run([exe, "--out", out, "--freq", "440", "--seconds", "0.5"])
    if r.returncode != 0 or not os.path.exists(out):
        check("tone --out writes a WAV", False, r.stdout.decode() + r.stderr.decode())
        return
    with wave.open(out, "rb") as w:
        params = (w.getnchannels(), w.getsampwidth(), w.getframerate(), w.getnframes())
        frames = w.readframes(w.getnframes())
    ss = struct.unpack(f"<{len(frames) // 2}h", frames)
    peak = max(abs(s) for s in ss)
    # zero crossings of a 440 Hz sine over 0.5 s ~= 440
    zc = sum(1 for a, b in zip(ss, ss[1:]) if (a < 0) != (b < 0))
    check("tone --out: 48 kHz s16 mono, 0.5 s, low default amplitude, 440 Hz",
          params == (1, 2, 48000, 24000) and 0 < peak <= int(0.1 * 32768) + 1 and 430 <= zc <= 450,
          f"{params} peak={peak} zc={zc}")


def test_aarch64(work):
    for name, src in (("tool", TOOL_SRC), ("tone", TONE)):
        exe = os.path.join(work, f"{name}-a64")
        r = run([SWEAT, "build", src, "--target", "aarch64-linux", "-o", exe])
        ok = r.returncode == 0
        machine = None
        if ok:
            _, machine, _, _ = parse_elf64(exe)
            zl, _ = assert_zero_libc_pie(exe)
            ok = machine == 183 and zl
        check(f"AArch64 cross-compile of {name} (EM_AARCH64, zero-libc)", ok,
              r.stdout.decode() + r.stderr.decode())
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if ok and name == "tool" and qemu:
            q = run([qemu, exe, "rt", "80", "1"], timeout=120)
            first = q.stdout.decode().splitlines()[:1]
            _, st = parse_rt(first[0]) if first else ("", {})
            ref = py_rt_errno(80)
            check("AArch64 (qemu) rt request: best effort, SCHED_FIFO errno matches reference",
                  q.returncode == 0 and st.get("sched_error") == str(ref)
                  and st.get("lock_error") in ("0", "1", "11", "12"), q.stdout.decode() + q.stderr.decode())


def test_hw(tool):
    if os.environ.get("SWEAT_AUDIO_HW") != "1":
        print("  [SKIP] real-device test (set SWEAT_AUDIO_HW=1; plays digital silence only)")
        return
    r = run([tool, "hw"], timeout=60)
    out = r.stdout.decode()
    print("      " + out.strip().replace("\n", "\n      "))
    lines = out.splitlines()
    opened = any(l.startswith("playback-silence") for l in lines)
    busy = any(l.startswith("playback-open-error 16 ") for l in lines)
    nodev = not any(l.startswith("device ") for l in lines)
    ok = r.returncode == 0 and (opened or busy or nodev)
    if opened:
        ok = ok and any(l.startswith("stream-silence") and "error=0" in l for l in lines)
        # the best-effort real-time request ran on the audio thread and did not stop the stream
        ok = ok and any(l.startswith("stream-rt requested=true priority=80 ") for l in lines)
    check("real device: silence written (or EBUSY / no device reported cleanly)", ok, r.stderr.decode())


def main():
    if not os.path.exists(SWEAT):
        print(f"compiler not found: {SWEAT}", file=sys.stderr)
        return 1
    os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
    work = tempfile.mkdtemp(prefix="test_std_audio.", dir=os.path.join(ROOT, "build"))
    try:
        tool = os.path.join(work, "audio_tool")
        r = run([SWEAT, "build", TOOL_SRC, "-o", tool])
        check("std.audio test driver builds", r.returncode == 0, r.stdout.decode() + r.stderr.decode())
        if r.returncode != 0:
            return 1
        ok, why = assert_zero_libc_pie(tool)
        check("driver is a zero-libc static PIE", ok, why)
        test_abi(work, tool)
        test_proc(work, tool)
        test_conversions(work, tool)
        test_wav(work, tool)
        test_malformed(work, tool)
        test_ring(tool)
        test_realtime(tool)
        test_tone(work)
        test_aarch64(work)
        test_hw(tool)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"std.audio: {'FAIL' if FAILED else 'PASS'} ({FAILED} failures)")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
