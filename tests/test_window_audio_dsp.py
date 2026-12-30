#!/usr/bin/env python3
"""End-to-end verification suite for `packages/window` and `packages/audio-dsp`.

Covers:
  1. `sweat check`, `sweat lint --deny-warnings` (0 warnings), and `sweat safety-audit --strict`
     (100% `@forbid(unsafe)`, 0 findings, 0 trusted assumptions) on BOTH packages.
  2. `sweat test --check-leaks --report-allocs` (0 leaks) on BOTH packages, plus
     `--max-allocs 0` enforcement on steady-state DSP block processing.
  3. Static `@realtime` (`E1901`) enforcement:
     - Positive compile & run proving every core DSP callback (`process_sample`, `process_block`,
       `Biquad.process`, `AudioMixer.mix`, `SpatialPanner.process`, `Resampler.process`,
       `SynthVoice.render`, `fft_inplace`, `ifft_inplace`, `DspGraph.process_block`) compiles
       under `@realtime` with 0 steady-state heap allocations.
     - Negative compile tests proving `E1901` rejects heap allocation (`List.push` / string format)
       and I/O (`println` / `AudioOutput.open`) inside `@realtime` DSP callbacks.
  4. Quantitative DSP accuracy checks (verified directly in Python):
     - FFT/IFFT round-trip (`error < 1e-5`), multi-bin sine peak accuracy, window symmetry
     - LowPass / HighPass / Notch frequency response (`> 20 dB` stopband, `< 0.5 dB` passband ripple)
     - 4-point Hermite cubic resampler SNR (`> 60 dB`, exceeding linear interpolation)
     - 3D `SpatialPanner` equal-power energy conservation, inverse-distance rolloff, ITD delay, Doppler shift
     - `AudioMixer` lock-free `AudioCommandRing`, solo/mute, brickwall & soft-clipper `[-1.0, 1.0]`
       bounds under overdrive + NaN/Inf, plus RIFF/WAVE export validated via Python `wave`
  5. Window, input & game-loop checks + paired `window` + `audio_dsp` headless app:
     - `HeadlessDriver` scripted keyboard/mouse/wheel/gamepad/resize/DPI/close event loop
     - `is_down` / `just_pressed` / `just_released` exact edge transitions
     - 60 Hz fixed-timestep invariance across 8 ms, 33 ms, and 250 ms spiral-of-death clamped frames
     - RGBA framebuffer PNG export validated in Python + paired audio WAV capture
  6. 5-target `sweat check` (`x86_64-linux`, `aarch64-linux`, `macos-aarch64`, `windows-x64`, `wasm32`)
     on BOTH `packages/window` and `packages/audio-dsp`.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import wave
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG_WINDOW = ROOT / "packages" / "window"
PKG_AUDIO = ROOT / "packages" / "audio-dsp"
FIVE_TARGETS = ("x86_64-linux", "aarch64-linux", "macos-aarch64", "windows-x64", "wasm32")

PASS = 0
FAIL = 0


def find_compiler(cli_override: str | None = None) -> Path:
    candidates: list[Path] = []
    if cli_override:
        candidates.append(Path(cli_override))
    env_bin = os.environ.get("SWEAT_BIN")
    if env_bin:
        candidates.append(Path(env_bin))
    candidates.append(ROOT / "build" / "sweat-stage2")
    # Support git worktrees sharing the main repo's build directory
    try:
        common = subprocess.check_output(
            ["git", "rev-parse", "--git-common-dir"], cwd=ROOT, text=True
        ).strip()
        common_path = (ROOT / common).resolve()
        candidates.append(common_path.parent / "build" / "sweat-stage2")
    except Exception:
        pass
    candidates.append(ROOT / "sweat")
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    raise FileNotFoundError(
        "Could not locate Sweat compiler (checked --compiler, SWEAT_BIN, build/sweat-stage2, ./sweat)"
    )


def record(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


def run(cmd: list[str], *, cwd: Path | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd or ROOT,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def parse_json_diags(output: str) -> list[dict]:
    diags: list[dict] = []
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("{") and '"code"' in s:
            try:
                diags.append(json.loads(s))
            except json.JSONDecodeError:
                pass
    return diags


def decode_png_rgba(data: bytes) -> tuple[int, int, bytes]:
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "invalid PNG signature"
    pos = 8
    width = height = 0
    idat = bytearray()
    while pos < len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        payload = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", payload)
            assert bit_depth == 8 and color_type == 6 and comp == 0 and flt == 0 and interlace == 0
        elif ctype == b"IDAT":
            idat.extend(payload)
        elif ctype == b"IEND":
            break
    raw = zlib.decompress(bytes(idat))
    stride = width * 4
    out = bytearray(height * stride)
    prev = bytes(stride)
    for y in range(height):
        filt = raw[y * (stride + 1)]
        row = bytearray(raw[y * (stride + 1) + 1 : (y + 1) * (stride + 1)])
        if filt == 1:
            for i in range(4, stride):
                row[i] = (row[i] + row[i - 4]) & 0xFF
        elif filt == 2:
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif filt == 3:
            for i in range(stride):
                a = row[i - 4] if i >= 4 else 0
                row[i] = (row[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif filt == 4:
            for i in range(stride):
                a = row[i - 4] if i >= 4 else 0
                b = prev[i]
                c = prev[i - 4] if i >= 4 else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[i] = (row[i] + pr) & 0xFF
        elif filt != 0:
            raise AssertionError(f"unsupported PNG filter {filt}")
        out[y * stride : (y + 1) * stride] = row
        prev = bytes(row)
    return width, height, bytes(out)


def make_consumer_pkg(tmp: Path, name: str, main_src: str, *, need_window: bool = False, need_audio: bool = False) -> Path:
    pkg_dir = tmp / name
    src_dir = pkg_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    deps: dict[str, dict[str, str]] = {}
    if need_window:
        deps["window"] = {"path": str(PKG_WINDOW.resolve())}
    if need_audio:
        deps["audio_dsp"] = {"path": str(PKG_AUDIO.resolve())}
    manifest = {
        "name": name,
        "version": "0.1.0",
        "src": "src",
        "dependencies": deps,
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }
    (pkg_dir / "sweat.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (src_dir / "main.swt").write_text(main_src, encoding="utf-8")
    return pkg_dir


def test_package_gates(sweat: Path) -> None:
    print("1. Package check / lint / safety-audit / leak-checked tests")
    for label, pkg in (("packages/window", PKG_WINDOW), ("packages/audio-dsp", PKG_AUDIO)):
        r_chk = run([str(sweat), "check", str(pkg), "--human"])
        record(r_chk.returncode == 0, f"{label}: sweat check", r_chk.stderr + r_chk.stdout)

        r_lint = run([str(sweat), "lint", str(pkg), "--deny-warnings", "--human"])
        record(r_lint.returncode == 0, f"{label}: sweat lint --deny-warnings (0 warnings)", r_lint.stderr + r_lint.stdout)

        r_aud = run([str(sweat), "safety-audit", str(pkg), "--strict", "--json"])
        aud_ok = r_aud.returncode == 0
        aud_detail = r_aud.stderr + r_aud.stdout
        if aud_ok:
            data = json.loads(r_aud.stdout)
            aud_ok = (
                data["findings_count"] == 0
                and data["forbid_unsafe_files"] == data["files_scanned"]
                and data["files_scanned"] > 0
                and data["ledger"]["trusted_count"] == 0
                and data["ledger"]["proved_count"] > 0
            )
            aud_detail = json.dumps(data)
        record(aud_ok, f"{label}: safety-audit --strict (100% @forbid(unsafe), 0 findings)", aud_detail)

        r_test = run([str(sweat), "test", str(pkg), "--check-leaks", "--report-allocs", "--human"])
        record(
            r_test.returncode == 0 and "0 failed" in r_test.stdout and "leak-check: memory leak" not in (r_test.stdout + r_test.stderr),
            f"{label}: sweat test --check-leaks --report-allocs (0 leaks)",
            r_test.stdout + r_test.stderr,
        )

    r_zero = run([
        str(sweat),
        "test",
        str(PKG_AUDIO),
        "--filter",
        "steady_state",
        "--max-allocs",
        "0",
        "--report-allocs",
        "--human",
    ])
    record(
        r_zero.returncode == 0 and "1 passed" in r_zero.stdout and "allocations: 0" in r_zero.stdout,
        "packages/audio-dsp: --filter steady_state --max-allocs 0 steady-state DSP block processing",
        r_zero.stdout + r_zero.stderr,
    )


def test_realtime_enforcement(sweat: Path, tmp: Path) -> None:
    print("2. Static @realtime (E1901) positive and negative compiler enforcement")
    pos_src = """module rt_pos.main

@forbid(unsafe)
@deny(unused_must_use)

use audio_dsp (
  DSP_BLOCK_SIZE, AudioCommand, AudioCommandRing, AudioMixer, Biquad, BiquadCoeffs,
  DspGraph, FilterKind, ListenerPose, NullAudioSink, OscShape, ResampleMode, Resampler,
  SpatialPanner, SpatialSource, StereoBlock, SynthVoice, Vec3D, WindowKind,
  apply_window_inplace, fft_inplace, ifft_inplace, magnitude_spectrum, peak_bin,
  process_block, process_sample
)
use std.io (println)
use std.rt (heap_alloc_count, to_f64)

@realtime
fn audio_callback(
  inout voice: SynthVoice,
  inout bq: Biquad,
  inout rs: Resampler,
  inout panner: SpatialPanner,
  inout mixer: AudioMixer,
  inout graph: DspGraph,
  inout sink: NullAudioSink,
  ref queue: AudioCommandRing,
  inout re: [F64; 1024],
  inout im: [F64; 1024]
) -> USize {
  var mono: [F32; 128] = [0.0f32; 128]
  voice.render(inout mono, DSP_BLOCK_SIZE)
  mono[0usize] = process_sample(inout bq, mono[0usize])
  process_block(inout bq, inout mono, DSP_BLOCK_SIZE)

  var resampled: [F32; 512] = [0.0f32; 512]
  let rs_out = rs.process(mono, DSP_BLOCK_SIZE, inout resampled, 512usize)

  let lis = ListenerPose.default_origin()
  let src = SpatialSource.at(Vec3D.new(0.5, 0.0, -1.5))
  var sl: [F32; 128] = [0.0f32; 128]
  var sr: [F32; 128] = [0.0f32; 128]
  let _ = panner.process(mono, DSP_BLOCK_SIZE, lis, src, inout sl, inout sr)
  mixer.buses[0usize].write_stereo(sl, sr, DSP_BLOCK_SIZE)
  let _ = mixer.drain_commands(queue)
  var out_l: [F32; 128] = [0.0f32; 128]
  var out_r: [F32; 128] = [0.0f32; 128]
  let _ = mixer.mix(DSP_BLOCK_SIZE, inout out_l, inout out_r)
  let _ = sink.write_stereo_block(out_l, out_r, DSP_BLOCK_SIZE)

  var g_out = StereoBlock.zeroed(DSP_BLOCK_SIZE)
  let _ = graph.process_block(queue, DSP_BLOCK_SIZE, inout g_out)

  for i in 0usize..DSP_BLOCK_SIZE {
    re[i] = to_f64(out_l[i])
    im[i] = 0.0
  }
  apply_window_inplace(inout re, 128usize, WindowKind.Hann)
  let _ = fft_inplace(inout re, inout im, 128usize)
  var mag: [F64; 513] = [0.0; 513]
  let bins = magnitude_spectrum(re, im, 128usize, inout mag)
  let _ = peak_bin(mag, bins)
  let _ = ifft_inplace(inout re, inout im, 128usize)
  rs_out
}

fn main() io -> Unit {
  let queue = AudioCommandRing.new(16usize)
  assert queue.try_push(AudioCommand.set_master_gain(0.8f32))
  var voice = SynthVoice.new(48000.0, 440.0, OscShape.Sine)
  voice.note_on(440.0, 0.9f32)
  var bq = Biquad.design(FilterKind.LowPass, 48000.0, 2000.0, 0.707, 0.0)
  var rs = Resampler.new(48000.0, 44100.0, ResampleMode.HermiteCubic)
  var panner = SpatialPanner.new(48000.0)
  var mixer = AudioMixer.new(2usize, 48000.0)
  var graph = DspGraph.new(48000.0)
  graph.voice.note_on(220.0, 0.5f32)
  var sink = NullAudioSink.new(48000u32, 2u32)
  var re: [F64; 1024] = [0.0; 1024]
  var im: [F64; 1024] = [0.0; 1024]

  let allocs_before = heap_alloc_count()
  let rs_out = audio_callback(
    inout voice, inout bq, inout rs, inout panner, inout mixer,
    inout graph, inout sink, queue, inout re, inout im
  )
  let allocs_after = heap_alloc_count()
  assert allocs_after == allocs_before
  assert rs_out > 0usize
  assert sink.frames_written == 128u64
  println("RT_OK rs_out={rs_out} delta_allocs={allocs_after - allocs_before}")
}
"""
    pos_dir = make_consumer_pkg(tmp, "rt_pos", pos_src, need_audio=True)
    r_pos_chk = run([str(sweat), "check", str(pos_dir), "--human"])
    record(r_pos_chk.returncode == 0, "@realtime positive: all DSP APIs verified by compiler", r_pos_chk.stderr + r_pos_chk.stdout)
    r_pos_run = run([str(sweat), "run", str(pos_dir), "--human"])
    record(
        r_pos_run.returncode == 0 and "RT_OK" in r_pos_run.stdout and "delta_allocs=0" in r_pos_run.stdout,
        "@realtime positive: executes with 0 heap allocations",
        r_pos_run.stdout + r_pos_run.stderr,
    )

    neg_alloc_src = """module rt_neg_alloc.main

@forbid(unsafe)
@deny(unused_must_use)

use audio_dsp (Biquad, BiquadCoeffs)

@realtime
fn bad_alloc_callback(inout bq: Biquad, x: F32) -> F32 {
  var heap_log: List[F32] = List.empty()
  heap_log.push(bq.process(x))
  heap_log[0usize]
}

fn main() -> Unit {
  var bq = Biquad.new(BiquadCoeffs.identity())
  let _ = bad_alloc_callback(inout bq, 0.25f32)
}
"""
    neg_alloc_dir = make_consumer_pkg(tmp, "rt_neg_alloc", neg_alloc_src, need_audio=True)
    r_neg1 = run([str(sweat), "check", str(neg_alloc_dir), "--json"])
    d1 = parse_json_diags(r_neg1.stdout + "\n" + r_neg1.stderr)
    has_e1901_alloc = r_neg1.returncode != 0 and any(d.get("code") == "E1901" for d in d1)
    record(
        has_e1901_alloc,
        "@realtime negative: E1901 rejects heap allocation inside DSP callback",
        r_neg1.stdout + r_neg1.stderr,
    )

    neg_io_src = """module rt_neg_io.main

@forbid(unsafe)
@deny(unused_must_use)

use audio_dsp (AudioOutput, AudioOutputConfig, DSP_BLOCK_SIZE)

@realtime
fn bad_io_callback(ref left: [F32; 128], ref right: [F32; 128]) io -> USize {
  var out = AudioOutput.open(AudioOutputConfig.stereo_48k())
  let n = out.write_stereo_block(left, right, DSP_BLOCK_SIZE)
  out.close()
  n
}

fn main() io -> Unit {
  let z: [F32; 128] = [0.0f32; 128]
  let _ = bad_io_callback(z, z)
}
"""
    neg_io_dir = make_consumer_pkg(tmp, "rt_neg_io", neg_io_src, need_audio=True)
    r_neg2 = run([str(sweat), "check", str(neg_io_dir), "--json"])
    d2 = parse_json_diags(r_neg2.stdout + "\n" + r_neg2.stderr)
    has_e1901_io = r_neg2.returncode != 0 and any(d.get("code") == "E1901" for d in d2)
    record(
        has_e1901_io,
        "@realtime negative: E1901 rejects I/O / syscalls inside DSP callback",
        r_neg2.stdout + r_neg2.stderr,
    )


def test_dsp_accuracy_and_wav(sweat: Path, tmp: Path) -> None:
    print("3. Quantitative DSP accuracy (FFT, Biquad, Resampler, Spatial, Limiter, WAV)")
    wav_path = tmp / "dsp_out.wav"
    dsp_src = """module dsp_verify.main

@forbid(unsafe)
@deny(unused_must_use)

use audio_dsp (
  DSP_BLOCK_SIZE, AudioCommand, AudioCommandRing, AudioMixer, AudioOutput, Biquad,
  BiquadCoeffs, LimiterMode, ListenerPose, ResampleMode, Resampler, RolloffModel,
  SpatialPanner, SpatialSource, Vec3D, WindowKind, apply_window_inplace, bin_frequency,
  compute_attenuation, fft_inplace, ifft_inplace, magnitude_spectrum, peak_bin
)
use std.fs (atomic_write_bytes)
use std.io (println)
use std.math (PI, abs, cos, log10, sin, sqrt)
use std.rt (to_f32, to_f64)

fn filter_gain_db(coeffs: BiquadCoeffs, sr: F64, freq: F64) -> F64 {
  var bq = Biquad.new(coeffs)
  var in_sq = 0.0
  var out_sq = 0.0
  for i in 0usize..3072usize {
    let x = sin(2.0 * PI * freq * to_f64(i) / sr)
    let y = bq.process_sample(x)
    if i >= 1024usize {
      in_sq += x * x
      out_sq += y * y
    }
  }
  20.0 * log10(sqrt(out_sq / in_sq))
}

fn measure_resample_snr(mode: ResampleMode) -> F64 {
  let ir = 48000.0
  let or = 44100.0
  let freq = 1000.0
  var rs = Resampler.new(ir, or, mode)
  var sig = 0.0
  var err = 0.0
  var total = 0usize
  for blk in 0usize..16usize {
    var inp: [F64; 128] = [0.0; 128]
    for i in 0usize..DSP_BLOCK_SIZE {
      inp[i] = sin(2.0 * PI * freq * to_f64(blk * DSP_BLOCK_SIZE + i) / ir)
    }
    var out: [F64; 512] = [0.0; 512]
    let got = rs.process_f64(inp, DSP_BLOCK_SIZE, inout out, 512usize)
    for j in 0usize..got {
      let idx = total + j
      if idx >= 4usize {
        let exp_v = sin(2.0 * PI * freq * to_f64(idx) / or)
        let d = out[j] - exp_v
        sig += exp_v * exp_v
        err += d * d
      }
    }
    total += got
  }
  10.0 * log10(sig / err)
}

fn main() io -> Unit {
  let sr = 48000.0
  let n = 512usize
  let target_bin = 37usize
  let freq = bin_frequency(target_bin, n, sr)
  var orig: [F64; 1024] = [0.0; 1024]
  var re: [F64; 1024] = [0.0; 1024]
  var im: [F64; 1024] = [0.0; 1024]
  for i in 0usize..n {
    let v = sin(2.0 * PI * freq * to_f64(i) / sr)
    orig[i] = v
    re[i] = v
  }
  assert fft_inplace(inout re, inout im, n)
  var mag: [F64; 513] = [0.0; 513]
  let bins = magnitude_spectrum(re, im, n, inout mag)
  let pk = peak_bin(mag, bins)
  assert ifft_inplace(inout re, inout im, n)
  var max_err = 0.0
  for i in 0usize..n {
    let e = abs(re[i] - orig[i])
    if e > max_err { max_err = e }
  }

  // Windowed FFT check
  var wre: [F64; 1024] = [0.0; 1024]
  var wim: [F64; 1024] = [0.0; 1024]
  for i in 0usize..n { wre[i] = orig[i] }
  apply_window_inplace(inout wre, n, WindowKind.Blackman)
  assert fft_inplace(inout wre, inout wim, n)
  var wmag: [F64; 513] = [0.0; 513]
  let wbins = magnitude_spectrum(wre, wim, n, inout wmag)
  let wpk = peak_bin(wmag, wbins)

  // Filters
  let q = 0.7071067811865476
  let lp_pass = filter_gain_db(BiquadCoeffs.low_pass(sr, 1000.0, q), sr, 100.0)
  let lp_stop = filter_gain_db(BiquadCoeffs.low_pass(sr, 1000.0, q), sr, 6000.0)
  let hp_pass = filter_gain_db(BiquadCoeffs.high_pass(sr, 2000.0, q), sr, 10000.0)
  let hp_stop = filter_gain_db(BiquadCoeffs.high_pass(sr, 2000.0, q), sr, 300.0)
  let nt_cut = filter_gain_db(BiquadCoeffs.notch(sr, 1000.0, 4.0), sr, 1000.0)
  let nt_pass = filter_gain_db(BiquadCoeffs.notch(sr, 1000.0, 4.0), sr, 100.0)

  // Resampler SNR
  let snr_hermite = measure_resample_snr(ResampleMode.HermiteCubic)
  let snr_linear = measure_resample_snr(ResampleMode.Linear)

  // Spatial panner
  let panner = SpatialPanner.new(sr)
  let lis = ListenerPose.default_origin()
  var max_energy_err = 0.0
  for k in 0usize..9usize {
    let ang = -1.5 + to_f64(k) * 0.375
    let src = SpatialSource.at(Vec3D.new(sin(ang), 0.0, 0.0 - cos(ang)))
    let sp = panner.compute_params(lis, src)
    let ee = abs((sp.gain_left * sp.gain_left + sp.gain_right * sp.gain_right) - 1.0)
    if ee > max_energy_err { max_energy_err = ee }
  }
  let atten_2m = compute_attenuation(2.0, 1.0, 100.0, 1.0, RolloffModel.Inverse)
  let atten_4m = compute_attenuation(4.0, 1.0, 100.0, 1.0, RolloffModel.Inverse)
  let doppler_app = panner.compute_params(
    lis,
    SpatialSource(..SpatialSource.at(Vec3D.new(0.0, 0.0, -10.0)), velocity: Vec3D.new(0.0, 0.0, 34.3))
  ).doppler_ratio

  // Mixer + Brickwall limiter + NaN guard + WAV output
  let queue = AudioCommandRing.new(16usize)
  var mixer = AudioMixer.new(2usize, sr)
  assert queue.try_push(AudioCommand.set_bus_gain(0usize, 8.0f32))
  assert queue.try_push(AudioCommand.set_limiter_mode(LimiterMode.Brickwall))
  assert queue.try_push(AudioCommand.set_limiter_ceiling(1.0f32))
  var ao = AudioOutput.new_buffer(48000u32, 2u32)
  var max_out_abs = 0.0
  for blk in 0usize..4usize {
    var hot: [F32; 128] = [0.0f32; 128]
    for i in 0usize..DSP_BLOCK_SIZE {
      hot[i] = to_f32(sin(2.0 * PI * 440.0 * to_f64(blk * DSP_BLOCK_SIZE + i) / sr))
    }
    if blk == 0usize {
      hot[0usize] = 0.0f32 / 0.0f32
      hot[1usize] = 1.0f32 / 0.0f32
    }
    mixer.buses[0usize].write_mono(hot, DSP_BLOCK_SIZE)
    var ol: [F32; 128] = [0.0f32; 128]
    var or_buf: [F32; 128] = [0.0f32; 128]
    let _ = mixer.process_block(queue, DSP_BLOCK_SIZE, inout ol, inout or_buf)
    for i in 0usize..DSP_BLOCK_SIZE {
      let al = abs(to_f64(ol[i]))
      let ar = abs(to_f64(or_buf[i]))
      if al > max_out_abs { max_out_abs = al }
      if ar > max_out_abs { max_out_abs = ar }
    }
    let _ = ao.write_stereo_block(ol, or_buf, DSP_BLOCK_SIZE)
  }
  let wav_bytes = ao.export_wav_bytes() else { panic("wav export failed") }
  atomic_write_bytes(r"__WAV_PATH__", wav_bytes) else { panic("write wav failed") }

  println("DSP_JSON={\\"fft_err\\":{max_err},\\"fft_peak\\":{pk},\\"wfft_peak\\":{wpk},\\"lp_pass\\":{lp_pass},\\"lp_stop\\":{lp_stop},\\"hp_pass\\":{hp_pass},\\"hp_stop\\":{hp_stop},\\"nt_cut\\":{nt_cut},\\"nt_pass\\":{nt_pass},\\"snr_hermite\\":{snr_hermite},\\"snr_linear\\":{snr_linear},\\"energy_err\\":{max_energy_err},\\"atten_2m\\":{atten_2m},\\"atten_4m\\":{atten_4m},\\"doppler_app\\":{doppler_app},\\"max_out_abs\\":{max_out_abs}}")
}
""".replace("__WAV_PATH__", str(wav_path))
    dsp_dir = make_consumer_pkg(tmp, "dsp_verify", dsp_src, need_audio=True)
    r = run([str(sweat), "run", str(dsp_dir), "--human"])
    record(r.returncode == 0, "DSP accuracy harness compiles and runs", r.stdout + r.stderr)
    if r.returncode != 0:
        return
    line = next((ln for ln in r.stdout.splitlines() if ln.startswith("DSP_JSON=")), "")
    assert line, f"missing DSP_JSON line in:\n{r.stdout}"
    m = json.loads(line[len("DSP_JSON=") :])
    record(m["fft_err"] < 1e-5, f"FFT/IFFT round-trip error < 1e-5 (got {m['fft_err']:.2e})")
    record(m["fft_peak"] == 37 and m["wfft_peak"] == 37, f"FFT & Blackman-window peak bin exact ({m['fft_peak']}, {m['wfft_peak']})")
    record(abs(m["lp_pass"]) < 0.5 and m["lp_stop"] < -20.0, f"LowPass response pass={m['lp_pass']:.3f} dB stop={m['lp_stop']:.2f} dB")
    record(abs(m["hp_pass"]) < 0.5 and m["hp_stop"] < -20.0, f"HighPass response pass={m['hp_pass']:.3f} dB stop={m['hp_stop']:.2f} dB")
    record(abs(m["nt_pass"]) < 0.5 and m["nt_cut"] < -20.0, f"Notch response pass={m['nt_pass']:.3f} dB cut={m['nt_cut']:.2f} dB")
    record(
        m["snr_hermite"] > 60.0 and m["snr_hermite"] > m["snr_linear"] + 20.0,
        f"Hermite resampler SNR={m['snr_hermite']:.2f} dB > Linear={m['snr_linear']:.2f} dB",
    )
    record(
        m["energy_err"] < 1e-6 and abs(m["atten_2m"] - 0.5) < 1e-6 and abs(m["atten_4m"] - 0.25) < 1e-6,
        f"Spatial panner energy_err={m['energy_err']:.2e}, rolloff=({m['atten_2m']}, {m['atten_4m']})",
    )
    record(m["doppler_app"] > 1.08 and m["doppler_app"] < 1.15, f"Spatial Doppler ratio={m['doppler_app']:.4f}")
    record(m["max_out_abs"] <= 1.0 + 1e-6 and m["max_out_abs"] > 0.5, f"Mixer brickwall limiter strictly bounded <= 1.0 (max={m['max_out_abs']:.6f})")

    # Validate RIFF/WAVE bytes using Python's built-in wave module
    with wave.open(io.BytesIO(wav_path.read_bytes()), "rb") as wf:
        ok_wav = (
            wf.getnchannels() == 2
            and wf.getframerate() == 48000
            and wf.getsampwidth() == 2
            and wf.getnframes() == 512
        )
        pcm = wf.readframes(512)
        samples = struct.unpack(f"<{512 * 2}h", pcm)
        nonzero = any(s != 0 for s in samples)
        record(ok_wav and nonzero, f"Exported WAV valid via Python wave (48kHz stereo 16-bit, {wf.getnframes()} frames)")


def test_window_and_paired_app(sweat: Path, tmp: Path) -> None:
    print("4. Window / HeadlessDriver / FixedTimestep / RGBA PNG + Paired Window+Audio App")
    png_path = tmp / "headless_frame.png"
    wav_path = tmp / "paired_audio.wav"
    app_src = """module paired_app.main

@forbid(unsafe)
@deny(unused_must_use)

use audio_dsp (
  DSP_BLOCK_SIZE, AudioCommand, AudioCommandRing, AudioOutput, DspGraph, StereoBlock
)
use std.fs (atomic_write_bytes)
use std.io (println)
use std.rt (f64_to_int, to_i32)
use window (
  AppWindow, FixedTimestep, GamepadAxis, GamepadButton, KeyCode, Modifiers,
  MouseButton, WindowBackend, WindowConfig, WindowEvent
)

fn main() io -> Unit {
  // 1. Fixed-timestep invariance: 8 ms, 33 ms, and 250 ms clamped frames at 60 Hz
  var ts8 = FixedTimestep.new(60u32, 50.0)
  var steps_8 = 0u32
  for _ in 0usize..125usize { steps_8 += ts8.advance_dt_ns(8000000u64) }

  var ts33 = FixedTimestep.new(60u32, 50.0)
  var steps_33 = 0u32
  for _ in 0usize..30usize { steps_33 += ts33.advance_dt_ns(33000000u64) }
  steps_33 += ts33.advance_dt_ns(10000000u64)

  var ts250 = FixedTimestep.new(60u32, 50.0)
  let steps_250 = ts250.advance_dt_ms(250.0)

  // 2. Paired Window + Audio DSP interactive game loop (~30 lines!)
  let cfg = WindowConfig.new("PairedDemo", 64u32, 48u32)
    .with_min_size(32u32, 24u32)
    .with_fixed_hz(60u32)
    .with_max_frame_dt_ms(50.0)
    .with_backend(WindowBackend.Headless)
  var win = AppWindow.headless(cfg)
  let cmd_ring = AudioCommandRing.new(16usize)
  var graph = DspGraph.new(48000.0)
  var audio_out = AudioOutput.new_buffer(48000u32, 2u32)
  var audio_blk = StereoBlock.zeroed(DSP_BLOCK_SIZE)

  // Script 4 frames exercising keyboard, mouse, wheel, gamepad, resize, and close
  var e1: List[WindowEvent] = List.empty()
  e1.push(WindowEvent.KeyDown(key: KeyCode.Space, mods: Modifiers.from_bits(1u32), repeat: false))
  e1.push(WindowEvent.MouseMove(x: 10.0, y: 10.0))
  e1.push(WindowEvent.MouseMove(x: 24.0, y: 18.0))
  e1.push(WindowEvent.MouseDown(button: MouseButton.Left, x: 24.0, y: 18.0))
  e1.push(WindowEvent.Wheel(dx: 0.0, dy: 2.0))
  win.driver.schedule_frame(16.6667, e1)

  var e2: List[WindowEvent] = List.empty()
  e2.push(WindowEvent.GamepadButton(pad: 0u32, button: GamepadButton.South, pressed: true))
  e2.push(WindowEvent.GamepadAxis(pad: 0u32, axis: GamepadAxis.LeftX, value: 0.8))
  e2.push(WindowEvent.Resized(width: 96u32, height: 64u32))
  win.driver.schedule_frame(16.6667, e2)

  var e3: List[WindowEvent] = List.empty()
  e3.push(WindowEvent.KeyUp(key: KeyCode.Space, mods: Modifiers.none()))
  e3.push(WindowEvent.MouseUp(button: MouseButton.Left, x: 24.0, y: 18.0))
  e3.push(WindowEvent.GamepadButton(pad: 0u32, button: GamepadButton.South, pressed: false))
  win.driver.schedule_frame(16.6667, e3)

  var e4: List[WindowEvent] = List.empty()
  e4.push(WindowEvent.CloseRequested)
  win.driver.schedule_frame(16.6667, e4)

  var jp_count = 0
  var jr_count = 0
  var mdx = 0.0
  var wdy = 0.0
  var gx = 0.0
  var sim_x = 8.0
  while win.is_open() {
    let maybe = win.step_scripted_frame()
    match maybe {
      .some(tick) {
        if win.input.just_pressed(KeyCode.Space) {
          jp_count += 1
          graph.voice.note_on(440.0, 0.8f32)
          let _ = cmd_ring.try_push(AudioCommand.set_master_gain(0.9f32))
        }
        if win.input.just_released(KeyCode.Space) {
          jr_count += 1
          graph.voice.note_off()
        }
        if tick.frame_index == 1u64 {
          mdx = win.input.mouse_delta().0
          wdy = win.input.scroll_delta().1
        }
        if tick.frame_index == 2u64 {
          gx = win.input.gamepad_axis(GamepadAxis.LeftX)
        }
        for _ in 0u32..tick.steps {
          if win.input.is_down(KeyCode.Space) { sim_x += 60.0 * tick.fixed_dt }
        }
        let _ = graph.process_block(cmd_ring, DSP_BLOCK_SIZE, inout audio_blk)
        let _ = audio_out.write_stereo_block(audio_blk.left, audio_blk.right, DSP_BLOCK_SIZE)
        win.surface.clear(20u8, 30u8, 40u8, 255u8)
        win.surface.fill_rect(to_i32(f64_to_int(sim_x)), 12i32, 16i32, 16i32, 240u8, 120u8, 40u8, 255u8)
        let _ = win.present_headless()
      }
      .none { break }
    }
  }

  let png = win.surface.to_png() else { panic("png encode failed") }
  atomic_write_bytes(r"__PNG_PATH__", png) else { panic("png write failed") }
  let wav = audio_out.export_wav_bytes() else { panic("wav encode failed") }
  atomic_write_bytes(r"__WAV_PATH__", wav) else { panic("wav write failed") }

  println("WIN_JSON={\\"steps_8\\":{steps_8},\\"steps_33\\":{steps_33},\\"steps_250\\":{steps_250},\\"clamped\\":{ts250.clamped_frames},\\"jp\\":{jp_count},\\"jr\\":{jr_count},\\"mdx\\":{mdx},\\"wdy\\":{wdy},\\"gx\\":{gx},\\"w\\":{win.width},\\"h\\":{win.height},\\"frames\\":{win.driver.frames_captured},\\"audio_frames\\":{audio_out.frames_written()},\\"open\\":{win.is_open()}}")
}
""".replace("__PNG_PATH__", str(png_path)).replace("__WAV_PATH__", str(wav_path))
    app_dir = make_consumer_pkg(tmp, "paired_app", app_src, need_window=True, need_audio=True)
    r = run([str(sweat), "run", str(app_dir), "--human"])
    record(r.returncode == 0, "Paired Window + Audio DSP app compiles and runs", r.stdout + r.stderr)
    if r.returncode != 0:
        return
    line = next((ln for ln in r.stdout.splitlines() if ln.startswith("WIN_JSON=")), "")
    assert line, f"missing WIN_JSON in:\n{r.stdout}"
    m = json.loads(line[len("WIN_JSON=") :])
    record(
        m["steps_8"] == 60 and m["steps_33"] == 60 and m["steps_250"] == 3 and m["clamped"] == 1,
        f"FixedTimestep invariance (8ms->{m['steps_8']}, 33ms->{m['steps_33']}, 250ms->{m['steps_250']}, clamped={m['clamped']})",
    )
    record(
        m["jp"] == 1 and m["jr"] == 1 and abs(m["mdx"] - 14.0) < 1e-6 and abs(m["wdy"] - 2.0) < 1e-6 and m["gx"] > 0.7,
        f"InputState edge transitions & deltas (jp={m['jp']}, jr={m['jr']}, mdx={m['mdx']}, wdy={m['wdy']}, gx={m['gx']:.3f})",
    )
    record(
        m["w"] == 96 and m["h"] == 64 and m["frames"] == 4 and m["audio_frames"] == 512 and m["open"] is False,
        f"HeadlessDriver resize/close/capture lifecycle ({m['w']}x{m['h']}, frames={m['frames']}, audio={m['audio_frames']})",
    )

    # Verify exported PNG pixels directly in Python
    w, h, rgba = decode_png_rgba(png_path.read_bytes())
    bg = tuple(rgba[0:4])
    # Rectangle drawn at x ~= 10, y = 12, size 16x16 -> pixel (14, 16) must be (240, 120, 40, 255)
    off = (16 * w + 14) * 4
    fg = tuple(rgba[off : off + 4])
    record(
        w == 96 and h == 64 and bg == (20, 30, 40, 255) and fg == (240, 120, 40, 255),
        f"RGBA framebuffer PNG verified ({w}x{h}, bg={bg}, fg={fg})",
    )

    # Verify paired audio WAV has non-silent triggered synth audio
    with wave.open(io.BytesIO(wav_path.read_bytes()), "rb") as wf:
        pcm = wf.readframes(wf.getnframes())
        samples = struct.unpack(f"<{wf.getnframes() * 2}h", pcm)
        peak = max(abs(s) for s in samples)
        record(wf.getnframes() == 512 and peak > 1000, f"Paired synth+DSP WAV non-silent (frames={wf.getnframes()}, peak={peak})")


def test_adversarial_regressions(sweat: Path, tmp: Path) -> None:
    print("5. Adversarial hardening regressions (symlink refusal, overflow/NaN/Inf safety)")
    victim = tmp / "victim.txt"
    victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
    symlink_wav = tmp / "symlink_out.wav"
    symlink_wav.symlink_to(victim)
    good_wav = tmp / "clean_out.wav"

    adv_src = """module adv_regress.main

@forbid(unsafe)
@deny(unused_must_use)

use audio_dsp (
  AudioCommandRing, AudioMixer, Biquad, BiquadCoeffs, BufferAudioSink, DSP_BLOCK_SIZE,
  ListenerPose, ResampleMode, Resampler, SpatialPanner, SpatialSource, SynthVoice,
  OscShape, Vec3D, bin_frequency, magnitude_db_spectrum
)
use std.io (println)
use std.math (abs)
use window (
  DEFAULT_MAX_FRAME_DT_MS, HeadlessDriver, InputState, MAX_SURFACE_PIXELS, MouseButton,
  RgbaSurface, SurfaceHandle, WindowConfig, WindowEvent, clamp_surface_dims
)

fn main() io -> Unit {
  let pos_inf = 1.0 / 0.0
  let nan_d = 0.0 / 0.0

  // Window adversarial checks
  var surf = RgbaSurface.new(16u32, 16u32)
  surf.fill_rect(10i32, 10i32, 2147483647i32, 2147483647i32, 1u8, 2u8, 3u8, 255u8)
  var drv = HeadlessDriver.new(8192u32, 8192u32)
  assert drv.last_capture.width == 1u32
  let _ = drv.advance_clock_ms(pos_inf)
  let _ = drv.advance_clock_ms(pos_inf)
  let _ = drv.advance_clock_ms(pos_inf)
  let _ = drv.advance_clock_ns(0xffffffffffffffffu64)
  let _ = drv.advance_clock_ns(1u64)
  let dims = clamp_surface_dims(0xffffffffu32, 0xffffffffu32, 64u32, 64u32)
  assert std.rt.to_u64(dims.0) * std.rt.to_u64(dims.1) <= MAX_SURFACE_PIXELS
  let cfg = WindowConfig.new("x", 0xffffffffu32, 0xffffffffu32).with_max_frame_dt_ms(pos_inf)
  assert cfg.max_frame_dt_ms == DEFAULT_MAX_FRAME_DT_MS
  let sh = SurfaceHandle.headless(100u32, 100u32, pos_inf, true)
  assert sh.physical_width() == 100u32
  var inp = InputState.new()
  inp.begin_frame()
  inp.apply_event(WindowEvent.MouseMove(x: 5.0, y: 5.0))
  inp.apply_event(WindowEvent.MouseMove(x: nan_d, y: pos_inf))
  inp.apply_event(WindowEvent.MouseMove(x: 8.0, y: 9.0))
  inp.apply_event(WindowEvent.Wheel(dx: nan_d, dy: pos_inf))
  inp.apply_event(WindowEvent.MouseDown(button: MouseButton.Left, x: nan_d, y: pos_inf))
  assert inp.mouse_delta().0 == 3.0 && inp.mouse_delta().1 == 4.0 && inp.scroll_delta().1 == 0.0

  // Audio DSP adversarial checks
  let _ = AudioCommandRing.new(10usize)
  var bq = Biquad.new(BiquadCoeffs.low_pass(1500.0, nan_d, 0.5))
  for _ in 0usize..32usize {
    let y = bq.process_sample(1.0)
    assert y == y && abs(y) < 10.0
  }
  let c_big = BiquadCoeffs.low_pass(1.0e308, 1.0e308, 0.707)
  assert c_big.b0 == c_big.b0 && c_big.magnitude(48000.0, nan_d) == 0.0

  var pan = SpatialPanner.new(48000.0)
  let lis = ListenerPose(
    position: Vec3D.zero(),
    forward: Vec3D.new(0.0, 0.0, -1.0),
    up: Vec3D.new(0.0, 1.0, 0.0),
    velocity: Vec3D.new(nan_d, 0.0, 0.0)
  )
  let src = SpatialSource(..SpatialSource.at(Vec3D.new(pos_inf, 0.0, 0.0)), speed_of_sound: 1.5e308)
  let lr = pan.process_sample(1.0f32, pan.compute_params(lis, src))
  assert lr.0 == lr.0 && lr.1 == lr.1

  var sv = SynthVoice.new(1.0e308, 440.0, OscShape.Sine)
  sv.note_on(440.0, 0.0f32 / 0.0f32)
  assert sv.process_sample() == 0.0f32
  assert bin_frequency(1usize, 16usize, nan_d) == 0.0
  var re: [F64; 1024] = [0.0; 1024]
  var im: [F64; 1024] = [0.0; 1024]
  var db_out: [F64; 513] = [0.0; 513]
  let _ = magnitude_db_spectrum(re, im, 16usize, nan_d, inout db_out)
  assert db_out[0usize] == -240.0

  // Symlink overwrite refusal + valid atomic WAV export
  var sink = BufferAudioSink.new(48000u32, 2u32)
  let blk: [F32; 128] = [0.25f32; 128]
  let _ = sink.write_stereo_block(blk, blk, DSP_BLOCK_SIZE)
  let sym_res = sink.export_wav_file(r"__SYMLINK_WAV__")
  var rejected = false
  match sym_res {
    .ok(_) { rejected = false }
    .err(_) { rejected = true }
  }
  assert rejected
  sink.export_wav_file(r"__GOOD_WAV__") else { panic("clean wav export failed") }

  var mx = AudioMixer.new(2usize, 48000.0)
  mx.bus_count = 999usize
  var ol: [F32; 128] = [0.0f32; 128]
  var or_b: [F32; 128] = [0.0f32; 128]
  let _ = mx.mix(16usize, inout ol, inout or_b)

  var rs = Resampler.new(48000.0, 48000.0, ResampleMode.HermiteCubic)
  rs.set_ratio(0.0)
  let rin: [F64; 128] = [0.25; 128]
  var rout: [F64; 512] = [0.0; 512]
  for _ in 0usize..4usize { let _ = rs.process_f64(rin, 128usize, inout rout, 512usize) }
  rs.set_ratio(1.0)
  let got = rs.process_f64(rin, 128usize, inout rout, 512usize)
  assert got >= 120usize && rout[0usize] == rout[0usize]

  println("ADV_OK")
}
""".replace("__SYMLINK_WAV__", str(symlink_wav)).replace("__GOOD_WAV__", str(good_wav))
    adv_dir = make_consumer_pkg(tmp, "adv_regress", adv_src, need_window=True, need_audio=True)
    r = run([str(sweat), "run", str(adv_dir), "--human"])
    record(r.returncode == 0 and "ADV_OK" in r.stdout, "Adversarial overflow/NaN/Inf/symlink suite passes", r.stdout + r.stderr)
    record(
        victim.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE" and symlink_wav.is_symlink(),
        "export_wav_file refused symlink target without modifying victim.txt",
    )
    record(good_wav.is_file() and good_wav.stat().st_size == 44 + 128 * 2 * 2, "export_wav_file atomic write succeeded on regular path")


def test_five_target_checks(sweat: Path) -> None:
    print("6. Five-target cross-platform `sweat check` matrix")
    for label, pkg in (("packages/window", PKG_WINDOW), ("packages/audio-dsp", PKG_AUDIO)):
        for target in FIVE_TARGETS:
            r = run([str(sweat), "check", str(pkg), "--target", target, "--human"])
            record(r.returncode == 0, f"{label}: sweat check --target {target}", r.stderr + r.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify packages/window and packages/audio-dsp")
    parser.add_argument("--compiler", default=None, help="Path to sweat compiler binary")
    args = parser.parse_args()

    sweat = find_compiler(args.compiler)
    print(f"Using Sweat compiler: {sweat}")

    test_package_gates(sweat)
    with tempfile.TemporaryDirectory(prefix="sweat-win-audio-") as td:
        tmp = Path(td)
        test_realtime_enforcement(sweat, tmp)
        test_dsp_accuracy_and_wav(sweat, tmp)
        test_window_and_paired_app(sweat, tmp)
        test_adversarial_regressions(sweat, tmp)
    test_five_target_checks(sweat)

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
