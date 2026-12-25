#!/usr/bin/env python3
"""Campaign 4 Wave 17: Audio, DSP, MIDI & FLAC verification and A/B benchmark suite.

Verifies:
  1. Compile-time @realtime safety (and negative E1901 checks) + @forbid(unsafe)
     caller safety + runtime zero-allocation and zero-leak (heap_live_count delta == 0)
     across all new std.dsp primitives:
       - PolyBLEP Oscillator (Sine/Saw/Square/Triangle/Pulse, FFT anti-aliasing)
       - NoiseGenerator (White/Pink/Brown determinism & spectral tilt)
       - Adsr (lifecycle stages, zero-time edges, apply_block)
       - ZDF-SVF Svf (all 6 modes, frequency response, algebraic sum identity,
         click-free rapid cutoff sweeps)
       - DelayLine (linear & Catmull-Rom cubic fractional delay, feedback)
       - Freeverb (multi-rate scaling, dry/wet/width, stereo decorrelation, zero allocs)
       - Compressor (threshold/ratio/soft-knee, stereo-linked detection)
       - Limiter (brickwall peak ceiling guarantee, release)
       - Pitch/MIDI, pan_mono_to_stereo, stereo_width, fft_magnitudes_f32,
         fft_power_db_f32, fft_convolve_f32 (vs exact direct convolution)
  2. std.audio zero-libc SMF Format 0 & 1 MIDI parser/writer:
       - Full event-kind round-trip, multi-track Format 1, running status,
         multi-byte VLQ, unknown-chunk skipping, and 18 hostile/malformed
         cases cleanly rejected with zero heap leaks.
  3. Bit-exact WAV/PCM & FLAC decode/encode parity (CRC-8/CRC-16/MD5) vs baseline.
  4. Cross-target parity:
       - std.dsp + std.flac on x86_64 (--release, --no-opt), aarch64-linux (QEMU),
         and wasm32 (Node WASI).
       - std.audio (WAV/PCM + MIDI) on x86_64 (--release, --no-opt) and aarch64 (QEMU).
  5. Zero-libc static PIE invariants (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK) and
     examples/hello --release --strip exact sizes (840 B x86-64, 792 B AArch64).
  6. Clean before-vs-after benchmark table (--bench, --baseline).
"""
import argparse
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"
sys.path.insert(0, str(ROOT / "tests"))
from test_backends import QEMU, NODE, run_wasm_wasi


def parse_elf64_security(path: Path) -> tuple[int, int, bool]:
    """Return (pt_interp_count, rwx_count, nx_gnu_stack) for an ELF64 binary."""
    data = path.read_bytes()
    assert data[:4] == b"\x7fELF" and data[4] == 2, f"{path} is not ELF64"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    pt_interp = 0
    rwx = 0
    nx_stack = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        if p_type == 3:
            pt_interp += 1
        if (p_flags & 7) == 7:
            rwx += 1
        if p_type == 0x6474E551:
            nx_stack = (p_flags & 1) == 0
    return pt_interp, rwx, nx_stack


def build_sweat(compiler: Path, src: Path, out: Path, extra_args: list[str]) -> None:
    cmd = [str(compiler), "build", str(src), "--no-cache", "-o", str(out), *extra_args]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    if proc.returncode != 0:
        raise AssertionError(f"build failed: {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")


def check_sweat_diags(compiler: Path, src: Path) -> tuple[int, list[dict]]:
    cmd = [str(compiler), "check", str(src), "--json"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    diags = []
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        s = line.strip()
        if s.startswith("{") and '"code"' in s:
            try:
                diags.append(json.loads(s))
            except ValueError:
                pass
    return proc.returncode, diags


def run_bin(cmd: list[str], timeout: int = 180) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise AssertionError(f"run failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout


# ---------------------------------------------------------------------------
# 1. Portable @forbid(unsafe) std.dsp + std.flac verification (x64/a64/wasm32)
# ---------------------------------------------------------------------------
DSP_FLAC_TEST_SRC = r'''@forbid(unsafe)
module test_w17_dsp_flac

use std.io (println)
use std.rt (
  heap_alloc_count, heap_live_count, to_f32, to_f64, to_int, f64_to_int, to_u8, to_u32, to_u64, to_usize,
  f32_bits, f64_bits, wrapping_add, wrapping_mul
)
use std.math (sin, cos, sqrt, abs, is_finite, PI)
use std.dsp (
  TAU, zeros, zeros_f32, db_to_gain, gain_to_db,
  Waveform, Oscillator, NoiseColor, NoiseGenerator, AdsrStage, Adsr,
  SvfMode, SvfOutputs, Svf, DelayLine, Freeverb, Compressor, Limiter,
  RealFftF32, FftF32, Fft, Resampler, Biquad, BiquadCoeffs,
  midi_to_freq, freq_to_midi, semitones_to_ratio, cents_to_ratio,
  pan_mono_to_stereo, stereo_width, fft_magnitudes_f32, fft_power_db_f32, fft_convolve_f32,
  hann_window, apply_window, peak, rms
)
use std.flac (flac_decode, flac_encode, FlacFormat, FlacEncodeOptions, md5, flac_hex)

fn abs_f32(x: F32) -> F32 {
  if x < 0.0f32 { -x } else { x }
}

@realtime
fn realtime_dsp_kernel(
  inout osc: Oscillator,
  inout noise: NoiseGenerator,
  inout env: Adsr,
  inout svf: Svf,
  inout dl: DelayLine,
  inout rv: Freeverb,
  inout comp: Compressor,
  inout lim: Limiter,
  inout out_l: [F32; 128],
  inout out_r: [F32; 128]
) -> F64 {
  var osc_blk: [F64; 128] = [0.0; 128]
  osc.render_block(inout osc_blk)
  var n_blk: [F32; 128] = [0.0f32; 128]
  noise.render_block(inout n_blk)
  var acc = 0.0
  var i = 0usize
  while i < 128usize {
    let e = env.next_sample()
    let dry = (to_f32(osc_blk[i]) * 0.7f32 + n_blk[i] * 0.1f32) * e
    let outs = svf.process_outputs(dry)
    let del = dl.process(outs.low, 17.35f32, 0.35f32, 0.4f32)
    let (rl, rr) = rv.process_stereo_frame(del, outs.band)
    let (cl, cr) = comp.process_stereo_frame(rl, rr)
    let ll = lim.process(cl)
    let lr = lim.process(cr)
    out_l[i] = ll
    out_r[i] = lr
    acc += to_f64(ll) + to_f64(lr)
    i += 1usize
  }
  acc + midi_to_freq(69.0) + freq_to_midi(440.0) + semitones_to_ratio(12.0) + cents_to_ratio(100.0)
}

fn test_realtime_zero_alloc() fails String -> Unit {
  var osc = Oscillator.new(48000.0, 440.0, Waveform.Saw) else { fail "osc" }
  var noise = NoiseGenerator.new(12345u64, NoiseColor.Pink)
  var env = Adsr.new(48000.0, 5.0, 10.0, 0.7, 20.0) else { fail "adsr" }
  env.note_on()
  var svf = Svf.new(48000.0, 1200.0, 0.707)
  var dl = DelayLine.new(256usize)?
  var rv = Freeverb.new(48000.0)?
  var comp = Compressor.new(48000.0, -12.0, 4.0, 6.0, 5.0, 50.0, 0.0) else { fail "comp" }
  var lim = Limiter.new(48000.0, -1.0, 30.0) else { fail "lim" }
  var out_l: [F32; 128] = [0.0f32; 128]
  var out_r: [F32; 128] = [0.0f32; 128]

  let a0 = heap_alloc_count()
  var s = 0.0
  var k = 0
  while k < 16 {
    s += realtime_dsp_kernel(inout osc, inout noise, inout env, inout svf, inout dl, inout rv, inout comp, inout lim, inout out_l, inout out_r)
    k += 1
  }
  let a1 = heap_alloc_count()
  assert a1 == a0
  assert is_finite(s)
  for i in 0usize..128usize {
    assert is_finite(to_f64(out_l[i])) && is_finite(to_f64(out_r[i]))
  }

  /* Verify Freeverb.process_stereo + Compressor.process_stereo + block methods allocate 0 times */
  var bl = zeros_f32(512usize)
  var br = zeros_f32(512usize)
  osc.render_f32(inout bl)
  noise.render(inout br)
  let b0 = heap_alloc_count()
  osc.render_f32(inout bl)
  noise.render(inout br)
  env.apply_block(inout bl)
  svf.process_block(SvfMode.Lowpass, inout bl)
  rv.process_stereo(inout bl, inout br)
  comp.process_stereo(inout bl, inout br)
  lim.process_block(inout bl)
  let b1 = heap_alloc_count()
  assert b1 == b0
}

fn measure_nonharmonic_energy(ref buf: List[F32], sr: F64, f0: F64) fails String -> F64 {
  let n = buf.len()
  var tmp = zeros_f32(n)
  for i in 0usize..n { tmp[i] = buf[i] }
  let win = hann_window(n, false)
  apply_window(inout tmp, ref win)
  var rfft = RealFftF32.new(n)?
  let bins = rfft.bins()
  var re = zeros_f32(bins)
  var im = zeros_f32(bins)
  var mag = zeros_f32(bins)
  rfft.forward(ref tmp, inout re, inout im)
  let _ = fft_magnitudes_f32(ref re, ref im, inout mag)
  let bin_hz = sr / to_f64(to_int(to_u64(n)))
  var alias_e = 0.0
  var harm_e = 0.0
  var k = 4usize
  while k + 4usize < bins {
    let freq = to_f64(to_int(to_u64(k))) * bin_hz
    /* Distance to nearest harmonic h*f0 below Nyquist */
    var near_harm = false
    var h = 1.0
    while h * f0 < sr * 0.5 {
      if abs(freq - h * f0) < bin_hz * 3.5 {
        near_harm = true
        break
      }
      h += 1.0
    }
    let m = to_f64(mag[k])
    let p = m * m
    if near_harm { harm_e += p } else { alias_e += p }
    k += 1usize
  }
  if harm_e <= 0.0 { return 0.0 }
  gain_to_db(sqrt(alias_e / harm_e))
}

fn test_polyblep_oscillator() fails String -> Unit {
  /* Validation */
  assert Oscillator.new(0.0, 440.0, Waveform.Sine).is_none()
  assert Oscillator.new(-48000.0, 440.0, Waveform.Sine).is_none()
  assert Oscillator.new(48000.0, -1.0, Waveform.Sine).is_none()
  assert Oscillator.new(48000.0, 24000.0, Waveform.Sine).is_none()
  let nan_v = 0.0 / 0.0
  assert Oscillator.new(nan_v, 440.0, Waveform.Sine).is_none()
  assert Oscillator.new(48000.0, nan_v, Waveform.Sine).is_none()

  var osc = Oscillator.new(48000.0, 440.0, Waveform.Pulse) else { fail "osc" }
  assert !osc.set_frequency(-10.0)
  assert !osc.set_frequency(24000.0)
  assert !osc.set_pulse_width(nan_v)
  assert !osc.set_phase(nan_v)
  assert osc.set_pulse_width(0.0)
  assert abs(osc.pulse_width() - 0.01) < 1.0e-12
  assert osc.set_pulse_width(1.5)
  assert abs(osc.pulse_width() - 0.99) < 1.0e-12
  assert osc.set_pulse_width(0.25)
  assert abs(osc.pulse_width() - 0.25) < 1.0e-12

  /* PolyBLEP anti-aliasing verification at high frequency (2137 Hz @ 48 kHz) */
  let sr = 48000.0
  let f0 = 2137.0
  let n = 4096usize

  var naive_saw = zeros_f32(n)
  var p = 0.0
  let dt = f0 / sr
  for i in 0usize..n {
    naive_saw[i] = to_f32(2.0 * p - 1.0)
    p += dt
    if p >= 1.0 { p -= 1.0 }
  }
  var blep_saw = zeros_f32(n)
  var osaw = Oscillator.new(sr, f0, Waveform.Saw) else { fail "saw" }
  osaw.render_f32(inout blep_saw)
  let db_naive_saw = measure_nonharmonic_energy(ref naive_saw, sr, f0)?
  let db_blep_saw = measure_nonharmonic_energy(ref blep_saw, sr, f0)?
  assert db_blep_saw < db_naive_saw - 14.0
  assert db_blep_saw < -26.0

  var naive_sq = zeros_f32(n)
  p = 0.0
  for i in 0usize..n {
    naive_sq[i] = if p < 0.5 { 1.0f32 } else { -1.0f32 }
    p += dt
    if p >= 1.0 { p -= 1.0 }
  }
  var blep_sq = zeros_f32(n)
  var osq = Oscillator.new(sr, f0, Waveform.Square) else { fail "sq" }
  osq.render_f32(inout blep_sq)
  let db_naive_sq = measure_nonharmonic_energy(ref naive_sq, sr, f0)?
  let db_blep_sq = measure_nonharmonic_energy(ref blep_sq, sr, f0)?
  assert db_blep_sq < db_naive_sq - 15.0
  assert db_blep_sq < -30.0

  var blep_tri = zeros_f32(n)
  var otri = Oscillator.new(sr, f0, Waveform.Triangle) else { fail "tri" }
  otri.render_f32(inout blep_tri)
  let db_blep_tri = measure_nonharmonic_energy(ref blep_tri, sr, f0)?
  assert db_blep_tri < -38.0
  assert peak(ref blep_tri) > 0.85f32 && peak(ref blep_tri) < 1.15f32

  var blep_pulse = zeros_f32(n)
  var opulse = Oscillator.new(sr, f0, Waveform.Pulse) else { fail "pulse" }
  let _ = opulse.set_pulse_width(0.25)
  opulse.render_f32(inout blep_pulse)
  let db_blep_pulse = measure_nonharmonic_energy(ref blep_pulse, sr, f0)?
  assert db_blep_pulse < -24.0

  /* Sine purity */
  var osin = Oscillator.new(sr, 1000.0, Waveform.Sine) else { fail "sine" }
  let _ = osin.set_phase(0.25)
  assert abs(osin.next_sample() - 1.0) < 1.0e-12
}

fn band_ratio_low_high(ref buf: List[F32]) fails String -> F64 {
  let n = buf.len()
  var rfft = RealFftF32.new(n)?
  let bins = rfft.bins()
  var re = zeros_f32(bins)
  var im = zeros_f32(bins)
  var mag = zeros_f32(bins)
  rfft.forward(ref buf, inout re, inout im)
  let _ = fft_magnitudes_f32(ref re, ref im, inout mag)
  var low_e = 0.0
  var high_e = 0.0
  for k in 4usize..64usize {
    let m = to_f64(mag[k])
    low_e += m * m
  }
  for k in 512usize..1536usize {
    let m = to_f64(mag[k])
    high_e += m * m
  }
  (low_e / 60.0) / (high_e / 1024.0)
}

fn test_noise_generator() fails String -> Unit {
  let n = 4096usize
  var w1 = zeros_f32(n)
  var w2 = zeros_f32(n)
  var ng = NoiseGenerator.new(777u64, NoiseColor.White)
  ng.render(inout w1)
  ng.reset(777u64)
  ng.render(inout w2)
  for i in 0usize..n { assert f32_bits(w1[i]) == f32_bits(w2[i]) }

  var pink = zeros_f32(n)
  var np = NoiseGenerator.new(777u64, NoiseColor.Pink)
  np.render(inout pink)

  var brown = zeros_f32(n)
  var nb = NoiseGenerator.new(777u64, NoiseColor.Brown)
  nb.render(inout brown)

  let rw = band_ratio_low_high(ref w1)?
  let rp = band_ratio_low_high(ref pink)?
  let rb = band_ratio_low_high(ref brown)?
  assert rw > 0.5 && rw < 2.0
  assert rp > rw * 8.0
  assert rb > rp * 8.0
}

fn test_adsr() fails String -> Unit {
  assert Adsr.new(0.0, 10.0, 10.0, 0.5, 10.0).is_none()
  assert Adsr.new(48000.0, -1.0, 10.0, 0.5, 10.0).is_none()
  assert Adsr.new(48000.0, 10.0, 10.0, 1.5, 10.0).is_none()
  assert Adsr.new(48000.0, 10.0, 10.0, -0.1, 10.0).is_none()

  var env = Adsr.new(1000.0, 10.0, 50.0, 0.5, 40.0) else { fail "adsr" }
  assert !env.is_active()
  assert env.stage() == AdsrStage.Idle
  assert env.next_sample() == 0.0f32

  env.note_on()
  assert env.is_active()
  assert env.stage() == AdsrStage.Attack
  var prev = 0.0f32
  for _i in 0..9 {
    let v = env.next_sample()
    assert v > prev
    prev = v
  }
  let pk = env.next_sample()
  assert abs_f32(pk - 1.0f32) < 1.0e-5f32
  assert env.stage() == AdsrStage.Decay

  var dec_prev = pk
  for _i in 0..200 {
    let v = env.next_sample()
    assert v <= dec_prev + 1.0e-6f32
    dec_prev = v
  }
  assert env.stage() == AdsrStage.Sustain
  assert abs_f32(env.next_sample() - 0.5f32) < 1.0e-4f32

  env.note_off()
  assert env.stage() == AdsrStage.Release
  var rel_prev = 0.5f32
  for _i in 0..200 {
    let v = env.next_sample()
    assert v <= rel_prev + 1.0e-6f32
    rel_prev = v
  }
  assert env.stage() == AdsrStage.Idle
  assert !env.is_active()
  assert env.next_sample() == 0.0f32

  /* Zero attack/decay/release edge case */
  var zenv = Adsr.new(1000.0, 0.0, 0.0, 0.6, 0.0) else { fail "zadsr" }
  zenv.note_on()
  assert abs_f32(zenv.next_sample() - 0.6f32) < 1.0e-5f32
  assert zenv.stage() == AdsrStage.Sustain
  zenv.note_off()
  assert zenv.next_sample() == 0.0f32
  assert zenv.stage() == AdsrStage.Idle
}

fn svf_gain_at(mode: SvfMode, sr: F64, fc: F64, q: F64, test_hz: F64) -> F64 {
  var f = Svf.new(sr, fc, q)
  var sum_sq = 0.0
  var n_meas = 0
  let total = 4096
  for i in 0..total {
    let x = to_f32(sin(TAU * test_hz * to_f64(i) / sr))
    let y = f.process(mode, x)
    if i >= 1024 {
      let yd = to_f64(y)
      sum_sq += yd * yd
      n_meas += 1
    }
  }
  /* Input sine RMS^2 = 0.5 */
  sqrt((sum_sq / to_f64(n_meas)) / 0.5)
}

fn test_svf() -> Unit {
  let sr = 48000.0
  let fc = 2000.0
  let q = 0.7071067811865476

  /* Lowpass: passes 100 Hz (~1.0), -3 dB at 2000 Hz (~0.707), attenuates 12000 Hz */
  let lp_lo = svf_gain_at(SvfMode.Lowpass, sr, fc, q, 100.0)
  let lp_fc = svf_gain_at(SvfMode.Lowpass, sr, fc, q, fc)
  let lp_hi = svf_gain_at(SvfMode.Lowpass, sr, fc, q, 12000.0)
  assert abs(lp_lo - 1.0) < 0.02
  assert abs(lp_fc - 0.7071) < 0.03
  assert lp_hi < 0.04

  /* Highpass: attenuates 100 Hz, -3 dB at 2000 Hz, passes 12000 Hz */
  let hp_lo = svf_gain_at(SvfMode.Highpass, sr, fc, q, 100.0)
  let hp_fc = svf_gain_at(SvfMode.Highpass, sr, fc, q, fc)
  let hp_hi = svf_gain_at(SvfMode.Highpass, sr, fc, q, 12000.0)
  assert hp_lo < 0.01
  assert abs(hp_fc - 0.7071) < 0.03
  assert abs(hp_hi - 1.0) < 0.03

  /* Bandpass: 0 dB peak at fc, attenuates low & high */
  let bp_lo = svf_gain_at(SvfMode.Bandpass, sr, fc, 2.0, 100.0)
  let bp_fc = svf_gain_at(SvfMode.Bandpass, sr, fc, 2.0, fc)
  let bp_hi = svf_gain_at(SvfMode.Bandpass, sr, fc, 2.0, 12000.0)
  assert abs(bp_fc - 1.0) < 0.03
  assert bp_lo < 0.05 && bp_hi < 0.12

  /* Notch: deep null at fc, passes low & high */
  let nt_lo = svf_gain_at(SvfMode.Notch, sr, fc, 2.0, 100.0)
  let nt_fc = svf_gain_at(SvfMode.Notch, sr, fc, 2.0, fc)
  let nt_hi = svf_gain_at(SvfMode.Notch, sr, fc, 2.0, 12000.0)
  assert abs(nt_lo - 1.0) < 0.02
  assert nt_fc < 0.01
  assert abs(nt_hi - 1.0) < 0.02

  /* Allpass: unity magnitude everywhere */
  let ap_lo = svf_gain_at(SvfMode.Allpass, sr, fc, 2.0, 100.0)
  let ap_fc = svf_gain_at(SvfMode.Allpass, sr, fc, 2.0, fc)
  let ap_hi = svf_gain_at(SvfMode.Allpass, sr, fc, 2.0, 12000.0)
  assert abs(ap_lo - 1.0) < 0.02
  assert abs(ap_fc - 1.0) < 0.02
  assert abs(ap_hi - 1.0) < 0.02

  /* Algebraic sum identity low + band + high == x & process_block bit-exact parity */
  var f1 = Svf.new(sr, 1500.0, 1.5)
  var f2 = Svf.new(sr, 1500.0, 1.5)
  var blk = zeros_f32(256usize)
  for i in 0usize..256usize {
    let x = to_f32(sin(to_f64(to_int(to_u64(i))) * 0.13))
    blk[i] = x
    let o = f1.process_outputs(x)
    assert abs_f32((o.low + o.band + o.high) - x) < 1.0e-5f32
  }
  f2.process_block(SvfMode.Lowpass, inout blk)
  f1.reset()
  for i in 0usize..256usize {
    let x = to_f32(sin(to_f64(to_int(to_u64(i))) * 0.13))
    assert f32_bits(f1.process(SvfMode.Lowpass, x)) == f32_bits(blk[i])
  }

  /* Rapid audio-rate cutoff sweep stability */
  var fsweep = Svf.new(sr, 500.0, 8.0)
  for i in 0..2000 {
    let cut = 200.0 + 12000.0 * (0.5 + 0.5 * sin(to_f64(i) * 0.25))
    fsweep.set_params(cut, 8.0)
    let y = fsweep.process(SvfMode.Lowpass, to_f32(sin(to_f64(i) * 0.1)))
    assert is_finite(to_f64(y)) && abs_f32(y) < 50.0f32
  }
}

fn test_delay_and_freeverb() fails String -> Unit {
  assert DelayLine.new(0usize).is_err()
  assert DelayLine.new(20000000usize).is_err()

  var dl = DelayLine.new(64usize)?
  /* Impulse test at integer delay 8 */
  for n in 0..16 {
    let x = if n == 0 { 1.0f32 } else { 0.0f32 }
    let y = dl.process(x, 8.0f32, 0.0f32, 1.0f32)
    if n == 8 {
      assert abs_f32(y - 1.0f32) < 1.0e-6f32
    } else {
      assert abs_f32(y) < 1.0e-6f32
    }
  }
  /* Fractional delay accuracy: cubic outperforms linear on smooth sine */
  dl.reset()
  let freq = 0.15
  for n in 0..64 {
    dl.write(to_f32(sin(freq * to_f64(n))))
  }
  let target_d = 10.37
  let exact = sin(freq * (64.0 - target_d))
  let lin = to_f64(dl.read_linear(to_f32(target_d)))
  let cub = to_f64(dl.read_cubic(to_f32(target_d)))
  assert abs(cub - exact) < 1.0e-4
  assert abs(cub - exact) < abs(lin - exact)

  /* Freeverb validation & multi-rate */
  assert Freeverb.new(0.0).is_err()
  assert Freeverb.new(1000.0).is_err()
  assert Freeverb.new(500000.0).is_err()
  var rv96 = Freeverb.new(96000.0)?
  let (r96l, r96r) = rv96.process_stereo_frame(1.0f32, 1.0f32)
  assert is_finite(to_f64(r96l)) && is_finite(to_f64(r96r))

  /* Dry passthrough when wet == 0, dry == 1 */
  var rv = Freeverb.new(44100.0)?
  rv.set_wet(0.0f32)
  rv.set_dry(1.0f32)
  let (dl0, dr0) = rv.process_stereo_frame(0.42f32, -0.73f32)
  assert abs_f32(dl0 - 0.42f32) < 1.0e-6f32 && abs_f32(dr0 + 0.73f32) < 1.0e-6f32

  /* Wet impulse produces bounded, decorrelated stereo tail (L != R at width=1) */
  rv.reset()
  rv.set_wet(1.0f32)
  rv.set_dry(0.0f32)
  rv.set_room_size(0.75f32)
  rv.set_damping(0.3f32)
  rv.set_width(1.0f32)
  var left = zeros_f32(8192usize)
  var right = zeros_f32(8192usize)
  left[0usize] = 1.0f32
  right[0usize] = 1.0f32
  rv.process_stereo(inout left, inout right)
  let pkl = peak(ref left)
  let pkr = peak(ref right)
  assert pkl > 0.01f32 && pkl < 2.0f32
  assert pkr > 0.01f32 && pkr < 2.0f32
  var diff_e = 0.0
  for i in 0usize..8192usize {
    assert is_finite(to_f64(left[i])) && is_finite(to_f64(right[i]))
    let d = to_f64(left[i] - right[i])
    diff_e += d * d
  }
  assert diff_e > 1.0e-4

  /* width == 0 collapses wet reverb to mono (L == R) */
  rv.reset()
  rv.set_width(0.0f32)
  var ml = zeros_f32(4096usize)
  var mr = zeros_f32(4096usize)
  ml[0usize] = 1.0f32
  mr[0usize] = 1.0f32
  rv.process_stereo(inout ml, inout mr)
  for i in 0usize..4096usize {
    assert abs_f32(ml[i] - mr[i]) < 1.0e-6f32
  }
}

fn test_dynamics() fails String -> Unit {
  assert Compressor.new(0.0, -12.0, 4.0, 0.0, 1.0, 50.0, 0.0).is_none()
  assert Compressor.new(48000.0, -12.0, 0.5, 0.0, 1.0, 50.0, 0.0).is_none()
  assert Compressor.new(48000.0, -12.0, 4.0, -1.0, 1.0, 50.0, 0.0).is_none()

  /* 0 dBFS input, -12 dB threshold, 4:1 ratio, hard knee -> 9 dB GR -> output -9 dBFS */
  var comp = Compressor.new(48000.0, -12.0, 4.0, 0.0, 0.5, 50.0, 0.0) else { fail "comp" }
  /* Below threshold: 0 dB gain reduction */
  let q_out = comp.process(0.1f32)
  assert abs_f32(q_out - 0.1f32) < 1.0e-5f32
  assert comp.gain_reduction_db() < 1.0e-6

  /* Drive at 0 dBFS until steady state */
  var y_last = 0.0f32
  for _i in 0..1000 {
    y_last = comp.process(1.0f32)
  }
  let gr = comp.gain_reduction_db()
  assert abs(gr - 9.0) < 0.05
  assert abs(gain_to_db(to_f64(y_last)) - (-9.0)) < 0.05

  /* Stereo-linked detection: loud L pulls down quiet R by exact same gain */
  comp.reset()
  var sl = zeros_f32(512usize)
  var sr = zeros_f32(512usize)
  for i in 0usize..512usize { sl[i] = 1.0f32; sr[i] = 0.1f32 }
  comp.process_stereo(inout sl, inout sr)
  assert abs(to_f64(sr[511usize]) / to_f64(sl[511usize]) - 0.1) < 1.0e-4

  /* Limiter brickwall ceiling guarantee */
  assert Limiter.new(0.0, -1.0, 50.0).is_none()
  assert Limiter.new(48000.0, -1.0, -5.0).is_none()
  var lim = Limiter.new(48000.0, -3.0, 20.0) else { fail "lim" }
  let ceil_lin = db_to_gain(-3.0)
  var lbuf = zeros_f32(1024usize)
  for i in 0usize..256usize { lbuf[i] = 3.0f32 * to_f32(sin(to_f64(to_int(to_u64(i))) * 0.2)) }
  lbuf[10usize] = 4.0f32
  lbuf[11usize] = -3.5f32
  lim.process_block(inout lbuf)
  for i in 0usize..1024usize {
    assert to_f64(abs_f32(lbuf[i])) <= ceil_lin + 1.0e-5
  }
  let gr_mid = lim.gain_reduction_db()
  assert gr_mid > 4.0 && gr_mid < 10.0
  /* After 4096 more samples of silence (~85 ms), GR releases smoothly toward 0 dB */
  for _i in 0..4096 { let _ = lim.process(0.0f32) }
  assert lim.gain_reduction_db() < 1.0
}

fn test_utils_and_convolution() fails String -> Unit {
  /* Musical pitch helpers */
  assert abs(midi_to_freq(69.0) - 440.0) < 1.0e-12
  assert abs(midi_to_freq(81.0) - 880.0) < 1.0e-11
  assert abs(midi_to_freq(57.0) - 220.0) < 1.0e-12
  assert abs(freq_to_midi(440.0) - 69.0) < 1.0e-12
  assert abs(freq_to_midi(midi_to_freq(60.0)) - 60.0) < 1.0e-11
  assert abs(semitones_to_ratio(12.0) - 2.0) < 1.0e-12
  assert abs(semitones_to_ratio(-12.0) - 0.5) < 1.0e-12
  assert abs(cents_to_ratio(1200.0) - 2.0) < 1.0e-12
  assert abs(cents_to_ratio(100.0) - semitones_to_ratio(1.0)) < 1.0e-12

  /* Equal-power panning */
  var mono = zeros_f32(8usize)
  for i in 0usize..8usize { mono[i] = 1.0f32 }
  var pl = zeros_f32(8usize)
  var pr = zeros_f32(8usize)
  assert pan_mono_to_stereo(ref mono, 0.0f32, inout pl, inout pr) == 8usize
  let pwr = to_f64(pl[0usize]) * to_f64(pl[0usize]) + to_f64(pr[0usize]) * to_f64(pr[0usize])
  assert abs(pwr - 1.0) < 1.0e-5 && abs_f32(pl[0usize] - pr[0usize]) < 1.0e-5f32
  let _ = pan_mono_to_stereo(ref mono, -1.0f32, inout pl, inout pr)
  assert abs_f32(pl[0usize] - 1.0f32) < 1.0e-5f32 && abs_f32(pr[0usize]) < 1.0e-5f32
  let _ = pan_mono_to_stereo(ref mono, 1.0f32, inout pl, inout pr)
  assert abs_f32(pl[0usize]) < 1.0e-5f32 && abs_f32(pr[0usize] - 1.0f32) < 1.0e-5f32

  /* Stereo width */
  pl[0usize] = 1.0f32; pr[0usize] = 0.0f32
  stereo_width(inout pl, inout pr, 1.0f32)
  assert abs_f32(pl[0usize] - 1.0f32) < 1.0e-6f32 && abs_f32(pr[0usize]) < 1.0e-6f32
  stereo_width(inout pl, inout pr, 0.0f32)
  assert abs_f32(pl[0usize] - 0.5f32) < 1.0e-6f32 && abs_f32(pr[0usize] - 0.5f32) < 1.0e-6f32

  /* fft_power_db_f32 floor clamping + exact dB */
  var re = List.from([0.0f32, 3.0f32, 10.0f32])
  var im = List.from([0.0f32, 4.0f32, 0.0f32])
  var mag = zeros_f32(3usize)
  var pdb = zeros_f32(3usize)
  assert fft_magnitudes_f32(ref re, ref im, inout mag) == 3usize
  assert abs_f32(mag[1usize] - 5.0f32) < 1.0e-5f32
  assert fft_power_db_f32(ref re, ref im, -120.0f32, inout pdb) == 3usize
  assert abs_f32(pdb[0usize] + 120.0f32) < 1.0e-5f32
  assert abs_f32(pdb[2usize] - 20.0f32) < 1.0e-4f32

  /* fft_convolve_f32 vs exact direct time-domain convolution */
  let pairs_s: List[USize] = List.from([1usize, 7usize, 137usize, 256usize])
  let pairs_i: List[USize] = List.from([1usize, 5usize, 53usize, 129usize])
  for pi in 0usize..pairs_s.len() {
    let sl = pairs_s[pi]
    let il = pairs_i[pi]
    var sig = zeros_f32(sl)
    var ir = zeros_f32(il)
    var st = 99u64 + to_u64(pi)
    for j in 0usize..sl {
      st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
      sig[j] = to_f32(to_f64(to_int((st >> 40u64) & 255u64) - 128) / 128.0)
    }
    for j in 0usize..il {
      st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
      ir[j] = to_f32(to_f64(to_int((st >> 40u64) & 255u64) - 128) / 128.0)
    }
    let fast = fft_convolve_f32(ref sig, ref ir)?
    assert fast.len() == sl + il - 1usize
    var max_err = 0.0
    for n in 0usize..fast.len() {
      var ref_v = 0.0
      for k in 0usize..il {
        if n >= k && n - k < sl {
          ref_v += to_f64(sig[n - k]) * to_f64(ir[k])
        }
      }
      let e = abs(to_f64(fast[n]) - ref_v)
      if e > max_err { max_err = e }
    }
    assert max_err < 1.0e-4
  }
}

fn test_flac_roundtrip_portable() fails String -> Unit {
  /* Deterministic 16-bit stereo PCM across LPC levels 0, 5, 8 (tests MD5 + CRC + LPC + Rice) */
  let frames = 6000usize
  var pcm = Bytes.with_capacity(frames * 4usize)
  var i = 0usize
  while i < frames {
    let t = to_f64(to_int(to_u64(i))) / 44100.0
    let l = f64_to_int(sin(TAU * 440.0 * t) * 18000.0 + sin(TAU * 1320.0 * t) * 6000.0)
    let r = f64_to_int(cos(TAU * 330.0 * t) * 16000.0 + sin(TAU * 880.0 * t) * 5000.0)
    pcm.push(to_u8(l & 255))
    pcm.push(to_u8((l >> 8) & 255))
    pcm.push(to_u8(r & 255))
    pcm.push(to_u8((r >> 8) & 255))
    i += 1usize
  }
  let want_md5 = flac_hex(md5(pcm))
  let fmt = FlacFormat.new(44100u32, 2u32, 16u32)
  let levels: List[U32] = List.from([0u32, 5u32, 8u32])
  for lv in levels {
    let opts = FlacEncodeOptions.with_level(lv)
    let enc = flac_encode(pcm, fmt, opts)?
    let dec = flac_decode(enc)?
    assert dec.pcm.len() == pcm.len()
    assert flac_hex(dec.metadata.info.md5) == want_md5
    for k in 0usize..pcm.len() {
      assert dec.pcm[k] == pcm[k]
    }
  }
}

fn run_all() fails String -> Unit {
  test_realtime_zero_alloc()?
  test_polyblep_oscillator()?
  test_noise_generator()?
  test_adsr()?
  test_svf()
  test_delay_and_freeverb()?
  test_dynamics()?
  test_utils_and_convolution()?
  test_flac_roundtrip_portable()?
}

fn main() io -> Unit {
  match run_all() {
    .ok(_) {}
    .err(e) { std.rt.panic(e) }
  }
  let live0 = heap_live_count()
  match run_all() {
    .ok(_) {}
    .err(e) { std.rt.panic(e) }
  }
  let live1 = heap_live_count()
  assert live0 == live1
  println("DSP_FLAC_W17_OK live_delta=0")
}
'''


# ---------------------------------------------------------------------------
# 2. @forbid(unsafe) std.audio MIDI + WAV/PCM verification (x64 & aarch64)
# ---------------------------------------------------------------------------
AUDIO_MIDI_TEST_SRC = r'''@forbid(unsafe)
module test_w17_audio_midi

use std.io (println)
use std.rt (heap_live_count, to_u8, to_u16, to_u32, to_usize, to_f32, to_f64, f32_bits)
use std.math (sin)
use std.audio (
  MidiLimits, MidiEventKind, MidiEvent, MidiTrack, MidiFile,
  midi_decode, midi_decode_with_limits, midi_encode,
  samples_to_bytes, bytes_to_samples, wav_from_f32, wav_encode, wav_decode, WavSpec,
  AUDIO_FORMAT_S16_LE, AUDIO_FORMAT_S32_LE, AUDIO_FORMAT_FLOAT_LE
)

fn ev(delta: U32, ch: U8, kind: MidiEventKind, d1: U8, d2: U8, val: U32, mtype: U8, pay: Bytes) -> MidiEvent {
  MidiEvent(delta_ticks: delta, channel: ch, kind: kind, data1: d1, data2: d2, value: val, meta_type: mtype, payload: pay)
}

fn bytes_eq(ref a: Bytes, ref b: Bytes) -> Bool {
  if a.len() != b.len() { return false }
  for i in 0usize..a.len() {
    if a[i] != b[i] { return false }
  }
  true
}

fn events_eq(ref a: MidiEvent, ref b: MidiEvent) -> Bool {
  if a.delta_ticks != b.delta_ticks { return false }
  if a.channel != b.channel { return false }
  if a.kind != b.kind { return false }
  if a.data1 != b.data1 || a.data2 != b.data2 { return false }
  if a.value != b.value { return false }
  if a.meta_type != b.meta_type { return false }
  bytes_eq(a.payload, b.payload)
}

fn test_midi_format0_and_format1() fails IoError -> Unit {
  /* Format 0 covering EVERY MidiEventKind + multi-byte VLQ boundaries */
  var evs: List[MidiEvent] = List.empty()
  (inout evs).push(ev(0u32, 0u8, MidiEventKind.MetaText, 0u8, 0u8, 10u32, 3u8, Bytes.from_string("Sweat MIDI")))
  (inout evs).push(ev(0u32, 0u8, MidiEventKind.MetaTempo, 0u8, 0u8, 500000u32, 0x51u8, Bytes.from([0x07u8, 0xa1u8, 0x20u8])))
  (inout evs).push(ev(0u32, 0u8, MidiEventKind.MetaOther, 0u8, 0u8, 4u32, 0x58u8, Bytes.from([4u8, 2u8, 24u8, 8u8])))
  (inout evs).push(ev(0u32, 2u8, MidiEventKind.ProgramChange, 42u8, 0u8, 0u32, 0u8, Bytes.empty()))
  (inout evs).push(ev(127u32, 2u8, MidiEventKind.ControlChange, 7u8, 100u8, 0u32, 0u8, Bytes.empty()))
  (inout evs).push(ev(128u32, 2u8, MidiEventKind.NoteOn, 60u8, 110u8, 0u32, 0u8, Bytes.empty()))
  (inout evs).push(ev(16383u32, 2u8, MidiEventKind.PolyPressure, 60u8, 80u8, 0u32, 0u8, Bytes.empty()))
  (inout evs).push(ev(16384u32, 2u8, MidiEventKind.ChannelPressure, 75u8, 0u8, 0u32, 0u8, Bytes.empty()))
  (inout evs).push(ev(2097152u32, 2u8, MidiEventKind.PitchBend, 0u8, 64u8, 8192u32, 0u8, Bytes.empty()))
  (inout evs).push(ev(480u32, 0u8, MidiEventKind.SysEx, 0u8, 0u8, 4u32, 0xf0u8, Bytes.from([0x7eu8, 0x7fu8, 0x09u8, 0xf7u8])))
  (inout evs).push(ev(0x0fffffffu32, 2u8, MidiEventKind.NoteOff, 60u8, 64u8, 0u32, 0u8, Bytes.empty()))
  (inout evs).push(ev(0u32, 0u8, MidiEventKind.MetaEndOfTrack, 0u8, 0u8, 0u32, 0x2fu8, Bytes.empty()))

  var trks0: List[MidiTrack] = List.empty()
  (inout trks0).push(MidiTrack(events: evs))
  let mf0 = MidiFile(format: 0u16, ticks_per_quarter: 480u16, tracks: trks0)
  let raw0 = midi_encode(mf0)?
  let dec0 = midi_decode(raw0)?
  assert dec0.format == 0u16 && dec0.ticks_per_quarter == 480u16 && dec0.tracks.len() == 1usize
  assert dec0.tracks[0usize].events.len() == mf0.tracks[0usize].events.len()
  for i in 0usize..evs.len() {
    assert events_eq(mf0.tracks[0usize].events[i], dec0.tracks[0usize].events[i])
  }

  /* Format 1 multi-track (3 tracks) */
  var t0: List[MidiEvent] = List.empty()
  (inout t0).push(ev(0u32, 0u8, MidiEventKind.MetaTempo, 0u8, 0u8, 400000u32, 0x51u8, Bytes.from([0x06u8, 0x1au8, 0x80u8])))
  (inout t0).push(ev(0u32, 0u8, MidiEventKind.MetaEndOfTrack, 0u8, 0u8, 0u32, 0x2fu8, Bytes.empty()))
  var t1: List[MidiEvent] = List.empty()
  (inout t1).push(ev(0u32, 0u8, MidiEventKind.NoteOn, 64u8, 90u8, 0u32, 0u8, Bytes.empty()))
  (inout t1).push(ev(480u32, 0u8, MidiEventKind.NoteOff, 64u8, 0u8, 0u32, 0u8, Bytes.empty()))
  /* Omit MetaEndOfTrack on t1 to verify encoder auto-appends it */
  var t2: List[MidiEvent] = List.empty()
  (inout t2).push(ev(0u32, 1u8, MidiEventKind.NoteOn, 48u8, 100u8, 0u32, 0u8, Bytes.empty()))
  (inout t2).push(ev(960u32, 1u8, MidiEventKind.NoteOff, 48u8, 0u8, 0u32, 0u8, Bytes.empty()))
  (inout t2).push(ev(0u32, 0u8, MidiEventKind.MetaEndOfTrack, 0u8, 0u8, 0u32, 0x2fu8, Bytes.empty()))

  var trks1: List[MidiTrack] = List.empty()
  (inout trks1).push(MidiTrack(events: t0))
  (inout trks1).push(MidiTrack(events: t1))
  (inout trks1).push(MidiTrack(events: t2))
  let mf1 = MidiFile(format: 1u16, ticks_per_quarter: 960u16, tracks: trks1)
  let raw1 = midi_encode(mf1)?
  let dec1 = midi_decode(raw1)?
  assert dec1.format == 1u16 && dec1.ticks_per_quarter == 960u16 && dec1.tracks.len() == 3usize
  assert dec1.tracks[0usize].events[0usize].value == 400000u32
  assert dec1.tracks[1usize].events.len() == 3usize
  assert dec1.tracks[1usize].events[2usize].kind == MidiEventKind.MetaEndOfTrack
  assert dec1.tracks[2usize].events[0usize].data1 == 48u8

  /* Hand-crafted SMF with running status + unknown chunk skipped */
  let rs_blob = Bytes.from([
    /* MThd len=6 fmt=0 ntrks=1 div=96 */
    77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8,
    /* Unknown chunk XTRA len=3 */
    88u8, 84u8, 82u8, 65u8, 0u8, 0u8, 0u8, 3u8, 1u8, 2u8, 3u8,
    /* MTrk len=14: dt=0 NoteOn ch=1 60 100; dt=48 (running status) 64 90; dt=48 (running) 60 0; dt=0 EOT */
    77u8, 84u8, 114u8, 107u8, 0u8, 0u8, 0u8, 14u8,
    0u8, 0x91u8, 60u8, 100u8,
    48u8, 64u8, 90u8,
    48u8, 60u8, 0u8,
    0u8, 0xffu8, 0x2fu8, 0u8
  ])
  let rsd = midi_decode(rs_blob)?
  assert rsd.tracks.len() == 1usize && rsd.tracks[0usize].events.len() == 4usize
  assert rsd.tracks[0usize].events[1usize].kind == MidiEventKind.NoteOn
  assert rsd.tracks[0usize].events[1usize].channel == 1u8
  assert rsd.tracks[0usize].events[1usize].data1 == 64u8
  assert rsd.tracks[0usize].events[2usize].data2 == 0u8
}

fn expect_midi_err(ref b: Bytes, lim: MidiLimits) -> Unit {
  assert midi_decode_with_limits(b, lim).is_err()
}

fn test_midi_hostile_rejection() -> Unit {
  let def = MidiLimits.defaults()
  /* 1. Empty & short */
  expect_midi_err(Bytes.empty(), def)
  expect_midi_err(Bytes.from_string("MThd00000"), def)
  /* 2. Bad magic */
  expect_midi_err(Bytes.from([88u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8]), def)
  /* 3. Header length < 6 */
  expect_midi_err(Bytes.from([77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 4u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8]), def)
  /* 4. Header length past EOF */
  expect_midi_err(Bytes.from([77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 99u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8]), def)
  /* 5. Format 2 unsupported */
  expect_midi_err(Bytes.from([77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 2u8, 0u8, 1u8, 0u8, 96u8]), def)
  /* 6. Format 0 with 2 tracks */
  expect_midi_err(Bytes.from([77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 2u8, 0u8, 96u8]), def)
  /* 7. Zero tracks */
  expect_midi_err(Bytes.from([77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 1u8, 0u8, 0u8, 0u8, 96u8]), def)
  /* 8. SMPTE division (MSB set) */
  expect_midi_err(Bytes.from([77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0xe7u8, 40u8]), def)
  /* 9. Division 0 */
  expect_midi_err(Bytes.from([77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 0u8]), def)
  /* 10. Huge track length (0xffffffff wrap bomb) */
  expect_midi_err(Bytes.from([
    77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8,
    77u8, 84u8, 114u8, 107u8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0u8, 0xffu8, 0x2fu8, 0u8
  ]), def)
  /* 11. 5-byte overflowing VLQ */
  expect_midi_err(Bytes.from([
    77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8,
    77u8, 84u8, 114u8, 107u8, 0u8, 0u8, 0u8, 9u8,
    0x81u8, 0x81u8, 0x81u8, 0x81u8, 0x01u8, 0u8, 0xffu8, 0x2fu8, 0u8
  ]), def)
  /* 12. Data byte with no running status */
  expect_midi_err(Bytes.from([
    77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8,
    77u8, 84u8, 114u8, 107u8, 0u8, 0u8, 0u8, 7u8,
    0u8, 60u8, 100u8, 0u8, 0xffu8, 0x2fu8, 0u8
  ]), def)
  /* 13. Running status cancelled by Meta event */
  expect_midi_err(Bytes.from([
    77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8,
    77u8, 84u8, 114u8, 107u8, 0u8, 0u8, 0u8, 15u8,
    0u8, 0x90u8, 60u8, 100u8,
    0u8, 0xffu8, 0x01u8, 0u8,
    0u8, 64u8, 90u8,
    0u8, 0xffu8, 0x2fu8, 0u8
  ]), def)
  /* 14. Channel data byte with MSB set (>= 0x80) */
  expect_midi_err(Bytes.from([
    77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8,
    77u8, 84u8, 114u8, 107u8, 0u8, 0u8, 0u8, 8u8,
    0u8, 0x90u8, 0x80u8, 100u8, 0u8, 0xffu8, 0x2fu8, 0u8
  ]), def)
  /* 15. Missing EndOfTrack */
  expect_midi_err(Bytes.from([
    77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8,
    77u8, 84u8, 114u8, 107u8, 0u8, 0u8, 0u8, 4u8,
    0u8, 0x90u8, 60u8, 100u8
  ]), def)
  /* 16. MetaTempo with wrong length (2 instead of 3) */
  expect_midi_err(Bytes.from([
    77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8,
    77u8, 84u8, 114u8, 107u8, 0u8, 0u8, 0u8, 10u8,
    0u8, 0xffu8, 0x51u8, 2u8, 1u8, 2u8, 0u8, 0xffu8, 0x2fu8, 0u8
  ]), def)
  /* 17. Trailing bytes after EndOfTrack */
  expect_midi_err(Bytes.from([
    77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8,
    77u8, 84u8, 114u8, 107u8, 0u8, 0u8, 0u8, 5u8,
    0u8, 0xffu8, 0x2fu8, 0u8, 0u8
  ]), def)
  /* 18. Resource limits enforcement */
  let valid_syx = Bytes.from([
    77u8, 84u8, 104u8, 100u8, 0u8, 0u8, 0u8, 6u8, 0u8, 0u8, 0u8, 1u8, 0u8, 96u8,
    77u8, 84u8, 114u8, 107u8, 0u8, 0u8, 0u8, 13u8,
    0u8, 0xf0u8, 6u8, 1u8, 2u8, 3u8, 4u8, 5u8, 0xf7u8,
    0u8, 0xffu8, 0x2fu8, 0u8
  ])
  expect_midi_err(valid_syx, MidiLimits(max_tracks: 0usize, max_events_per_track: 100usize, max_sysex_bytes: 100usize))
  expect_midi_err(valid_syx, MidiLimits(max_tracks: 4usize, max_events_per_track: 1usize, max_sysex_bytes: 100usize))
  expect_midi_err(valid_syx, MidiLimits(max_tracks: 4usize, max_events_per_track: 100usize, max_sysex_bytes: 4usize))
}

fn test_pcm_wav_roundtrip() fails IoError -> Unit {
  var xs: List[F32] = List.with_capacity(1024usize)
  for i in 0..1024 {
    (inout xs).push(to_f32(sin(to_f64(i) * 0.037) * 0.95))
  }
  for fmt in [AUDIO_FORMAT_S16_LE, AUDIO_FORMAT_S32_LE, AUDIO_FORMAT_FLOAT_LE] {
    let b = samples_to_bytes(xs, fmt)
    let back = bytes_to_samples(b, fmt)
    assert back.len() == xs.len()
    if fmt == AUDIO_FORMAT_FLOAT_LE {
      for i in 0usize..xs.len() { assert f32_bits(back[i]) == f32_bits(xs[i]) }
    }
  }
  for bits in [8, 16, 24, 32] {
    let w = wav_from_f32(xs, WavSpec.pcm(2, 48000, bits))?
    let enc = wav_encode(w)?
    let dec = wav_decode(enc)?
    assert dec.frames == 512 && dec.spec.bits == bits
    let out = dec.to_f32()
    assert out.len() == 1024usize
  }
  let wf = wav_from_f32(xs, WavSpec.float(2, 48000, 32))?
  let wf2 = wav_decode(wav_encode(wf)?)?
  let outf = wf2.to_f32()
  for i in 0usize..xs.len() { assert f32_bits(outf[i]) == f32_bits(xs[i]) }
}

fn run_all() fails IoError -> Unit {
  test_midi_format0_and_format1()?
  test_midi_hostile_rejection()
  test_pcm_wav_roundtrip()?
}

fn main() io -> Unit {
  match run_all() {
    .ok(_) {}
    .err(e) { std.rt.panic(e.message) }
  }
  let live0 = heap_live_count()
  match run_all() {
    .ok(_) {}
    .err(e) { std.rt.panic(e.message) }
  }
  let live1 = heap_live_count()
  assert live0 == live1
  println("AUDIO_MIDI_W17_OK live_delta=0")
}
'''


# ---------------------------------------------------------------------------
# 3. Negative @realtime compile-time rejection cases (must emit E1901)
# ---------------------------------------------------------------------------
NEG_REALTIME_CASES = [
    ("DelayLine.new in @realtime", r'''
use std.dsp (DelayLine)
@realtime
fn bad() fails String -> USize {
  let d = DelayLine.new(64usize)?
  d.max_delay()
}
fn main() -> Unit {}
''', "DelayLine.new"),
    ("Freeverb.new in @realtime", r'''
use std.dsp (Freeverb)
@realtime
fn bad() fails String -> F32 {
  var r = Freeverb.new(48000.0)?
  let (l, _) = r.process_stereo_frame(0.0f32, 0.0f32)
  l
}
fn main() -> Unit {}
''', "Freeverb.new"),
    ("fft_convolve_f32 in @realtime", r'''
use std.dsp (fft_convolve_f32)
@realtime
fn bad(ref a: List[F32], ref b: List[F32]) fails String -> USize {
  let c = fft_convolve_f32(ref a, ref b)?
  c.len()
}
fn main() -> Unit {}
''', "fft_convolve_f32"),
    ("Oscillator.render_f32 (List write) in @realtime", r'''
use std.dsp (Oscillator, Waveform)
@realtime
fn bad(inout osc: Oscillator, inout out: List[F32]) -> Unit {
  osc.render_f32(inout out)
}
fn main() -> Unit {}
''', "render_f32"),
]


# ---------------------------------------------------------------------------
# 4. Bit-exact Parity Driver (runs identically on baseline & Wave 17)
# ---------------------------------------------------------------------------
PARITY_SRC = r'''@forbid(unsafe)
module parity_w17

use std.io (println)
use std.rt (to_f32, to_f64, to_int, to_u8, to_u64, f32_bits, f64_bits, wrapping_add, wrapping_mul)
use std.math (sin, cos)
use std.dsp (TAU, zeros, zeros_f32, Biquad, BiquadCoeffs, FftF32, RealFftF32, Resampler, apply_gain, mix_into, soft_clip, interleave_stereo, deinterleave_stereo)
use std.audio (samples_to_bytes, bytes_to_samples, wav_from_f32, wav_encode, wav_decode, WavSpec, AUDIO_FORMAT_S16_LE, AUDIO_FORMAT_S32_LE, AUDIO_FORMAT_FLOAT_LE)
use std.flac (flac_encode, flac_decode, FlacFormat, FlacEncodeOptions, md5, flac_hex)

fn fnv1a_bytes(ref b: Bytes) -> U64 {
  var h = 14695981039346656037u64
  for i in 0usize..b.len() {
    h = wrapping_mul(h ^ to_u64(b[i]), 1099511628211u64)
  }
  h
}

fn fnv1a_f32(ref xs: List[F32]) -> U64 {
  var h = 14695981039346656037u64
  for i in 0usize..xs.len() {
    h = wrapping_mul(h ^ to_u64(f32_bits(xs[i])), 1099511628211u64)
  }
  h
}

fn run() io fails String -> Unit {
  var xs = zeros_f32(8192usize)
  for i in 0usize..8192usize {
    xs[i] = to_f32(sin(to_f64(to_int(to_u64(i))) * 0.041) * 1.05)
  }
  /* WAV & PCM bit-exact checks */
  let bs16 = samples_to_bytes(xs, AUDIO_FORMAT_S16_LE)
  let bs32 = samples_to_bytes(xs, AUDIO_FORMAT_S32_LE)
  let bf32 = samples_to_bytes(xs, AUDIO_FORMAT_FLOAT_LE)
  let ds16 = bytes_to_samples(bs16, AUDIO_FORMAT_S16_LE)
  let ds32 = bytes_to_samples(bs32, AUDIO_FORMAT_S32_LE)
  let df32 = bytes_to_samples(bf32, AUDIO_FORMAT_FLOAT_LE)
  let w16 = wav_from_f32(xs, WavSpec.pcm(2, 48000, 16)) else { fail "w16" }
  let w24 = wav_from_f32(xs, WavSpec.pcm(2, 48000, 24)) else { fail "w24" }
  let w16b = wav_encode(w16) else { fail "e16" }
  let w24b = wav_encode(w24) else { fail "e24" }
  let d16 = (wav_decode(w16b) else { fail "d16" }).to_f32()
  let d24 = (wav_decode(w24b) else { fail "d24" }).to_f32()

  /* Biquad bit-exact check */
  var bq = Biquad.new(BiquadCoeffs.lowpass(48000.0, 1800.0, 0.8))
  var bq_buf = zeros_f32(4096usize)
  for i in 0usize..4096usize { bq_buf[i] = xs[i] }
  bq.process_block(inout bq_buf)

  /* FLAC bit-exact decode & MD5 check */
  let fmt = FlacFormat.new(48000u32, 2u32, 16u32)
  let fl = flac_encode(bs16, fmt, FlacEncodeOptions.with_level(5u32))?
  let fd = flac_decode(fl)?
  let h_pcm = fnv1a_bytes(fd.pcm)
  let h_md5 = flac_hex(md5(bs16))
  println("WAV_S16={fnv1a_bytes(w16b)}|{fnv1a_f32(d16)}")
  println("WAV_S24={fnv1a_bytes(w24b)}|{fnv1a_f32(d24)}")
  println("PCM={fnv1a_bytes(bs16)}|{fnv1a_bytes(bs32)}|{fnv1a_bytes(bf32)}|{fnv1a_f32(ds16)}|{fnv1a_f32(ds32)}|{fnv1a_f32(df32)}")
  println("BIQUAD={fnv1a_f32(bq_buf)}")
  println("FLAC={h_pcm}|{h_md5}|{flac_hex(fd.metadata.info.md5)}")
}

fn main() io -> Unit {
  match run() {
    .ok(_) {}
    .err(e) { std.rt.panic(e) }
  }
}
'''


# ---------------------------------------------------------------------------
# 5. Unified A/B Benchmark Binary (baseline-compatible APIs only!)
# ---------------------------------------------------------------------------
BENCH_AB_SRC = r'''@forbid(unsafe)
module bench_w17_ab

use std.io (println)
use std.rt (to_f32, to_f64, to_int, f64_to_int, to_u8, to_u64, to_usize, f32_bits, f64_bits, wrapping_add, wrapping_mul)
use std.time (monotonic_ns)
use std.math (sin, cos)
use std.dsp (
  TAU, zeros, zeros_f32, Biquad, BiquadCoeffs, Fft, FftF32, RealFft, RealFftF32, Resampler,
  apply_gain, mix_into, soft_clip, peak, rms, interleave_stereo, deinterleave_stereo
)
use std.audio (
  samples_to_bytes, bytes_to_samples, wav_from_f32, wav_encode, wav_decode, WavSpec,
  AUDIO_FORMAT_S16_LE, AUDIO_FORMAT_S32_LE
)
use std.flac (flac_encode, flac_decode, FlacFormat, FlacEncodeOptions, md5)

fn bench_fft64() io fails String -> (U64, U64) {
  let n = 4096usize
  let fft = Fft.new(n)?
  var re = zeros(n)
  var im = zeros(n)
  for i in 0usize..n {
    re[i] = sin(to_f64(to_int(to_u64(i))) * 0.031)
    im[i] = cos(to_f64(to_int(to_u64(i))) * 0.017)
  }
  let t0 = monotonic_ns()
  for _it in 0..200 {
    fft.forward(inout re, inout im)
    fft.inverse(inout re, inout im)
  }
  let dt = (monotonic_ns() - t0) / 1000u64
  let chk = to_u64(f64_to_int((re[0usize] + re[123usize] + im[777usize]) * 10000.0))
  (dt, chk)
}

fn bench_fft32() io fails String -> (U64, U64) {
  let n = 4096usize
  let fft = FftF32.new(n)?
  var re = zeros_f32(n)
  var im = zeros_f32(n)
  for i in 0usize..n {
    re[i] = to_f32(sin(to_f64(to_int(to_u64(i))) * 0.031))
    im[i] = to_f32(cos(to_f64(to_int(to_u64(i))) * 0.017))
  }
  let t0 = monotonic_ns()
  for _it in 0..250 {
    fft.forward(inout re, inout im)
    fft.inverse(inout re, inout im)
  }
  let dt = (monotonic_ns() - t0) / 1000u64
  let chk = to_u64(f64_to_int(to_f64(re[0usize] + re[123usize] + im[777usize]) * 1000.0))
  (dt, chk)
}

fn bench_rfft32() io fails String -> (U64, U64) {
  let n = 4096usize
  var rfft = RealFftF32.new(n)?
  let bins = rfft.bins()
  var sig = zeros_f32(n)
  var out = zeros_f32(n)
  var re = zeros_f32(bins)
  var im = zeros_f32(bins)
  for i in 0usize..n {
    sig[i] = to_f32(sin(to_f64(to_int(to_u64(i))) * 0.073))
  }
  let t0 = monotonic_ns()
  for _it in 0..400 {
    rfft.forward(ref sig, inout re, inout im)
    rfft.inverse(ref re, ref im, inout out)
  }
  let dt = (monotonic_ns() - t0) / 1000u64
  let chk = to_u64(f64_to_int(to_f64(out[0usize] + out[511usize] + re[100usize]) * 1000.0))
  (dt, chk)
}

fn bench_resampler() io fails String -> (U64, U64) {
  var rs = Resampler.new(44100u32, 48000u32, 2)?
  let n = 4096usize
  var inp = zeros_f32(n)
  for i in 0usize..n {
    inp[i] = to_f32(sin(TAU * 1000.0 * to_f64(to_int(to_u64(i))) / 44100.0))
  }
  var out = zeros_f32(rs.max_output_len(n))
  let t0 = monotonic_ns()
  var total = 0usize
  var acc = 0.0
  for _it in 0..30 {
    let k = rs.process(ref inp, inout out)
    total += k
    acc += to_f64(out[100usize])
  }
  let dt = (monotonic_ns() - t0) / 1000u64
  let chk = to_u64(total) ^ to_u64(f64_to_int(acc * 1000.0))
  (dt, chk)
}

fn bench_biquad() io -> (U64, U64) {
  var bq = Biquad.new(BiquadCoeffs.peaking(48000.0, 1200.0, 1.4, 4.5))
  let n = 4096usize
  var buf = zeros_f32(n)
  for i in 0usize..n { buf[i] = to_f32(sin(to_f64(to_int(to_u64(i))) * 0.05)) }
  let t0 = monotonic_ns()
  for _it in 0..500 {
    bq.process_block(inout buf)
  }
  let dt = (monotonic_ns() - t0) / 1000u64
  let chk = to_u64(f32_bits(buf[100usize])) ^ to_u64(f32_bits(buf[2048usize]))
  (dt, chk)
}

fn bench_dsp_buffers() io -> (U64, U64) {
  let n = 8192usize
  var l = zeros_f32(n)
  var r = zeros_f32(n)
  var il = zeros_f32(n * 2usize)
  for i in 0usize..n {
    l[i] = to_f32(sin(to_f64(to_int(to_u64(i))) * 0.02))
    r[i] = to_f32(cos(to_f64(to_int(to_u64(i))) * 0.03))
  }
  let t0 = monotonic_ns()
  var acc = 0.0
  for _it in 0..400 {
    apply_gain(inout l, 0.99f32)
    mix_into(inout l, ref r, 0.02f32)
    soft_clip(inout l)
    let _ = interleave_stereo(ref l, ref r, inout il)
    let _ = deinterleave_stereo(ref il, inout l, inout r)
    acc += to_f64(peak(ref l)) + to_f64(rms(ref r))
  }
  let dt = (monotonic_ns() - t0) / 1000u64
  let chk = to_u64(f64_to_int(acc * 1000.0))
  (dt, chk)
}

fn bench_pcm_wav() io fails String -> (U64, U64) {
  let n = 100000usize
  var xs = zeros_f32(n)
  for i in 0usize..n {
    xs[i] = to_f32(sin(to_f64(to_int(to_u64(i))) * 0.019) * 0.9)
  }
  let t0 = monotonic_ns()
  var chk = 0u64
  for _it in 0..10 {
    let raw = samples_to_bytes(xs, AUDIO_FORMAT_S16_LE)
    let back = bytes_to_samples(raw, AUDIO_FORMAT_S16_LE)
    chk = wrapping_add(chk, to_u64(raw.len()) ^ to_u64(f32_bits(back[500usize])))
  }
  let dt_pcm = (monotonic_ns() - t0) / 1000u64
  println("BENCH|audio_pcm_s16_rt|{dt_pcm}|{chk}")

  let t1 = monotonic_ns()
  var chk2 = 0u64
  for _it in 0..8 {
    let w = wav_from_f32(xs, WavSpec.pcm(2, 48000, 16)) else { fail "wav" }
    let img = wav_encode(w) else { fail "enc" }
    let dec = wav_decode(img) else { fail "dec" }
    let out = dec.to_f32()
    chk2 = wrapping_add(chk2, to_u64(img.len()) ^ to_u64(f32_bits(out[777usize])))
  }
  let dt_wav = (monotonic_ns() - t1) / 1000u64
  (dt_wav, chk2)
}

fn bench_flac() io fails String -> Unit {
  let frames = 100000usize
  var pcm = Bytes.with_capacity(frames * 4usize)
  var i = 0usize
  while i < frames {
    let t = to_f64(to_int(to_u64(i))) / 44100.0
    let l = f64_to_int(sin(TAU * 440.0 * t) * 16000.0 + sin(TAU * 880.0 * t) * 5000.0 + cos(TAU * 131.0 * t) * 3000.0)
    let r = f64_to_int(cos(TAU * 330.0 * t) * 15000.0 + sin(TAU * 660.0 * t) * 4000.0 + sin(TAU * 110.0 * t) * 2500.0)
    pcm.push(to_u8(l & 255))
    pcm.push(to_u8((l >> 8) & 255))
    pcm.push(to_u8(r & 255))
    pcm.push(to_u8((r >> 8) & 255))
    i += 1usize
  }
  let fmt = FlacFormat.new(44100u32, 2u32, 16u32)
  let opts5 = FlacEncodeOptions.with_level(5u32)
  let t0 = monotonic_ns()
  let fl = flac_encode(pcm, fmt, opts5)?
  let dt_enc = (monotonic_ns() - t0) / 1000u64
  println("BENCH|flac_encode_l5|{dt_enc}|{fl.len()}")

  let t1 = monotonic_ns()
  var dchk = 0u64
  for _it in 0..8 {
    let dec = flac_decode(fl)?
    dchk = wrapping_add(dchk, to_u64(dec.pcm.len()) ^ to_u64(dec.pcm[12345usize]))
  }
  let dt_dec = (monotonic_ns() - t1) / 1000u64
  println("BENCH|flac_decode_l5|{dt_dec}|{dchk}")

  let t2 = monotonic_ns()
  var mchk = 0u64
  for _it in 0..20 {
    let dg = md5(pcm)
    mchk = wrapping_add(mchk, to_u64(dg[0usize]) | (to_u64(dg[15usize]) << 8u64))
  }
  let dt_md5 = (monotonic_ns() - t2) / 1000u64
  println("BENCH|flac_md5_8mb|{dt_md5}|{mchk}")
}

fn run() io fails String -> Unit {
  let (t1, c1) = bench_fft64()?
  println("BENCH|dsp_fft64_4096|{t1}|{c1}")
  let (t2, c2) = bench_fft32()?
  println("BENCH|dsp_fft32_4096|{t2}|{c2}")
  let (t3, c3) = bench_rfft32()?
  println("BENCH|dsp_rfft32_4096|{t3}|{c3}")
  let (t4, c4) = bench_resampler()?
  println("BENCH|dsp_resampler_q2|{t4}|{c4}")
  let (t5, c5) = bench_biquad()
  println("BENCH|dsp_biquad_block|{t5}|{c5}")
  let (t6, c6) = bench_dsp_buffers()
  println("BENCH|dsp_buffers_mix_st|{t6}|{c6}")
  let (t7, c7) = bench_pcm_wav()?
  println("BENCH|audio_wav_s16_rt|{t7}|{c7}")
  bench_flac()?
}

fn main() io -> Unit {
  match run() {
    .ok(_) {}
    .err(e) { std.rt.panic(e) }
  }
}
'''


def parse_bench(out: str) -> dict[str, tuple[int, int]]:
    res: dict[str, tuple[int, int]] = {}
    for ln in out.splitlines():
        p = ln.strip().split("|")
        if len(p) == 4 and p[0] == "BENCH":
            res[p[1]] = (int(p[2]), int(p[3]))
    return res


def run_bench_median(exe: Path, runs: int = 3) -> dict[str, tuple[int, int]]:
    samples: dict[str, list[int]] = {}
    chks: dict[str, int] = {}
    for _ in range(runs):
        out = run_bin([str(exe)], timeout=240)
        for k, (us, chk) in parse_bench(out).items():
            samples.setdefault(k, []).append(us)
            if k in chks:
                assert chks[k] == chk, f"non-deterministic checksum on {k}: {chks[k]} vs {chk}"
            chks[k] = chk
    return {k: (sorted(vs)[len(vs) // 2], chks[k]) for k, vs in samples.items()}


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave 17 Audio, DSP, MIDI & FLAC suite")
    ap.add_argument("--compiler", type=Path, default=DEFAULT_COMPILER, help="Sweat compiler to test")
    ap.add_argument("--baseline", type=Path, default=None, help="Baseline compiler for parity & A/B --bench")
    ap.add_argument("--bench", action="store_true", help="Run benchmark suite")
    args = ap.parse_args()

    compiler = args.compiler.resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"

    passed = 0
    with tempfile.TemporaryDirectory(prefix="sweat_wave17_") as td_s:
        td = Path(td_s)

        # 1. Cross-target std.dsp + std.flac (@forbid(unsafe), @realtime, 0 allocs, 0 leaks)
        dsp_src = td / "test_dsp_flac.swt"
        dsp_src.write_text(DSP_FLAC_TEST_SRC)
        for label, extra, runner in [
            ("x86_64 --release", ["--release"], "native"),
            ("x86_64 --no-opt", ["--no-opt"], "native"),
            ("aarch64 --release", ["--target", "aarch64-linux", "--release"], "qemu"),
            ("wasm32 --release", ["--target", "wasm32", "--release"], "wasm"),
        ]:
            if runner == "qemu" and not QEMU:
                print(f"[SKIP] dsp+flac {label} (no qemu-aarch64)")
                continue
            if runner == "wasm" and not NODE:
                print(f"[SKIP] dsp+flac {label} (no node)")
                continue
            out_bin = td / f"dsp_flac_{label.replace(' ', '_').replace('-', '')}"
            if runner == "wasm":
                out_bin = out_bin.with_suffix(".wasm")
            build_sweat(compiler, dsp_src, out_bin, extra)
            if runner in ("native", "qemu"):
                pt_i, rwx, nx = parse_elf64_security(out_bin)
                assert pt_i == 0 and rwx == 0 and nx, f"ELF security failed on {out_bin}: {(pt_i, rwx, nx)}"
            if runner == "native":
                out = run_bin([str(out_bin)])
            elif runner == "qemu":
                out = run_bin([QEMU, str(out_bin)], timeout=240)
            else:
                res = run_wasm_wasi(str(out_bin))
                assert res.returncode == 0, res.stderr
                out = res.stdout
            assert "DSP_FLAC_W17_OK live_delta=0" in out, out
            print(f"[PASS] @forbid(unsafe) @realtime std.dsp + std.flac {label} (0 allocs, 0 leaks)")
            passed += 1

        # 2. Cross-target std.audio MIDI + WAV/PCM (@forbid(unsafe), 18 hostile MIDI cases, 0 leaks)
        aud_src = td / "test_audio_midi.swt"
        aud_src.write_text(AUDIO_MIDI_TEST_SRC)
        for label, extra, runner in [
            ("x86_64 --release", ["--release"], "native"),
            ("x86_64 --no-opt", ["--no-opt"], "native"),
            ("aarch64 --release", ["--target", "aarch64-linux", "--release"], "qemu"),
        ]:
            if runner == "qemu" and not QEMU:
                print(f"[SKIP] audio+midi {label} (no qemu-aarch64)")
                continue
            out_bin = td / f"aud_midi_{label.replace(' ', '_').replace('-', '')}"
            build_sweat(compiler, aud_src, out_bin, extra)
            pt_i, rwx, nx = parse_elf64_security(out_bin)
            assert pt_i == 0 and rwx == 0 and nx, f"ELF security failed on {out_bin}: {(pt_i, rwx, nx)}"
            out = run_bin([str(out_bin)] if runner == "native" else [QEMU, str(out_bin)])
            assert "AUDIO_MIDI_W17_OK live_delta=0" in out, out
            print(f"[PASS] @forbid(unsafe) std.audio MIDI + WAV/PCM {label} (18 hostile rejected, 0 leaks)")
            passed += 1

        # 3. Negative @realtime E1901 checks
        for name, nsrc, needle in NEG_REALTIME_CASES:
            p = td / "neg_rt.swt"
            p.write_text(nsrc)
            _, ds = check_sweat_diags(compiler, p)
            rt_errs = [d for d in ds if d.get("code") == "E1901"]
            other_errs = [d for d in ds if d.get("severity") == "error" and d.get("code") != "E1901"]
            assert rt_errs and not other_errs and any(needle in d.get("message", "") for d in rt_errs), (name, ds)
            print(f"[PASS] negative @realtime E1901: {name}")
            passed += 1

        # 4. Bit-exact WAV/PCM/Biquad/FLAC parity vs --baseline (if provided)
        if args.baseline:
            baseline = args.baseline.resolve()
            assert baseline.exists(), f"baseline compiler not found: {baseline}"
            par_src = td / "parity_w17.swt"
            par_src.write_text(PARITY_SRC)
            par_base = td / "par_base"
            par_new = td / "par_new"
            build_sweat(baseline, par_src, par_base, ["--release"])
            build_sweat(compiler, par_src, par_new, ["--release"])
            out_base = run_bin([str(par_base)])
            out_new = run_bin([str(par_new)])
            assert out_base == out_new, f"bit-exact parity mismatch:\nBASELINE:\n{out_base}\nWAVE 17:\n{out_new}"
            print("[PASS] Bit-exact WAV/PCM/Biquad/FLAC+MD5 parity vs baseline compiler")
            passed += 1

        # 5. examples/hello --release --strip exact sizes & security invariants
        hello_src = ROOT / "examples" / "hello"
        hello_x64 = td / "hello_x64"
        hello_a64 = td / "hello_a64"
        build_sweat(compiler, hello_src, hello_x64, ["--release", "--strip"])
        build_sweat(compiler, hello_src, hello_a64, ["--target", "aarch64-linux", "--release", "--strip"])
        sz_x64 = hello_x64.stat().st_size
        sz_a64 = hello_a64.stat().st_size
        assert sz_x64 == 840, f"expected 840 B x86-64 hello, got {sz_x64}"
        assert sz_a64 == 792, f"expected 792 B AArch64 hello, got {sz_a64}"
        for lbl, hp in [("x86-64", hello_x64), ("AArch64", hello_a64)]:
            pt_i, rwx, nx = parse_elf64_security(hp)
            assert pt_i == 0 and rwx == 0 and nx, f"hello {lbl} ELF invariant failed: {(pt_i, rwx, nx)}"
        print(f"[PASS] examples/hello --release --strip: x86-64={sz_x64} B, AArch64={sz_a64} B (0 PT_INTERP, 0 RWX, NX)")
        passed += 1

        # 6. A/B Benchmarks
        if args.bench:
            bench_src = td / "bench_w17.swt"
            bench_src.write_text(BENCH_AB_SRC)
            bench_new = td / "bench_new"
            build_sweat(compiler, bench_src, bench_new, ["--release"])
            new_res = run_bench_median(bench_new, runs=3)

            if args.baseline:
                baseline = args.baseline.resolve()
                bench_base = td / "bench_base"
                build_sweat(baseline, bench_src, bench_base, ["--release"])
                base_res = run_bench_median(bench_base, runs=3)

                print("\n=== Wave 17 Before vs After Benchmark Table (median of 3 runs, x86-64 --release) ===")
                print(f"{'Benchmark':<24} | {'Baseline (us)':>14} | {'Wave 17 (us)':>14} | {'Speedup':>9}")
                print("-" * 70)
                for name, (new_us, new_chk) in new_res.items():
                    base_us, base_chk = base_res[name]
                    # Resampler / FFT32 use slightly improved FMA/8-lane reduction orders (~1.0e-7),
                    # exact integer / WAV / PCM / Biquad / FLAC checksums must match strictly.
                    if name.startswith(("audio_", "flac_", "dsp_biquad")):
                        assert base_chk == new_chk, f"checksum mismatch on {name}: {base_chk} vs {new_chk}"
                    sp = base_us / max(1, new_us)
                    print(f"{name:<24} | {base_us:14,d} | {new_us:14,d} | {sp:8.2f}x")
                print()
            else:
                print("\n=== Wave 17 Benchmarks (median of 3 runs, x86-64 --release) ===")
                print(f"{'Benchmark':<24} | {'Time (us)':>14}")
                print("-" * 42)
                for name, (new_us, _) in new_res.items():
                    print(f"{name:<24} | {new_us:14,d}")
                print()
            passed += 1

    print(f"=== WAVE 17 SUITE COMPLETE: {passed} checks passed, 0 failed ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
