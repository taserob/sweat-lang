# `audio-dsp` (`packages/audio-dsp`)

`@realtime`-verified (`E1901`), 100% `@forbid(unsafe)`, zero-libc audio DSP engine for Sweat. Every audio-callback DSP processing function (`process_sample`, `process_block`, `Biquad.process`, `AudioMixer.mix`, `SpatialPanner.process`, `Resampler.process`, `SynthVoice.render`, `fft_inplace`, `ifft_inplace`) is annotated `@realtime` and statically proved by the Sweat compiler to perform **0 heap allocations, 0 frees, 0 locks, 0 blocking operations, and 0 syscalls**.

## Modules

- `audio_dsp.biquad`: Audio EQ Cookbook IIR biquad filters (`LowPass`, `HighPass`, `BandPass`, `Notch`, `PeakEq`, `LowShelf`, `HighShelf`), Direct Form II Transposed processing with denormal/NaN flushing, analytical frequency-response magnitude/dB evaluation, and `StereoBiquad`.
- `audio_dsp.fft`: Zero-allocation in-place radix-2 Cooley-Tukey `fft_inplace` / `ifft_inplace` (up to 1024-point power-of-two frames), Hann/Hamming/Blackman/Rectangular windows, magnitude & dB spectra, and peak-bin frequency lookup.
- `audio_dsp.resampler`: Zero-allocation streaming block sample-rate `Resampler` supporting Linear and 4-point Hermite cubic interpolation with seamless cross-block history continuity.
- `audio_dsp.spatial`: 3D `SpatialPanner` with `Inverse` / `Linear` / `Exponential` distance rolloff, equal-power azimuth stereo panning, spherical-head Woodworth ITD fractional delay lines, and Doppler pitch shift.
- `audio_dsp.synth`: `@realtime` `SynthVoice` (`Sine`, `Saw`, `Square`, `Triangle` oscillators + AR envelope + optional biquad) and inline `MonoBlock` / `StereoBlock` fixed-size audio buffers (`DSP_BLOCK_SIZE = 128`).
- `audio_dsp.mixer`: Multi-bus lock-free `AudioMixer` (8 stereo buses with gain/pan/mute/solo, peak & RMS metering, `BrickwallLimiter` + smooth soft-clipper with NaN/Inf sanitization) and lock-free SPSC `AudioCommandRing` backed by `std.ring.RingBuf`.
- `audio_dsp.output`: Zero-libc `AudioOutput` supporting Linux ALSA PCM `/dev/snd/pcmC*D*p` ioctls via `std.audio` with automatic detection & graceful fallback, deterministic `@realtime` `NullAudioSink`, `BufferAudioSink`, and RIFF/WAVE export.
- `audio_dsp`: Composable `@realtime` `DspGraph` (`process_sample`, `process_block`) and unified re-exports.

## Verification

```sh
./build/sweat-stage2 check packages/audio-dsp
./build/sweat-stage2 lint packages/audio-dsp --deny-warnings
./build/sweat-stage2 safety-audit packages/audio-dsp --strict
./build/sweat-stage2 test packages/audio-dsp --check-leaks --report-allocs
./build/sweat-stage2 test packages/audio-dsp --filter steady_state --max-allocs 0
```
