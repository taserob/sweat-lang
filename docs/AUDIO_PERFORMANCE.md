# Sine synthesis and WAV safety

Use `std.dsp.SineOscillator` for a repeating tone. Keep one oscillator per voice
and advance it once per frame, copying the result to each output channel.
The constructor takes a finite positive sample rate in Hz and a frequency
from zero up to, but excluding, half the rate. It returns `Option.none` on
invalid input.

```sweat
use std.dsp (SineOscillator)
use std.rt (to_f32)

@realtime
fn tone(inout voice: SineOscillator) -> F32 {
  to_f32(0.1 * voice.next_sample())
}
```

Create the voice with `SineOscillator.new(48000.0, 440.0)`. The first
sample is zero. `set_frequency(880.0)` changes the pitch while preserving
phase. `set_phase(0.25)` positions the next sample at the positive peak.
Phase is measured in turns and wraps modulo one. Both setters return
false on invalid input and preserve the previous state.

The oscillator rotates a pair of F64 values by a precomputed angle per
sample. Every 1,024 samples a single Newton step corrects amplitude drift.
Construction, both setters and sample generation are checked with
`@realtime`. The regression fixture checks the heap allocation counter,
compares output with direct sine calculations through 4.8 million frames,
and exercises near-zero and near-Nyquist frequencies.

## Generate 128 samples at a time

For sustained notes, `SineBlock128` stores 128 sine offsets and 128 cosine
offsets in 2 KiB of fixed arrays. Each call combines them with the starting
phase to render 128 consecutive F64 samples, then advances the phase by 128
frames. The compiler can mix the two phase tables in one SIMD pass.
The default x86-64 build unrolls the sum of squares while preserving
the order of additions.
The output is caller-owned. Construction, retuning, phase resets and rendering
are allocation-free and checked with `@realtime`.

```sweat
use std.dsp (SineBlock128)

@realtime
fn render_period(inout voice: SineBlock128, inout output: [F64; 128]) {
  voice.render(inout output)
}
```

Create a block voice with `SineBlock128.new(48000.0, 440.0)`. Both oscillator
types use the same phase and frequency conventions. Each block retune
rebuilds the two offset tables, so prefer the scalar oscillator for
sample-by-sample pitch changes. Rendering advances a full block even when
you consume only part of the result. Save any unused samples if you need
to continue the same stream.

[The tone example](../examples/tone/src/main.swt) uses block rendering for
WAV output and the scalar oscillator for the ALSA callback. The callback
restores phase from the starting frame of each period. The example rejects
frequencies at or above Nyquist and WAV sizes that cannot fit a mono 16-bit
RIFF file. It still buffers the entire WAV in memory. For playback, use
`--play` to render one period at a time.

## Kernel comparison

On Linux x86-64 with a Ryzen 9 8945HX pinned to CPU 7, the median of nine timed runs
after one warmup was as follows. Each run generated 4,800,000 samples at
440 Hz and a 48 kHz rate, summing squared amplitudes and checking the
rounded total. The harness rotates run order and excludes process startup,
oscillator and table setup, PCM conversion and device or file I/O.

| Implementation | Median ns per sample |
|---|---:|
| Sweat direct sine per sample | 64.037 |
| Sweat SineOscillator | 3.768 |
| Go 1.27.1 scalar recurrence | 1.349 |
| Rust 1.100.1 scalar recurrence, `-O` | 1.649 |
| Rust 1.100.1 scalar recurrence, `-O -C target-cpu=native` | 1.424 |
| Sweat SineBlock128, `--release` | 0.662 |
| Go 1.27.1 block | 1.177 |
| Rust 1.100.1 block, `-O` | 0.782 |
| Rust 1.100.1 block, `-O -C target-cpu=native` | 0.515 |
| Sweat SineBlock128, `--release --fast-math` | 0.194 |

The scalar Sweat loop was 17× faster than direct sine. The standard
release block path outperformed both Rust scalar builds and the Go scalar loop and the default
Rust block build. CPU-tuned Rust led the strict block comparison.
Sweat had the lowest median with opt-in `--fast-math`, which permits the
compiler to reorder floating-point additions when summing energy. The Rust
runs retained their default floating-point rules. Small differences can
vary with CPU load.

All block implementations rendered 37,500 blocks and summed the squares
of every output sample within each block. The Sweat regression suite also
checks every 440 Hz block sample against the scalar source with an absolute
tolerance of 1e-8, both with and without `--fast-math`. These measurements
describe synthesis throughput only. They cannot predict device latency or
audio dropouts.

## Reproduction

Build the current compiler first. The basic checks need Python 3.
The optional benchmark uses `go` and `rustc` from PATH. The harness
runs ARM64 binaries with QEMU and the Wasm32 oscillator with Node when available.

```sh
make bootstrap
taskset -c 7 python3 tests/test_oscillator.py --compiler build/sweat-stage2 --bench
python3 tests/test_std_audio.py --compiler build/sweat-stage2
python3 tests/test_dsp.py --compiler build/sweat-stage2
```

The oscillator tests also compare 44,100 generated PCM samples against
Python's sine function. The largest observed error was 0.500 PCM units.
The tests exercise malformed public WAV structures and embedded NUL bytes
in filenames. Sample access checks that the format and frame count fit the
backing data before loading a value. An unreadable layout returns silence
from `sample` and an empty list from `to_f32`. Encoding rejects frame
counts that exceed the available data before multiplying by the frame size.
