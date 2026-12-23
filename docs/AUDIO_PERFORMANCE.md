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

## Live duplex: capture -> `@realtime` DSP -> playback

`std.audio` streaming runs each device on its own audio thread and moves
frames through lock-free SPSC rings. The allocating convenience methods
(`AudioStream.pop_bytes`, `push_f32` earlier allocated a scratch buffer per
call) are fine for file-style feeding, but a live monitor path — capture,
process, play back — should never allocate, lock or syscall on the DSP
thread. `FrameRing` and `DuplexBridge` are that path:

- `DuplexBridge.new(cfg, ring_frames)` allocates a matched capture queue
  and playback queue up front (setup code; validates format, channels 1..=256,
  rate and size, returning `Option.none` instead of panicking).
- `FrameRing.pop_into` / `push_from` convert device-format frames to and
  from a caller-owned `[F32; DUPLEX_BLOCK_SAMPLES]` (2048 samples) without
  allocating: they copy bounded chunks through a stack scratch, return the
  partial frame count when the queue is empty/full (never block), and leave
  samples past the returned count untouched. `pop_bytes_into` /
  `push_bytes_from` do the same for device-format bytes
  (`[U8; DUPLEX_SCRATCH_BYTES]`), always in whole frames.
- `DuplexBridge.take_capture` pops and zero-fills any shortfall, counting
  `underruns` and `padded` silence frames; `put_playback` queues processed
  frames, counting `overruns` (dropped because playback was full) and
  `processed`. `pump` is the identity step (take + put with one buffer).
- All of these are `@realtime`: the compiler checks the whole call graph
  (E1901), so a DSP loop over the fixed block buffer with per-sample
  helpers such as `std.dsp.Biquad.process` is verified allocation-free.
  Calling the allocating `samples_to_bytes`, pushing a `List`, doing I/O,
  or taking a bridge by value is rejected at compile time.

The bridge handles deliberately have no `Drop`. `AudioStream` cannot appear
in an `@realtime` signature at all — its `Drop` stops the audio thread and
has the `io` effect, which the checker follows and rejects composite
handles for — while `FrameRing`/`DuplexBridge` are plain values naming ring
storage, so `@realtime fn tick(inout bridge: DuplexBridge, ...)` typechecks.
Ownership stays safe: queue fields are private (safe code cannot fabricate
a ring or a raw pointer), adoption revalidates config and capacity against
the negotiated PCM, and no `AudioBlock` or period-buffer pointer ever
crosses this API — buffers are the caller's fixed arrays, so nothing can go
stale after a callback returns. Keep the bridge alive while its streams
run and stop the streams first. SPSC discipline: exactly one producer and
one consumer per queue (capture thread -> DSP thread -> playback thread);
the bridge counters are touched only by the DSP thread.

```swt
use std.audio (AudioConfig, AudioStream, DuplexBridge, open_pcm, AUDIO_CAPTURE, AUDIO_PLAYBACK, AUDIO_FORMAT_S16_LE, DUPLEX_BLOCK_SAMPLES)
use std.io (println)
use std.rt (to_usize)

@realtime
fn tick(inout bridge: DuplexBridge, inout block: [F32; DUPLEX_BLOCK_SAMPLES], frames: Int) -> Int {
  let _got = bridge.take_capture(inout block, frames)
  var i = 0
  let n = frames * 2
  while i < n {
    block[to_usize(i)] = block[to_usize(i)] * 0.5f32
    i += 1
  }
  bridge.put_playback(block, 0, frames)
}

fn run_duplex() io fails IoError -> Unit {
  let cfg = AudioConfig.new(AUDIO_FORMAT_S16_LE, 2, 48000)
  var bridge = DuplexBridge.new(cfg, 8192) else panic("duplex bridge")
  let cap_pcm = open_pcm(0, 0, AUDIO_CAPTURE, cfg)?
  let play_pcm = open_pcm(0, 0, AUDIO_PLAYBACK, cfg)?
  var cap = AudioStream.capture_with_queue(cap_pcm, bridge.capture) else panic("capture config")
  var play = AudioStream.playback_with_queue(play_pcm, bridge.playback) else panic("playback config")
  (inout cap).request_realtime(80, true)
  (inout play).request_realtime(80, true)
  (inout cap).start()?
  (inout play).start()?
  var block: [F32; DUPLEX_BLOCK_SAMPLES] = [0.0f32; DUPLEX_BLOCK_SAMPLES]
  let period = cap.config().period_frames
  var steps = 0
  while steps < 480 {
    let _queued = tick(inout bridge, inout block, period)
    steps += 1
  }
  (inout cap).stop()
  (inout play).finish()?
  println("underruns={bridge.underruns} padded={bridge.padded} overruns={bridge.overruns} processed={bridge.processed}")
}

fn main() io -> Unit {
  match run_duplex() {
    .ok(_) {}
    .err(e) {
      println("audio: {e.code} {e.message}")
    }
  }
}
```

The wiring above needs real devices (card 0). The same bridge, queues and
`@realtime` tick run unchanged without hardware when a feeder stands in for
the capture thread and the playback queue is drained directly — this
example is exact and allocation-free (the test suite builds and runs it):

<!-- BEGIN duplex-example -->
```swt
use std.audio (AudioConfig, DuplexBridge, AUDIO_FORMAT_S16_LE, DUPLEX_BLOCK_SAMPLES)
use std.io (println)
use std.rt (heap_alloc_count, to_int, to_usize)

@realtime
fn tick(inout bridge: DuplexBridge, inout block: [F32; DUPLEX_BLOCK_SAMPLES], frames: Int) -> Int {
  let _got = bridge.take_capture(inout block, frames)
  var i = 0
  let n = frames * 2
  while i < n {
    block[to_usize(i)] = block[to_usize(i)] * 0.5f32
    i += 1
  }
  bridge.put_playback(block, 0, frames)
}

fn main() io -> Unit {
  let cfg = AudioConfig.new(AUDIO_FORMAT_S16_LE, 2, 48000)
  var bridge = DuplexBridge.new(cfg, 1024) else panic("duplex bridge")
  var capture: [F32; DUPLEX_BLOCK_SAMPLES] = [0.0f32; DUPLEX_BLOCK_SAMPLES]
  var block: [F32; DUPLEX_BLOCK_SAMPLES] = [0.0f32; DUPLEX_BLOCK_SAMPLES]
  var heard: [F32; DUPLEX_BLOCK_SAMPLES] = [0.0f32; DUPLEX_BLOCK_SAMPLES]
  capture[0usize] = 0.5f32
  capture[1usize] = -0.25f32
  capture[2usize] = 0.125f32
  capture[3usize] = -1.0f32
  let fed = bridge.capture.push_from(capture, 0, 2)
  let before = heap_alloc_count()
  let queued = tick(inout bridge, inout block, 4)
  let played = bridge.playback.pop_into(inout heard, 4)
  let allocs = heap_alloc_count() - before
  println("fed={fed} queued={queued} played={played} allocs={to_int(allocs)} underruns={bridge.underruns} padded={bridge.padded} overruns={bridge.overruns} processed={bridge.processed}")
  println("samples {heard[0usize]} {heard[1usize]} {heard[2usize]} {heard[3usize]} {heard[4usize]} {heard[5usize]} {heard[6usize]} {heard[7usize]}")
}
```
<!-- END duplex-example -->

Expected output:

```
fed=2 queued=4 played=4 allocs=0 underruns=1 padded=2 overruns=0 processed=4
samples 0.250000 -0.125000 0.062500 -0.500000 0.000000 0.000000 0.000000 0.000000
```

Two frames arrive, the drop from 2 captured frames to the requested 4 is one
underrun padded with two silence frames, the half-gain tick queues 4 frames,
and `heap_alloc_count` does not move. In live use the capture/playback audio
threads replace the feeder and the direct drain; the tick is the same code.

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

## Live loopback in an offline QEMU guest (opt-in)

The duplex tests above never open a device. `tests/test_audio_pcm_guest.py`
closes that gap without touching host audio: it boots a supplied x86-64
kernel in QEMU with an initramfs whose init loads `soundcore`, `snd`,
`snd-timer`, `snd-pcm` and `snd-aloop` from the supplied module tree, then
runs a Sweat program in the guest. The only sound card is the kernel's
virtual loopback; device 0 playback is cabled by `snd-aloop` to device 1
capture. The guest program adopts a `DuplexBridge` with
`AudioStream.playback_with_queue` / `capture_with_queue`, pushes a known
S16 stereo pattern (0.5, -0.25 per frame) into the playback queue and
checks the same frames arrive in the capture queue, then runs the
`@realtime` take/halve/put tick in a closed loop and checks the halved
pattern (0.25, -0.125), the stream and bridge counters, and that the tick
allocates nothing.

QEMU runs with `-audiodev none`, `-nic none`, no disk image and no device
passthrough. The host builds the guest binary without opening any audio
devices. The harness uses KVM when `/dev/kvm` is usable and TCG otherwise.

Use a trusted kernel image with matching modules, QEMU, a C compiler
with static libraries for the guest init, `cpio`, `gzip` and the module
decompressor (`zstd` or `xz` if needed). Without both environment
variables the test prints `SKIP` and exits 0:

```sh
release=$(uname -r)
SWEAT_AUDIO_GUEST_KERNEL="/usr/lib/modules/$release/vmlinuz" \
SWEAT_AUDIO_GUEST_MODULES="/usr/lib/modules/$release" \
python3 tests/test_audio_pcm_guest.py --compiler build/sweat-stage2
```

In a Linux x86-64 KVM run at 48 kHz, all 512 stereo frames returned
unchanged and the processing tick allocated nothing. The playback queue
ran empty seven times during the short pattern test. ALSA reported zero
capture or playback xruns. The test exercises real PCM ioctls and transfers
on a virtual device. Physical device latency, dropouts and host sound
servers need separate testing.

## Reproduction

Build the current compiler first. The basic checks need Python 3.
The optional benchmark uses `go` and `rustc` from PATH. The harness
runs ARM64 binaries with QEMU and the Wasm32 oscillator with Node when available.

```sh
make bootstrap
taskset -c 7 python3 tests/test_oscillator.py --compiler build/sweat-stage2 --bench
python3 tests/test_std_audio.py --compiler build/sweat-stage2
python3 tests/test_audio_duplex.py --compiler build/sweat-stage2
python3 tests/test_dsp.py --compiler build/sweat-stage2
```

The oscillator tests also compare 44,100 generated PCM samples against
Python's sine function. The largest observed error was 0.500 PCM units.
The tests exercise malformed public WAV structures and embedded NUL bytes
in filenames. Sample access checks that the format and frame count fit the
backing data before loading a value. An unreadable layout returns silence
from `sample` and an empty list from `to_f32`. Encoding rejects frame
counts that exceed the available data before multiplying by the frame size.
