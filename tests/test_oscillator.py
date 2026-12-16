"""Sine source regression checks and optional same-kernel Go/Rust measurements."""
import argparse
import math
import os
from pathlib import Path
import shutil
import statistics
import struct
import subprocess
import tempfile
import wave

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests/fixtures/dsp"

RUST = """
use std::time::Instant;
fn main() {
    let (ds, dc) = (std::f64::consts::TAU * (440.0 / 48000.0)).sin_cos();
    let (mut s, mut c) = (0.0, 1.0);
    let mut remaining = 1024i64;
    let mut energy = 0.0;
    let start = Instant::now();
    for _ in 0..4800000 {
        let sample = s;
        s = sample * dc + c * ds;
        c = c * dc - sample * ds;
        remaining -= 1;
        if remaining == 0 {
            let k = 1.5 - 0.5 * (s * s + c * c);
            s *= k;
            c *= k;
            remaining = 1024;
        }
        energy += sample * sample;
    }
    let elapsed = start.elapsed();
    println!("{} {}", elapsed.as_nanos(), (energy * 1000.0 + 0.5) as i64);
}
"""

GO = """
package main
import ("fmt"; "math"; "time")
func main() {
    ds, dc := math.Sincos(2 * math.Pi * (440.0 / 48000.0))
    s, c := 0.0, 1.0
    remaining := 1024
    energy := 0.0
    start := time.Now()
    for i := 0; i < 4800000; i++ {
        sample := s
        s = sample * dc + c * ds
        c = c * dc - sample * ds
        remaining--
        if remaining == 0 {
            k := 1.5 - 0.5 * (s * s + c * c)
            s *= k
            c *= k
            remaining = 1024
        }
        energy += sample * sample
    }
    elapsed := time.Since(start)
    fmt.Println(elapsed.Nanoseconds(), int64(energy * 1000.0 + 0.5))
}
"""


RUST_BLOCK = """
use std::time::Instant;
fn main() {
    let angle = std::f64::consts::TAU * (440.0 / 48000.0);
    let (ds, dc) = angle.sin_cos();
    let mut sine = [0.0; 128];
    let mut cosine = [0.0; 128];
    let (mut s, mut c) = (0.0, 1.0);
    for i in 0..128 {
        sine[i] = s;
        cosine[i] = c;
        (s, c) = (s * dc + c * ds, c * dc - s * ds);
    }
    let (ds, dc) = (angle * 128.0).sin_cos();
    let (mut s, mut c) = (0.0, 1.0);
    let mut out = [0.0; 128];
    let mut energy = 0.0;
    let start = Instant::now();
    for _ in 0..37500 {
        for i in 0..128 {
            out[i] = sine[i] * c;
        }
        for i in 0..128 {
            out[i] += cosine[i] * s;
        }
        let (ns, nc) = (s * dc + c * ds, c * dc - s * ds);
        let k = 1.5 - 0.5 * (ns * ns + nc * nc);
        (s, c) = (ns * k, nc * k);
        energy += out.iter().map(|x| x * x).sum::<f64>();
    }
    let elapsed = start.elapsed();
    println!("{} {}", elapsed.as_nanos(), (energy * 1000.0 + 0.5) as i64);
}
"""

GO_BLOCK = """
package main
import ("fmt"; "math"; "time")
func main() {
    angle := 2 * math.Pi * (440.0 / 48000.0)
    ds, dc := math.Sincos(angle)
    var sine, cosine, out [128]float64
    s, c := 0.0, 1.0
    for i := range sine {
        sine[i], cosine[i] = s, c
        s, c = s * dc + c * ds, c * dc - s * ds
    }
    ds, dc = math.Sincos(angle * 128.0)
    s, c = 0.0, 1.0
    energy := 0.0
    start := time.Now()
    for block := 0; block < 37500; block++ {
        for i := range out {
            out[i] = sine[i] * c
        }
        for i := range out {
            out[i] += cosine[i] * s
        }
        ns, nc := s * dc + c * ds, c * dc - s * ds
        k := 1.5 - 0.5 * (ns * ns + nc * nc)
        s, c = ns * k, nc * k
        sum := 0.0
        for i := range out {
            x := out[i]
            sum += x * x
        }
        energy += sum
    }
    elapsed := time.Since(start)
    fmt.Println(elapsed.Nanoseconds(), int64(energy * 1000.0 + 0.5))
}
"""


def run(*args, **kw):
    return subprocess.check_output(args, text=True, timeout=120, **kw).strip()


def build(compiler, src, exe, *flags):
    run(compiler, "build", src, "--human", "--no-cache", "-o", exe, *flags)


def regression(compiler, work):
    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    for name, flags in [("debug", ["--no-opt"]), ("release", ["--release"]),
                        ("arm64", ["--release", "--target", "aarch64-linux"])]:
        exe = work / name
        build(compiler, FIX / "oscillator.swt", exe, *flags)
        if name == "arm64" and not qemu:
            print("ARM64 compiled, execution skipped without QEMU")
            continue
        cmd = [qemu, exe] if name == "arm64" else [exe]
        assert run(*cmd) == "ok"
        build(compiler, FIX / "wav_bounds.swt", exe, *flags)
        sentinel = work / "untouched.wav"
        run(*cmd, sentinel)
        assert not sentinel.exists()
        print(f"{name} passed phase, tuning, drift, allocation and WAV bounds checks")

    fast = work / "fast"
    build(compiler, FIX / "oscillator.swt", fast, "--release", "--fast-math")
    assert run(fast) == "ok"
    print("Fast-math oscillator passed the same per-sample checks")

    wasm = work / "osc.wasm"
    build(compiler, FIX / "oscillator.swt", wasm, "--target", "wasm32", "--release")
    if shutil.which("node"):
        runner = """
        const {WASI} = require('node:wasi');
        const mod = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
        const wasi = new WASI({version: 'preview1', returnOnExit: true});
        process.exitCode = wasi.start(new WebAssembly.Instance(mod, wasi.getImportObject()));
        """
        assert run("node", "--no-warnings", "-e", runner, wasm) == "ok"
        print("Wasm32 oscillator passed under WASI")
    else:
        print("Wasm32 compiled, execution skipped without Node")

    tone = work / "tone"
    out = work / "test.wav"
    build(compiler, ROOT / "examples/tone", tone, "--release")
    for option, value in [("--freq", "24000"), ("--rate", "9"*400), ("--seconds", "50000")]:
        rc = subprocess.run([tone, "--out", out, option, value], timeout=5, capture_output=True)
        assert rc.returncode == 2 and not out.exists()
    run(tone, "--out", out, "--freq", "997.5", "--seconds", "1", "--rate", "44100")
    with wave.open(str(out)) as f:
        assert (f.getnchannels(), f.getframerate(), f.getnframes(), f.getsampwidth()) == (1, 44100, 44100, 2)
        samples = struct.unpack("<44100h", f.readframes(44100))
    maximum = max(abs(x - 3276.8 * math.sin(math.tau * 997.5 * i / 44100)) for i, x in enumerate(samples))
    assert maximum < 1, maximum
    print(f"WAV generation passed, maximum PCM error {maximum:.3f} LSB")


def benchmark(compiler, work):
    sweat = work / "sine"
    build(compiler, FIX / "oscillator_bench.swt", sweat, "--release")
    rust, go = work / "reference.rs", work / "reference.go"
    rust.write_text(RUST)
    go.write_text(GO)
    print(run("rustc", "--version"), run("go", "version"))
    run("rustc", "-O", rust, "-o", work / "rs")
    run("rustc", "-O", "-C", "target-cpu=native", rust, "-o", work / "rs-scalar-native")
    run("go", "build", "-o", work / "golang", go, env=dict(os.environ, CGO_ENABLED="0"))
    jobs = [("Sweat direct", [sweat, "direct"]), ("Sweat", [sweat]),
            ("Go", [work / "golang"]), ("Rust", [work / "rs"]),
            ("Rust native", [work / "rs-scalar-native"])]
    measure(jobs)
    block = FIX / "oscillator_block_bench.swt"
    build(compiler, block, work / "block", "--release")
    build(compiler, block, work / "block-fast", "--release", "--fast-math")
    rust.write_text(RUST_BLOCK)
    go.write_text(GO_BLOCK)
    run("rustc", "-O", rust, "-o", work / "rs-block")
    run("rustc", "-O", "-C", "target-cpu=native", rust, "-o", work / "rs-native")
    run("go", "build", "-o", work / "go-block", go, env=dict(os.environ, CGO_ENABLED="0"))
    measure([("Sweat block", [work / "block"]), ("Go block", [work / "go-block"]),
             ("Rust block", [work / "rs-block"]), ("Rust block native", [work / "rs-native"]),
             ("Sweat block fast-math", [work / "block-fast"])])


def measure(jobs):
    results = {name: [] for name, _ in jobs}
    for i in range(10):
        offset = i % len(jobs)
        for name, cmd in jobs[offset:] + jobs[:offset]:
            ns, energy = map(int, run(*cmd).split())
            assert ns > 0 and energy == 2400000000, (name, ns, energy)
            if i:
                results[name].append(ns)
    for name, samples in results.items():
        print(f"{name}: {statistics.median(samples)/4800000:.3f} ns/sample, raw ns {samples}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--bench", action="store_true", help="also compare local Go and Rust builds")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions required")
    with tempfile.TemporaryDirectory() as tmp:
        regression(args.compiler.resolve(), Path(tmp))
        if args.bench:
            benchmark(args.compiler.resolve(), Path(tmp))
