"""Paired CPU frustum culling timings. Requires rustc and go on PATH."""
import argparse
import statistics
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/frustum_bench.swt"

RUST = """
use std::time::Instant;

fn main() {
    let scene: Vec<[f32; 4]> = (0..65536).map(|i| [
        ((i * 317) % 251 - 125) as f32, ((i * 167) % 241 - 120) as f32,
        ((i * 479) % 223 - 186) as f32, 1.5,
    ]).collect();
    let mut planes: [[f32; 4]; 6] = [
        [0.8, 0., -0.6, 0.], [-0.8, 0., -0.6, 0.],
        [0., 0.8, -0.6, 0.], [0., -0.8, -0.6, 0.],
        [0., 0., -1., -1.], [0., 0., 1., 128.],
    ];
    let mut visible = 0;
    let start = Instant::now();
    for frame in 0..32 {
        planes[5][3] = 128. + frame as f32;
        'object: for &[x, y, z, r] in &scene {
            for &[a, b, c, d] in &planes {
                if a*x + b*y + c*z + d < -r { continue 'object; }
            }
            visible += 1;
        }
    }
    let elapsed = start.elapsed().as_nanos();
    println!("{} {}", visible, elapsed);
}
"""
GO = """
package main
import ("fmt"; "time")

func main() {
    scene := make([][4]float32, 65536)
    for i := range scene {
        scene[i] = [4]float32{float32((i*317)%251-125), float32((i*167)%241-120),
            float32((i*479)%223-186), 1.5}
    }
    planes := [6][4]float32{
        {0.8, 0, -0.6, 0}, {-0.8, 0, -0.6, 0},
        {0, 0.8, -0.6, 0}, {0, -0.8, -0.6, 0},
        {0, 0, -1, -1}, {0, 0, 1, 128},
    }
    visible := 0
    start := time.Now()
    for frame := 0; frame < 32; frame++ {
        planes[5][3] = 128 + float32(frame)
    object:
        for _, s := range scene {
            for _, p := range planes {
                if p[0]*s[0] + p[1]*s[1] + p[2]*s[2] + p[3] < -s[3] { continue object }
            }
            visible++
        }
    }
    elapsed := time.Since(start).Nanoseconds()
    fmt.Println(visible, elapsed)
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat")
    parser.add_argument("--baseline-compiler", type=Path)
    parser.add_argument("--rounds", type=int, default=7)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("rounds must be positive")
    with tempfile.TemporaryDirectory(prefix="frustum-") as tmp:
        d = Path(tmp)
        (d / "cull.rs").write_text(RUST)
        (d / "cull.go").write_text(GO)
        subprocess.run(["rustc", "-O", d / "cull.rs", "-o", d / "rust"], check=True, timeout=120)
        subprocess.run(["go", "build", "-o", d / "go", d / "cull.go"], check=True, timeout=120)
        subprocess.run(["rustc", "-O", "-C", "target-cpu=native", d / "cull.rs", "-o", d / "rust-native"],
                       check=True, timeout=120)
        names = ["rust", "rust-native", "go"]
        for name, compiler in [("sweat", args.compiler), ("baseline", args.baseline_compiler)]:
            if compiler:
                subprocess.run([compiler.resolve(), "build", FIXTURE, "--no-cache", "--release",
                                "--human", "-o", d / name], check=True, timeout=120)
                names.append(name)
        # Change only the inner loop. Preserve the exact scene, 32 camera
        # updates, clock boundaries, heap check and checksum of the scalar run.
        scalar = FIXTURE.read_text()
        loop = """    for i in 0usize..scene.len() {
      if f.intersects_sphere(scene[i]) { visible += 1 }
    }"""
        if scalar.count(loop) != 1:
            raise ValueError("unexpected scalar benchmark loop")
        batch = scalar.replace(loop, "    visible += to_int(f.count_visible_spheres(scene))")
        (d / "batch.swt").write_text(batch.replace("to_f32, heap_alloc_count", "to_f32, to_int, heap_alloc_count"))
        subprocess.run([args.compiler.resolve(), "build", d / "batch.swt", "--no-cache", "--release",
                        "--human", "-o", d / "batch"], check=True, timeout=120)
        names.append("batch")
        samples = {name: [] for name in names}
        for iteration in range(args.rounds + 1):
            for name in names:
                data = subprocess.check_output([d / name], text=True, timeout=30)
                visible, elapsed = map(int, data.split())
                if visible != 378123 or elapsed <= 0:
                    raise ValueError(f"{name} returned {data!r}")
                if iteration:
                    samples[name].append(elapsed)
            names = names[1:] + names[:1]
        for name, times in samples.items():
            print(f"{name}: {statistics.median(times)/1e6:.3f} ms median, "
                  f"{min(times)/1e6:.3f}..{max(times)/1e6:.3f} ms, 378123 visible")


if __name__ == "__main__":
    main()
