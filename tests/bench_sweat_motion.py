"""Measure the 10 s TASE delivery profiles against one uncompressed 4K120 render.

Run after make smotion on a Vulkan host with 16 GB free under build/.
Pass --reference PATH to reuse a raw 3840x2160 YUV420p baseline.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
RENDER = [ROOT / "build/smotion", "render", "--scene", "tase", "--preset", "4k120",
          "--duration", "10"]
PROFILES = {
    "native": [],
    "compact": ["--compact"],
    "adaptive": ["--adaptive", "--enc-preset", "compact"],
    "rapid": ["--adaptive", "--compact", "--enc-preset", "rapid", "--crf", "25"],
    "detail": ["--adaptive", "--crf", "14"],
}
FRAMES = 1200
RAW_BYTES = FRAMES * 3840 * 2160 * 3 // 2


def capture_native(work):
    # Replace the encoder only for the reference. Keep the measured renders
    # on the ordinary CLI path, including audio synthesis and MP4 muxing.
    reference = work / "native.raw"
    sink = work / "ffmpeg"
    sink.write_text('#!/bin/sh\nfor output do :; done\ncat > "$output"\n')
    sink.chmod(0o700)
    env = dict(os.environ, PATH=str(work) + os.pathsep + os.environ["PATH"])
    subprocess.run([*RENDER, "--no-audio", "--out", reference], cwd=ROOT,
                   env=env, check=True, stdout=subprocess.DEVNULL)
    return reference


def validate(movie):
    data = subprocess.check_output(["ffprobe", "-v", "error", "-show_streams",
                                    "-of", "json", movie])
    video, audio = json.loads(data)["streams"]
    for stream, fields in [
        (video, dict(codec_name="h264", width=3840, height=2160, pix_fmt="yuv420p",
                     avg_frame_rate="120/1", nb_frames=str(FRAMES))),
        (audio, dict(codec_name="aac", channels=2, sample_rate="48000")),
    ]:
        for key, expected in fields.items():
            if stream.get(key) != expected:
                raise ValueError(f"{movie} has {key}={stream.get(key)}, expected {expected}")
        if float(stream["duration"]) != 10:
            raise ValueError(f"{movie} has incorrect {stream['codec_name']} duration")


def similarity(reference, movie):
    # Explicit frame indices prevent time-base rounding or repeated end
    # frames from affecting the score. Count the actual decoded pairs too.
    graph = ("[0:v]settb=1/120,setpts=N[a];[1:v]settb=1/120,setpts=N[b];"
             "[a][b]ssim=shortest=1:stats_file=-")
    run = subprocess.run(["ffmpeg", "-nostats", "-hide_banner", "-f", "rawvideo",
                          "-pix_fmt", "yuv420p", "-s", "3840x2160", "-framerate", "120",
                          "-i", reference, "-i", movie, "-lavfi", graph, "-an", "-f", "null", "-"],
                         text=True, capture_output=True, check=True)
    if len(re.findall(r"^n:", run.stdout, re.M)) != FRAMES:
        raise ValueError("SSIM requires all 1,200 decoded frame pairs")
    return float(re.search(r"SSIM Y:.* All:([0-9.]+)", run.stderr)[1])


def measure(work, reference, name):
    movie = work / (name + ".mp4")
    out = subprocess.check_output([*RENDER, *PROFILES[name], "--out", movie],
                                  text=True, cwd=ROOT)
    validate(movie)
    seconds = float(re.search(r"wall:\s+([0-9.]+)s", out)[1])
    gpu, memory = re.search(r"gpu:\s+([0-9.]+) ms/frame \(peak VRAM ([0-9.]+) MiB\)", out).groups()
    size = movie.stat().st_size
    score = similarity(reference, movie)
    return dict(profile=name, flags=PROFILES[name], seconds=seconds, bytes=size,
                gpu_ms=float(gpu), tracked_mib=float(memory), ssim=score,
                all_targets=seconds < 20 and size < 18_000_000 and float(memory) < 80 and score >= 0.990)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--profiles", nargs="+", choices=PROFILES, default=list(PROFILES))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as folder:
        work = Path(folder)
        required = (0 if args.reference else RAW_BYTES) + 256_000_000
        if shutil.disk_usage(work).free < required:
            parser.error(f"benchmark needs {required} free bytes in build/")
        reference = args.reference or capture_native(work)
        if reference.stat().st_size != RAW_BYTES:
            parser.error(f"expected {RAW_BYTES} bytes of raw 4K120 YUV420p")
        for profile in args.profiles:
            print(json.dumps(measure(work, reference, profile)), flush=True)


if __name__ == "__main__":
    main()
