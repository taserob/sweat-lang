#!/usr/bin/env python3
"""Run the settings example through the keyboard, accessibility and terminal hosts."""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "examples/ui-settings"

# Instrument a disposable build only. The distributed example never exports
# these unredacted pixels, and its normal trace remains subject to policy.
FRAME_PROBE = """
    let before = std.rt.heap_alloc_count()
    let start = std.time.monotonic_ns()
    assert present_frame(inout self.runner, view, update, action)
    let elapsed = std.time.monotonic_ns() - start
    let allocs = std.rt.heap_alloc_count() - before
    let live = std.rt.heap_live_count()
    let idx = self.runner.frames
    let reused = self.runner.app.gpu.frames_reused
    let partial = self.runner.app.gpu.frames_partial
    println("FRAME {idx} {elapsed} {allocs} {live} {reused} {partial}")
    let pixels = self.runner.app.gpu.to_image().pixels
    let _ = std.fs.atomic_write_bytes("frame-{idx}.rgba", pixels) else panic("frame export")
"""


def compare_frames(compiler, work, runs):
    probe = work / "probe"
    shutil.copytree(APP / "src", probe / "src")
    manifest = json.loads((APP / "sweat.json").read_text())
    manifest["dependencies"]["sweat_ui"]["path"] = str(ROOT / "packages/sweat-ui")
    (probe / "sweat.json").write_text(json.dumps(manifest))
    main = probe / "src/main.swt"
    hook = "assert present_frame(inout self.runner, view, update, action)"
    source = main.read_text()
    assert source.count(hook) == 1
    main.write_text(source.replace(hook, FRAME_PROBE.strip()))
    exe = work / "settings-probe"
    run(compiler, "build", probe, "--release", "--no-cache", "-o", exe)
    for mode, count in (([], 13), (["--keyboard"], 16)):
        expected = None
        samples = {False: [], True: []}
        for iteration in range(runs):
            for cache in ((False, True) if iteration % 2 == 0 else (True, False)):
                cmd = [exe, *mode] + ([] if cache else ["--no-frame-cache"])
                result = subprocess.run(cmd, cwd=work, capture_output=True, text=True, timeout=60)
                assert result.returncode == 0, result
                rows = [tuple(map(int, line.split()[1:])) for line in result.stdout.splitlines()
                        if line.startswith("FRAME ")]
                assert [r[0] for r in rows] == list(range(1, count + 1))
                paths = [work / f"frame-{i}.rgba" for i, *_ in rows]
                if expected is None:
                    expected = [p.read_bytes() for p in paths]
                for p, reference in zip(paths, expected):
                    assert len(reference) == 688 * 532 * 4 and p.read_bytes() == reference, p
                    p.unlink()
                if cache:
                    assert rows[-1][4] > 0 and rows[-1][5] > 0, rows
                else:
                    assert rows[-1][4:] == (0, 0)
                samples[cache].append((sum(r[1] for r in rows), sum(r[2] for r in rows),
                                       max(r[3] for r in rows), *rows[-1][4:]))
        for cache, observations in samples.items():
            ns, allocs, peak, reused, partial = map(statistics.median, zip(*observations))
            print(f"settings: frames={count} cached={cache} presentation_ms={ns / 1e6:.3f}"
                  f" allocs={allocs} peak_live_at_frame_end={peak} reused={reused} partial={partial}")


def run(*args, env=None, expected=0):
    p = subprocess.run(args, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
                       env=env, timeout=120, text=True)
    assert p.returncode == expected, (args, p.returncode, p.stdout, p.stderr)
    return p.stdout


def scenario(command, work, keyboard):
    count = 16 if keyboard else 13
    mode = ["--keyboard"] if keyboard else []
    path = work / "trace.json"
    png = work / "initial.png"
    env = dict(os.environ, SWEAT_MCP_EXEC="1", SWEAT_MCP_READ_ONLY="0")
    out = run(*command, *mode, "--record", path, "--png", png, env=env)
    assert out.strip() == f"SETTINGS_OK frames={count} alerts=1 focus=104 pending=0", out
    raw = path.read_text()
    trace = json.loads(raw)
    assert trace["frame_count"] == count and len(trace["frames"]) == count
    assert not trace["truncated"] and trace["pending_events"] == 0
    assert not any(text in raw for text in ("東京", "とう", "Osaka", "Aria", "profile"))
    frames = trace["frames"]
    assert all(f["audit"]["valid"] and f["layout"]["valid"] for f in frames)
    assert all(not f["pixels"]["captured"] and not f["pixels"]["hash"] for f in frames)
    assert frames[0]["focused"] == 1 and frames[-1]["focused"] == 104
    timeout, = [f for f in frames if {"kind": "advance", "ms": 5000} in f["events"]]
    assert timeout["focused"] == 4
    assert any(n["role"] == "alert" and "timed out" in n["label"]
               for n in timeout["snapshot"]["nodes"])
    assert any(n["label"] == "Changes saved" for n in frames[-1]["snapshot"]["nodes"])
    image = png.read_bytes()
    assert image.startswith(b"\x89PNG\r\n\x1a\n")
    assert struct.unpack(">II", image[16:24]) == (688, 532)
    path.unlink()
    png.unlink()
    return raw, image


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--runs", type=int, default=1, help="frame comparison repetitions")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        work = Path(tmp)
        exe = work / "settings"
        run(compiler, "test", APP, "--no-cache", "--check-leaks")
        run(compiler, "build", APP, "--no-cache", "-o", exe)
        assert "INTERP" not in run("readelf", "-lW", exe)
        refused = work / "refused.json"
        for execute, readonly in (("0", "0"), ("1", "1")):
            env = dict(os.environ, SWEAT_MCP_EXEC=execute, SWEAT_MCP_READ_ONLY=readonly)
            run(exe, "--record", refused, env=env, expected=2)
            assert not refused.exists()
        run(exe, "--terminal", expected=1)
        no_display = dict(os.environ, WAYLAND_DISPLAY=str(work / "absent"))
        assert "Cannot run settings:" in run(exe, "--desktop", env=no_display, expected=1)
        run(exe, "--desktop", "--record", refused, expected=2)
        assert not refused.exists()
        baseline = [scenario([exe], work, mode) for mode in (False, True)]
        assert baseline[0][1] == baseline[1][1]
        for mode in (False, True):
            assert scenario([exe, "--no-frame-cache"], work, mode) == baseline[mode]
        run(compiler, "build", APP, "--no-cache", "--release", "--strip", "-o", exe)
        for mode in (False, True):
            assert scenario([exe], work, mode) == baseline[mode]
        print("settings: terminal, gated traces, keyboard, assistive actions and PNG parity passed")
        compare_frames(compiler, work, max(1, args.runs))
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu and os.uname().machine == "x86_64":
            run(compiler, "build", APP, "--no-cache", "--release", "--target", "aarch64-linux", "-o", exe)
            for mode in (False, True):
                assert scenario([qemu, exe], work, mode) == baseline[mode]
            print("settings: AArch64 traces and pixels match under QEMU")


if __name__ == "__main__":
    main()
