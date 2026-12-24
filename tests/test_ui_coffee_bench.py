#!/usr/bin/env python3
"""Coffee-equivalent Sweat-UI benchmark harness (Linux measurements only).

Builds ``packages/sweat-ui/bench/coffee`` with the specified Sweat compiler,
measures clean release build time, 1-line incremental rebuild time, stripped
binary size, idle wakeups/s via ``/proc/<pid>/status`` voluntary_ctxt_switches
over 2.0 s, active spinner wakeups/s, launch/feed peak RSS (VmHWM), all seven
workload screens (typing, feed_scroll, grid_scroll, spinner, resize, search,
tab_switch), steady-state heap allocations/frame, dirty damage pixel ratio,
input-to-present p50/p99 latency, FPS, frames >12.5 ms, plus paint_damage(1000)
and TextInputState mid-buffer edit cost.

Does NOT fabricate macOS power (mW) metrics on Linux.

Usage:
    python3 tests/test_ui_coffee_bench.py --compiler build/sweat-stage2 [--assert-wave1] [--json-out path]
"""

import argparse
import json
import os
import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCH_PKG = ROOT / "packages/sweat-ui/bench/coffee"


def read_proc_field(pid, key):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith(key):
                return int(line.split()[1])
    except FileNotFoundError:
        return None
    return None


def measure_idle_wakeups(binary, duration_s=2.0):
    proc = subprocess.Popen(
        [str(binary), "idle"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        line = proc.stdout.readline()
        assert "IDLE_READY" in line, f"idle ready failed: {line!r} err={proc.stderr.read()!r}"
        # Allow initial frame presentation to settle before sampling.
        time.sleep(0.35)
        sw0 = read_proc_field(proc.pid, "voluntary_ctxt_switches:")
        t0 = time.monotonic()
        time.sleep(duration_s)
        sw1 = read_proc_field(proc.pid, "voluntary_ctxt_switches:")
        dt = time.monotonic() - t0
        alive = proc.poll() is None
        assert sw0 is not None and sw1 is not None and alive, (
            f"idle process exited unexpectedly: rc={proc.returncode} err={proc.stderr.read()!r}"
        )
        return round((sw1 - sw0) / dt, 2), sw1 - sw0, round(dt, 3)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def run_json_lines(cmd, timeout=180):
    p = subprocess.run([str(c) for c in cmd], cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    assert p.returncode == 0, f"cmd failed rc={p.returncode}: {cmd}\n{p.stdout}\n{p.stderr}"
    rows = []
    for line in p.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            rows.append(json.loads(line))
    return rows


def measure_builds(compiler, work):
    exe = work / "coffee-bench"
    t0 = time.monotonic()
    p = subprocess.run(
        [str(compiler), "build", str(BENCH_PKG), "--no-cache", "--release", "--strip", "-o", str(exe)],
        cwd=ROOT, capture_output=True, text=True, timeout=300,
    )
    clean_s = time.monotonic() - t0
    assert p.returncode == 0, f"clean build failed:\n{p.stdout}\n{p.stderr}"
    size_bytes = exe.stat().st_size

    # 1-line incremental rebuild in a disposable copy sharing the repo sweat_ui path.
    inc_pkg = work / "inc-coffee"
    shutil.copytree(BENCH_PKG, inc_pkg)
    manifest = json.loads((inc_pkg / "sweat.json").read_text())
    manifest["dependencies"]["sweat_ui"]["path"] = str(ROOT / "packages/sweat-ui")
    (inc_pkg / "sweat.json").write_text(json.dumps(manifest))
    cache_dir = work / "inc-cache"
    inc_exe = work / "inc-bench"
    warm = subprocess.run(
        [str(compiler), "build", str(inc_pkg), "--release", "--strip", "--cache-dir", str(cache_dir), "-o", str(inc_exe)],
        cwd=ROOT, capture_output=True, text=True, timeout=300,
    )
    assert warm.returncode == 0, f"warm build failed:\n{warm.stdout}\n{warm.stderr}"
    main_swt = inc_pkg / "src/main.swt"
    main_swt.write_text(main_swt.read_text() + "\n// 1-line incremental rebuild probe\n")
    t1 = time.monotonic()
    inc = subprocess.run(
        [str(compiler), "build", str(inc_pkg), "--release", "--strip", "--cache-dir", str(cache_dir), "-o", str(inc_exe)],
        cwd=ROOT, capture_output=True, text=True, timeout=300,
    )
    inc_s = time.monotonic() - t1
    assert inc.returncode == 0, f"incremental build failed:\n{inc.stdout}\n{inc.stderr}"
    return exe, {
        "clean_release_build_s": round(clean_s, 3),
        "incremental_1line_build_s": round(inc_s, 3),
        "stripped_binary_bytes": size_bytes,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--assert-wave1", action="store_true")
    parser.add_argument("--idle-seconds", type=float, default=2.0)
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    if platform.system() != "Linux":
        print("coffee bench: skipped (/proc/self/status metering is Linux-only)")
        return

    with tempfile.TemporaryDirectory(prefix="sweat-coffee-bench-") as tmp:
        work = Path(tmp)
        exe, build_metrics = measure_builds(compiler, work)
        screens = run_json_lines([exe, "all"])
        by_screen = {r["screen"]: r for r in screens}
        launch_rss = run_json_lines([exe, "launch_rss"])[0]
        spinner_run = run_json_lines([exe, "spinner_run"])[0]
        paint_dmg = run_json_lines([exe, "paint_dmg"])[0]
        edit_rows = run_json_lines([exe, "edit_buf"])
        edit_buf = edit_rows[0]
        edit_buf_buffered = edit_rows[1] if len(edit_rows) > 1 else None
        steady_reuse = run_json_lines([exe, "steady_reuse"])[0]
        idle_hz, idle_sw, idle_dt = measure_idle_wakeups(exe, args.idle_seconds)

    report = {
        "platform": platform.platform(),
        "power_note": "No macOS power (mW) measurement on Linux; wakeups/s via /proc voluntary_ctxt_switches.",
        "build": build_metrics,
        "idle": {
            "wakeups_per_s": idle_hz,
            "voluntary_ctxt_switches": idle_sw,
            "duration_s": idle_dt,
        },
        "spinner_run": spinner_run,
        "launch_rss_kib": launch_rss["peak_rss_kib"],
        "feed_rss_kib": by_screen["feed_scroll"]["peak_rss_kib"],
        "steady_reuse": steady_reuse,
        "paint_damage_1000": paint_dmg,
        "edit_buf_400": edit_buf,
        "edit_buf_buffered_400": edit_buf_buffered,
        "screens": by_screen,
    }

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n")

    print(f"build: clean={build_metrics['clean_release_build_s']}s inc={build_metrics['incremental_1line_build_s']}s size={build_metrics['stripped_binary_bytes']} B")
    print(f"idle: {idle_hz} wakeups/s ({idle_sw} voluntary ctxt switches over {idle_dt}s)")
    print(f"spinner_run: frames={spinner_run['frames']} fps={spinner_run['fps']} wakeups/s={spinner_run['wakeups_per_s']} ctxt_switches={spinner_run['ctxt_switches']}")
    print(f"rss: launch={launch_rss['peak_rss_kib']} KiB feed={by_screen['feed_scroll']['peak_rss_kib']} KiB")
    print(f"steady_reuse: allocs/frame={steady_reuse['allocs_per_frame']} reused={steady_reuse['reused']}/40 per_frame={steady_reuse['per_frame_us']} us")
    print(f"paint_damage(1000): per_call={paint_dmg['per_call_us']} us total={paint_dmg['total_us']} us allocs={paint_dmg['allocs']}")
    print(f"edit_buf(400 mid inserts on 4 KiB): total={edit_buf['total_us']} us allocs={edit_buf['allocs']} final_len={edit_buf['final_len']}")
    if edit_buf_buffered is not None:
        print(f"edit_buf_buffered(400 mid inserts on 4 KiB): total={edit_buf_buffered['total_us']} us allocs={edit_buf_buffered['allocs']} final_len={edit_buf_buffered['final_len']}")
    print(f"{'screen':<12} {'p50_ms':>7} {'p99_ms':>7} {'fps':>6} {'>12.5ms':>7} {'alloc/f':>8} {'act_dmg%':>8} {'scn_dmg%':>8} {'re/pa/rd':>10}")
    for name in ("typing", "feed_scroll", "grid_scroll", "spinner", "resize", "search", "tab_switch"):
        r = by_screen[name]
        print(
            f"{name:<12} {r['p50_us']/1000.0:>7.2f} {r['p99_us']/1000.0:>7.2f} {r['fps']:>6} "
            f"{r['over_12_5ms']:>7} {r['allocs_per_frame']:>8} {r['actual_damage_pct']:>8.2f} "
            f"{r['scene_damage_pct']:>8.2f} {r['reused']}/{r['partial']}/{r['rendered']:>4}"
        )
    print(f"note: {report['power_note']}")

    if args.assert_wave1:
        assert idle_hz == 0.0, f"expected 0.0 idle wakeups/s, got {idle_hz}"
        assert spinner_run["wakeups_per_s"] <= 120.0, f"spinner spin-looping: {spinner_run}"
        assert steady_reuse["reused"] == 40, f"steady frames not reused: {steady_reuse}"
        assert by_screen["typing"]["actual_damage_pct"] < 15.0, f"typing damage too high: {by_screen['typing']}"
        assert by_screen["spinner"]["actual_damage_pct"] < 2.0, f"spinner damage too high: {by_screen['spinner']}"
    print("COFFEE_BENCH_OK")


if __name__ == "__main__":
    main()
