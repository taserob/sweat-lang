#!/usr/bin/env python3
"""Parity tests & head-to-head benchmark: Rust tase-browser vs Sweat tase-browser."""

import json
import os
import shutil
import socket
import stat
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SWEAT_COMPILER = Path(os.environ.get("SWEAT_BIN", str(ROOT / "build/sweat-stage2")))
SWEAT_PKG = ROOT / "examples/tase-browser"
RUST_BIN = Path(os.environ.get("TASE_BROWSER_RUST_BIN", ROOT.parent / "taseos/target/release/tase-browser"))

MOCK_ENGINE_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts("Chromium 158.0.8127.88 TaseOS");
        return 0;
    }
    const char *dump = getenv("MOCK_DUMP");
    if (dump && dump[0] == '1') {
        for (int i = 0; i < argc; i++) {
            printf("ARG:%s\n", argv[i]);
        }
        const char *keys[] = {
            "CHROME_WRAPPER", "CHROMIUM_FLAGS", "CHROMIUM_USER_FLAGS",
            "CHROME_VERSION_EXTRA", "CHROME_DESKTOP", "GTK_THEME",
            "FONTCONFIG_FILE", "GTK_MODULES"
        };
        for (size_t i = 0; i < sizeof(keys)/sizeof(keys[0]); i++) {
            const char *v = getenv(keys[i]);
            printf("ENV:%s=%s\n", keys[i], v ? v : "<UNSET>");
        }
    }
    return 0;
}
"""

# Native posix_spawn + wait4 benchmark runner so child ru_maxrss, ru_minflt,
# and wall-clock latency have ZERO Python fork() RSS/CoW/latency pollution.
BENCH_RUNNER_C = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    int warmup = atoi(argv[1]);
    int iters = atoi(argv[2]);
    char **cmd = &argv[3];

    int devnull = open("/dev/null", O_RDWR);
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, devnull, 1);
    posix_spawn_file_actions_adddup2(&fa, devnull, 2);

    for (int i = 0; i < warmup + iters; i++) {
        pid_t pid = 0;
        uint64_t t0 = now_ns();
        int r = posix_spawn(&pid, cmd[0], &fa, NULL, cmd, environ);
        if (r != 0) return 3;
        int status = 0;
        struct rusage ru;
        if (wait4(pid, &status, 0, &ru) < 0) return 4;
        uint64_t t1 = now_ns();
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "child failed status=%d\n", status);
            return 5;
        }
        if (i >= warmup) {
            printf("%llu %ld %ld %ld\n",
                   (unsigned long long)(t1 - t0),
                   ru.ru_maxrss,
                   ru.ru_minflt,
                   ru.ru_majflt);
        }
    }
    posix_spawn_file_actions_destroy(&fa);
    close(devnull);
    return 0;
}
"""


def build_sweat_browser(out_path: Path):
    t0 = time.perf_counter()
    r = subprocess.run(
        [str(SWEAT_COMPILER), "build", str(SWEAT_PKG), "-o", str(out_path), "--human"],
        capture_output=True,
        text=True,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if r.returncode != 0:
        print("Sweat build failed:\n", r.stderr)
        sys.exit(1)
    return dt_ms


def build_c_helper(src: str, out_path: Path):
    cfile = out_path.with_suffix(".c")
    cfile.write_text(src)
    subprocess.run(["cc", "-O2", "-o", str(out_path), str(cfile)], check=True)


def run_bench_batch(runner: Path, cmd, env_dict, warmup=15, iters=150, cwd=None):
    r = subprocess.run(
        [str(runner), str(warmup), str(iters), *cmd],
        env=env_dict,
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    times_ms, rss_kib, minflt, majflt = [], [], [], []
    for line in r.stdout.splitlines():
        ns_s, rss_s, mn_s, mj_s = line.split()
        times_ms.append(int(ns_s) / 1e6)
        rss_kib.append(int(rss_s))
        minflt.append(int(mn_s))
        majflt.append(int(mj_s))
    return times_ms, rss_kib, minflt, majflt


def count_syscalls(cmd, env_dict, cwd=None):
    r = subprocess.run(
        ["strace", "-f", "-c", "-q", *cmd],
        env=env_dict,
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    total_calls = 0
    breakdown = []
    for line in r.stderr.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[-1] == "total" and len(parts) >= 5:
            # Columns: %time seconds usecs/call calls [errors] total
            total_calls = int(parts[3])
        elif len(parts) >= 5 and parts[0].replace(".", "", 1).isdigit():
            if parts[3].isdigit():
                breakdown.append((int(parts[3]), parts[-1]))
    breakdown.sort(reverse=True)
    return total_calls, breakdown[:8]


def base_env(home: Path, engine: Path):
    return {
        "HOME": str(home),
        "XDG_DATA_HOME": str(home / ".local/share"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "TASE_BROWSER_ENGINE": str(engine),
        "TASE_THEME": "dark",
    }


def run_parity_and_security_tests(name: str, bin_path: Path, mock_engine: Path):
    print(f"\n--- Parity & Security Tests: {name} ---")
    ok_count = 0
    fail_count = 0

    def check(label, cond, detail=""):
        nonlocal ok_count, fail_count
        if cond:
            ok_count += 1
            print(f"  [PASS] {label}")
        else:
            fail_count += 1
            print(f"  [FAIL] {label}: {detail}")

    with tempfile.TemporaryDirectory() as td:
        home = Path(td) / "home"
        home.mkdir()
        env = base_env(home, mock_engine)

        r = subprocess.run([str(bin_path), "--version"], env=env, capture_output=True, text=True)
        check("--version", r.returncode == 0 and "Browser 0.2.5" in r.stdout, r.stdout + r.stderr)

        r = subprocess.run([str(bin_path), "--help"], env=env, capture_output=True, text=True)
        check("--help", r.returncode == 0 and "Usage: tase-browser" in r.stdout, r.stdout + r.stderr)

        r = subprocess.run([str(bin_path), "--doctor"], env=env, capture_output=True, text=True)
        check(
            "--doctor read-only + engine version",
            r.returncode == 0
            and "web engine: installed" in r.stdout
            and "web engine version: 158.0.8127.88" in r.stdout
            and "flag: --ozone-platform=wayland" in r.stdout
            and not (home / ".local/share/tase-browser").exists(),
            r.stdout + r.stderr,
        )

        for bad_arg in [
            "--no-sandbox",
            "--user-data-dir=/tmp/evil",
            "--disable-web-security",
            "javascript:alert(1)",
            "data:text/html,hi",
            "--foreground",
        ]:
            r = subprocess.run([str(bin_path), bad_arg], env=env, capture_output=True, text=True)
            check(f"reject `{bad_arg}`", r.returncode != 0, f"rc={r.returncode}")

        r = subprocess.run(
            [str(bin_path), "--prewarm", "https://example.com/"],
            env=env,
            capture_output=True,
            text=True,
        )
        check("reject `--prewarm <url>`", r.returncode != 0, f"rc={r.returncode}")

        bad_env = dict(env)
        bad_env["HOME"] = "relative/home"
        r = subprocess.run([str(bin_path), "--prewarm"], env=bad_env, capture_output=True, text=True)
        check("reject relative HOME", r.returncode != 0, f"rc={r.returncode}")

        r = subprocess.run([str(bin_path), "--prewarm"], env=env, capture_output=True, text=True)
        prof = home / ".local/share/tase-browser"
        prefs_file = prof / "Default/Preferences"
        ls_file = prof / "Local State"
        fc_file = prof / "fontconfig.conf"
        prefs_ok = ls_ok = perm_ok = False
        if prefs_file.is_file() and ls_file.is_file() and fc_file.is_file():
            pj = json.loads(prefs_file.read_text())
            lj = json.loads(ls_file.read_text())
            prefs_ok = pj["session"]["restore_on_startup"] == 1 and pj["vertical_tabs"]["enabled"] is True
            ls_ok = lj["performance_tuning"]["high_efficiency_mode"]["aggressiveness"] in (1, 2)
            perm_ok = (stat.S_IMODE(prefs_file.stat().st_mode) & 0o077) == 0
        check(
            "cold --prewarm seeds Preferences, Local State, fontconfig (0600)",
            r.returncode == 0 and prefs_ok and ls_ok and perm_ok,
            f"rc={r.returncode}, prefs={prefs_ok}, ls={ls_ok}, perm={perm_ok}",
        )

        launch_env = dict(env)
        launch_env["MOCK_DUMP"] = "1"
        launch_env["CHROME_WRAPPER"] = "/evil/wrapper"
        launch_env["CHROMIUM_FLAGS"] = "--no-sandbox"
        launch_env["CHROMIUM_USER_FLAGS"] = "--disable-web-security"
        launch_env["CHROME_VERSION_EXTRA"] = "evil"
        launch_env["TASE_UI_SCALE"] = "2"
        r = subprocess.run(
            [str(bin_path), "https://example.com/"],
            env=launch_env,
            capture_output=True,
            text=True,
        )
        out = r.stdout
        check(
            "env scrubbing + CHROME_DESKTOP / GTK_THEME / FONTCONFIG_FILE",
            r.returncode == 0
            and "ENV:CHROME_WRAPPER=<UNSET>" in out
            and "ENV:CHROMIUM_FLAGS=<UNSET>" in out
            and "ENV:CHROMIUM_USER_FLAGS=<UNSET>" in out
            and "ENV:CHROME_VERSION_EXTRA=<UNSET>" in out
            and "ENV:CHROME_DESKTOP=tase-browser.desktop" in out
            and "ENV:GTK_THEME=TaseOS:dark" in out
            and f"ENV:FONTCONFIG_FILE={prof}/fontconfig.conf" in out,
            out + r.stderr,
        )
        check(
            "launch argv (--ozone-platform=wayland, scale=2, --user-data-dir, --, URL)",
            "ARG:--ozone-platform=wayland" in out
            and "ARG:--class=tase-browser" in out
            and "ARG:--force-device-scale-factor=2" in out
            and f"ARG:--user-data-dir={prof}" in out
            and "ARG:--\nARG:https://example.com/\n" in out,
            out,
        )

        r = subprocess.run(
            [str(bin_path), "--protection-settings"],
            env=launch_env,
            capture_output=True,
            text=True,
        )
        check(
            "--protection-settings -> chrome://tase-protection",
            r.returncode == 0 and "ARG:--\nARG:chrome://tase-protection\n" in r.stdout,
            r.stdout + r.stderr,
        )

        sock_dir = Path(tempfile.mkdtemp(prefix="tsb-sock-", dir="/tmp"))
        try:
            sock_real = sock_dir / "s"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_real))
            srv.listen(1)
            received = []

            def accept_one():
                conn, _ = srv.accept()
                chunks = []
                while True:
                    d = conn.recv(4096)
                    if not d:
                        break
                    chunks.append(d)
                received.append(b"".join(chunks))
                conn.sendall(b"ACK")
                conn.shutdown(socket.SHUT_WR)
                conn.close()

            th = threading.Thread(target=accept_one, daemon=True)
            th.start()
            sock_link = prof / "SingletonSocket"
            if sock_link.exists() or sock_link.is_symlink():
                sock_link.unlink()
            os.symlink(str(sock_real), str(sock_link))

            r = subprocess.run(
                [str(bin_path), "https://tase.sh/"],
                env=env,
                cwd="/tmp",
                capture_output=True,
                text=True,
            )
            th.join(timeout=3)
            srv.close()
            wire = received[0] if received else b""
            check(
                "ProcessSingleton Unix socket fast-path (START -> ACK)",
                r.returncode == 0
                and wire.startswith(b"START\x00/tmp\x00")
                and wire.endswith(b"\x00https://tase.sh/"),
                f"rc={r.returncode}, wire={wire!r}",
            )
            sock_link.unlink()
        finally:
            for p in sock_dir.iterdir():
                p.unlink()
            sock_dir.rmdir()

    return ok_count, fail_count


def summarize(times, rss, minflt, majflt, sc_total, sc_top):
    return {
        "median_ms": round(statistics.median(times), 4),
        "p95_ms": round(sorted(times)[int(len(times) * 0.95)], 4),
        "mean_ms": round(statistics.mean(times), 4),
        "min_ms": round(min(times), 4),
        "rss_kib": int(statistics.median(rss)),
        "minflt": int(statistics.median(minflt)),
        "majflt": int(statistics.median(majflt)),
        "syscalls": sc_total,
        "top_syscalls": sc_top,
    }


def print_row(label, res):
    r, s = res["rust"], res["sweat"]
    spd = r["median_ms"] / s["median_ms"] if s["median_ms"] > 0 else 0.0
    rss_x = r["rss_kib"] / s["rss_kib"] if s["rss_kib"] > 0 else 0.0
    sc_x = r["syscalls"] / s["syscalls"] if s["syscalls"] > 0 else 0.0
    print(
        f"  {label:<30} | "
        f"Rust: {r['median_ms']:6.3f}ms (p95 {r['p95_ms']:6.3f}) {r['rss_kib']:5d}KiB {r['minflt']:4d}flt {r['syscalls']:4d}sc | "
        f"Sweat: {s['median_ms']:6.3f}ms (p95 {s['p95_ms']:6.3f}) {s['rss_kib']:5d}KiB {s['minflt']:4d}flt {s['syscalls']:4d}sc | "
        f"{spd:4.2f}x fast, {rss_x:4.1f}x RSS, {sc_x:4.1f}x sc"
    )


def bench_scenario(runner, label, rust_cmd, sweat_cmd, env_r, env_s, warmup=15, iters=150, cwd=None):
    res = {}
    for name, cmd, env in [("rust", rust_cmd, env_r), ("sweat", sweat_cmd, env_s)]:
        t, rss, mn, mj = run_bench_batch(runner, cmd, env, warmup=warmup, iters=iters, cwd=cwd)
        sc, top = count_syscalls(cmd, env, cwd=cwd)
        res[name] = summarize(t, rss, mn, mj, sc, top)
    print_row(label, res)
    return res


def bench_cold_prewarm(runner, rust_bin, sweat_bin, mock_engine, td_path, iters=40):
    res = {}
    for name, bin_path in [("rust", rust_bin), ("sweat", sweat_bin)]:
        times, rss, mn, mj = [], [], [], []
        hdir = td_path / f"cold_{name}"
        env = base_env(hdir, mock_engine)
        for i in range(5 + iters):
            if hdir.exists():
                shutil.rmtree(hdir)
            hdir.mkdir()
            t, r, f1, f2 = run_bench_batch(runner, [str(bin_path), "--prewarm"], env, warmup=0, iters=1)
            if i >= 5:
                times.extend(t)
                rss.extend(r)
                mn.extend(f1)
                mj.extend(f2)
        if hdir.exists():
            shutil.rmtree(hdir)
        hdir.mkdir()
        sc, top = count_syscalls([str(bin_path), "--prewarm"], env)
        res[name] = summarize(times, rss, mn, mj, sc, top)
    print_row("--prewarm (cold profile init)", res)
    return res


def bench_singleton(runner, rust_bin, sweat_bin, mock_engine, iters=120):
    res = {}
    for name, bin_path in [("rust", rust_bin), ("sweat", sweat_bin)]:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            home.mkdir()
            prof = home / ".local/share/tase-browser"
            prof.mkdir(parents=True)
            env = base_env(home, mock_engine)

            sock_dir = Path(tempfile.mkdtemp(prefix="tsb-b-", dir="/tmp"))
            sock_real = sock_dir / "s"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_real))
            srv.listen(64)
            stop = threading.Event()

            def serve():
                srv.settimeout(0.2)
                while not stop.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    while conn.recv(4096):
                        pass
                    conn.sendall(b"ACK")
                    conn.shutdown(socket.SHUT_WR)
                    conn.close()

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            os.symlink(str(sock_real), str(prof / "SingletonSocket"))

            cmd = [str(bin_path), "https://example.com/"]
            t, rss, mn, mj = run_bench_batch(runner, cmd, env, warmup=15, iters=iters, cwd="/tmp")
            sc, top = count_syscalls(cmd, env, cwd="/tmp")
            stop.set()
            srv.close()
            th.join(timeout=2)
            sock_real.unlink()
            sock_dir.rmdir()
            res[name] = summarize(t, rss, mn, mj, sc, top)
    print_row("SingletonSocket IPC fast-path", res)
    return res


def main():
    if not RUST_BIN.is_file():
        print(f"Missing Rust binary at {RUST_BIN}. Set TASE_BROWSER_RUST_BIN to the reference executable.", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        sweat_bin = td_path / "tase-browser-sweat"
        mock_engine = td_path / "mock-chromium"
        runner = td_path / "bench_runner"

        compile_ms = build_sweat_browser(sweat_bin)
        build_c_helper(MOCK_ENGINE_C, mock_engine)
        build_c_helper(BENCH_RUNNER_C, runner)

        rust_sz = RUST_BIN.stat().st_size
        sweat_sz = sweat_bin.stat().st_size

        print("=== BINARY & BUILD METRICS ===")
        print(f"  Rust  tase-browser: {rust_sz:>10,} bytes ({rust_sz/1024:.1f} KiB) [dynamic: glibc, libm, libgcc_s, ld-linux]")
        print(f"  Sweat tase-browser: {sweat_sz:>10,} bytes ({sweat_sz/1024:.1f} KiB) [static PIE+NX: ZERO shared libraries, compiled in {compile_ms:.1f} ms]")
        print(f"  Size ratio:         {rust_sz / sweat_sz:.1f}x smaller in Sweat")

        ro, rf = run_parity_and_security_tests("Rust tase-browser", RUST_BIN, mock_engine)
        so, sf = run_parity_and_security_tests("Sweat tase-browser", sweat_bin, mock_engine)
        print(f"\nParity & security summary: Rust {ro}/{ro+rf}, Sweat {so}/{so+sf}")
        if rf or sf:
            return 1

        print("\n=== HEAD-TO-HEAD BENCHMARKS (native posix_spawn + wait4 rusage + strace -f -c) ===")
        all_bench = {
            "binary": {
                "rust_bytes": rust_sz,
                "sweat_bytes": sweat_sz,
                "sweat_compile_ms": round(compile_ms, 2),
            },
            "scenarios": {},
        }

        home_r = td_path / "bench_home_r"
        home_s = td_path / "bench_home_s"
        home_r.mkdir()
        home_s.mkdir()
        env_r = base_env(home_r, mock_engine)
        env_s = base_env(home_s, mock_engine)

        all_bench["scenarios"]["version"] = bench_scenario(
            runner, "--version", [str(RUST_BIN), "--version"], [str(sweat_bin), "--version"], env_r, env_s
        )
        all_bench["scenarios"]["help"] = bench_scenario(
            runner, "--help", [str(RUST_BIN), "--help"], [str(sweat_bin), "--help"], env_r, env_s
        )
        all_bench["scenarios"]["doctor_mock"] = bench_scenario(
            runner, "--doctor (mock engine)", [str(RUST_BIN), "--doctor"], [str(sweat_bin), "--doctor"], env_r, env_s
        )

        # Warm profiles
        subprocess.run([str(RUST_BIN), "--prewarm"], env=env_r, check=True)
        subprocess.run([str(sweat_bin), "--prewarm"], env=env_s, check=True)

        all_bench["scenarios"]["prewarm_warm"] = bench_scenario(
            runner, "--prewarm (warm profile)", [str(RUST_BIN), "--prewarm"], [str(sweat_bin), "--prewarm"], env_r, env_s
        )
        all_bench["scenarios"]["execve_handoff"] = bench_scenario(
            runner, "Cold execve -> mock engine", [str(RUST_BIN), "https://example.com/"], [str(sweat_bin), "https://example.com/"], env_r, env_s
        )
        all_bench["scenarios"]["singleton_ipc"] = bench_singleton(runner, RUST_BIN, sweat_bin, mock_engine)
        all_bench["scenarios"]["prewarm_cold"] = bench_cold_prewarm(runner, RUST_BIN, sweat_bin, mock_engine, td_path)

        real_engine = Path("/usr/lib/chromium/chromium")
        if real_engine.is_file():
            all_bench["scenarios"]["doctor_real_chromium"] = bench_scenario(
                runner,
                "--doctor (real Chromium 158)",
                [str(RUST_BIN), "--doctor"],
                [str(sweat_bin), "--doctor"],
                base_env(home_r, real_engine),
                base_env(home_s, real_engine),
                warmup=3,
                iters=15,
            )

        out_json = Path(os.environ.get("SWEAT_BENCH_OUT", str(ROOT / "build/bench_results.json")))
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(all_bench, indent=2))
        print(f"\nSaved raw benchmark JSON to {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
