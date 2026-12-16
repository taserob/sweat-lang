#!/usr/bin/env python3
"""100% Parity Integration Test Suite for Tase Browser.

Ports EVERY launcher integration test from:
  - taseos/crates/tase-browser/tests/launcher.rs (all 27 binary tests)
  - taseos/crates/tase-browser/tests/appearance.rs (hostile FIFO & 8 MiB file)
Plus integration tests for tase-proxy, Local State/Arc migrations, stale SingletonSocket cleanup,
and Wayland single-socket auto-discovery (33 total integration tests).

Run against any tase-browser binary via:
  python3 tests/test_browser_parity.py build/tase-browser
"""
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

EXPECTED_24_FLAGS = [
    "--ozone-platform=wayland",
    "--gtk-version=3",
    "--class=tase-browser",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-sync",
    "--enable-gpu-rasterization",
    "--enable-zero-copy",
    "--force-gpu-mem-available-mb=64",
    "--force-gpu-mem-discardable-limit-mb=32",
    "--max-decoded-image-size-mb=32",
    "--gpu-program-cache-size-kb=4096",
    "--num-raster-threads=2",
    "--renderer-process-limit=6",
    "--disk-cache-size=67108864",
    "--disable-component-extensions-with-background-pages",
    "--js-flags=--optimize-for-size --max-semi-space-size=4",
    "--enable-features=VerticalTabs,SkipListAccountsWithoutGaiaCookies,AcceleratedVideoDecoder,AcceleratedVideoDecodeLinuxGL,AcceleratedVideoDecodeLinuxZeroCopyGL,BatterySaverModeAlignWakeUps,IntensiveWakeUpThrottling,MemoryPurgeOnFreeze,ThrottleUnimportantFrameTimers,ThrottleUnimportantFrameRate,ThrottleFullscreenVideoActiveTab,NetworkServiceInProcess2,MemorySaverMemoryCoordinatorPolicy,LowerPAMemoryLimitForNonMainRenderers,PartitionAllocAdaptiveMemoryReclaimInterval,MemoryCacheIntelligentPruning,ReleaseResourceStrongReferencesOnMemoryPressure,ReleaseResourceDecodedDataOnMemoryPressure,Canvas2DHibernationReleaseTransferMemory,WebGLDiscardBackBuffer,FlushGpuChannelOnLayerTreeViewRelease,ReduceGpuPriorityOnBackground,ForwardMemoryPressureToBlinkIsolates",
    "--disable-breakpad",
    "--disable-domain-reliability",
    "--disable-hyperlink-auditing",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-variations-seed-fetch",
    "--disable-features=Translate,Vulkan,OptimizationHints,OptimizationTargetPrediction,OptimizationGuideModelExecution,AutofillServerCommunication,NetworkTimeServiceQuerying,MediaRouter,SpareRendererForSitePerProcess,AudioServiceOutOfProcess,PreloadTopChromeWebUI,KeepDefaultSearchEngineRendererAlive,PreconnectToSearch,Prerender2,NewTabPageTriggerForPrerender2,BookmarkTriggerForPreconnect,OmniboxDuiPrerendering,ApiGlicPrivate,Glic,GlicRollout,WebstoreHostedApp,BackForwardCache,PartitionAllocLargeThreadCacheSize",
]


class Fixture:
    def __init__(self, bin_path):
        self.bin_path = bin_path
        self.root = tempfile.mkdtemp(prefix="tase-parity-")
        self.home = os.path.join(self.root, "home")
        self.engine = os.path.join(self.root, "chromium")
        self.write_engine("#!/bin/sh\nprintf '%s\\n' \"$@\"\n")

    def write_engine(self, script, path=None):
        p = path or self.engine
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(script)
        os.chmod(p, 0o755)

    def base_env(self, extra=None, remove=None):
        env = {
            "PATH": self.root,
            "HOME": self.home,
            "TASE_BROWSER_ENGINE": self.engine,
        }
        if extra:
            env.update(extra)
        if remove:
            for k in remove:
                env.pop(k, None)
        return env

    def run(self, args=None, env_extra=None, env_remove=None, text=True, timeout=15):
        return subprocess.run(
            [self.bin_path] + (args or []),
            env=self.base_env(env_extra, env_remove),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=text,
            timeout=timeout,
        )

    def run_without_engine(self, args=None):
        return self.run(
            args=args,
            env_extra={
                "PATH": "",
                "TASE_BROWSER_ENGINE": os.path.join(self.root, "no-engine-here"),
            },
        )

    @property
    def profile(self):
        return os.path.join(self.home, ".local/share/tase-browser")

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


def run_args(fx, args=None, env_extra=None):
    r = fx.run(args=args, env_extra=env_extra)
    assert r.returncode == 0, f"rc={r.returncode}, stderr={r.stderr!r}"
    return r.stdout.splitlines()


def hostname():
    with open("/proc/sys/kernel/hostname") as f:
        return f.read().strip()


# =============================================================================
# All 27 Integration Tests from launcher.rs + 2 from appearance.rs + 4 extra
# =============================================================================

def test_01_sealed_caption_module(bin_path):
    fx = Fixture(bin_path)
    try:
        fx.write_engine('#!/bin/sh\nprintf \'%s\\n\' "$GTK_MODULES"\n/usr/bin/head -c 4 -- "${GTK_MODULES##*:}"\n')
        r = fx.run(env_extra={"GTK_MODULES": "existing-desktop-module"}, text=False)
        assert r.returncode == 0, f"rc={r.returncode}, stderr={r.stderr!r}"
        modules, magic = r.stdout.split(b"\n", 1)
        mstr = modules.decode()
        assert mstr.startswith("existing-desktop-module:/proc/"), mstr
        rest = mstr[len("existing-desktop-module:/proc/"):]
        pid_s, fd_s = rest.split("/fd/", 1)
        assert pid_s.isdigit() and fd_s.isdigit(), mstr
        assert magic == b"\x7fELF", repr(magic)
    finally:
        fx.cleanup()


def test_02_execs_engine_directly_no_wrapper(bin_path):
    fx = Fixture(bin_path)
    try:
        fx.write_engine('#!/bin/sh\nprintf \'%s\\n\' "$$"\n')
        p = subprocess.Popen(
            [bin_path],
            env=fx.base_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        launcher_pid = p.pid
        out, err = p.communicate(timeout=15)
        assert p.returncode == 0, err
        assert int(out.strip()) == launcher_pid, f"engine pid {out.strip()} != launcher pid {launcher_pid}"
    finally:
        fx.cleanup()


def test_03_launches_wayland_persistent_profile_defaults(bin_path):
    fx = Fixture(bin_path)
    try:
        args = run_args(fx)
        expected = EXPECTED_24_FLAGS + [
            f"--user-data-dir={fx.profile}",
            "--tase-resident-bounded",
            "--",
        ]
        assert args == expected, f"got {len(args)} args, expected {len(expected)}:\ngot={args}\nexp={expected}"
        assert not any(a.startswith("--load-extension") for a in args)
    finally:
        fx.cleanup()


def test_04_protection_settings_and_unpins_legacy_extensions(bin_path):
    fx = Fixture(bin_path)
    try:
        prefs = os.path.join(fx.profile, "Default/Preferences")
        os.makedirs(os.path.dirname(prefs), exist_ok=True)
        other_pin = "abcdefghijklmnopabcdefghijklmnop"
        with open(prefs, "w") as f:
            json.dump({"extensions": {"pinned_extensions": [
                other_pin,
                "boibdjlbpjgembnbeghjkemgieoghmca",
                "mnpdihbpchollagnbolfdbicjnlmojge",
            ]}}, f)
        args = run_args(fx, ["--protection-settings"])
        assert args[-1] == "chrome://tase-protection", args
        for bad in [
            ["--protection-settings", "https://example.com"],
            ["chrome-extension://boibdjlbpjgembnbeghjkemgieoghmca/settings.html"],
        ]:
            r = fx.run(bad)
            assert r.returncode != 0, f"accepted {bad}"
        assert not os.path.exists(os.path.join(fx.profile, "browser-protection"))
        assert not os.path.exists(os.path.join(fx.profile, "context-extension"))
        assert not os.path.exists(os.path.join(fx.profile, "os-theme"))
        assert os.path.isfile(os.path.join(fx.profile, ".tase-toolbar-unpin-v1"))
        with open(prefs) as f:
            cur = json.load(f)
        assert cur["extensions"]["pinned_extensions"] == [other_pin], cur
    finally:
        fx.cleanup()


def test_05_preserves_urls_and_file_paths(bin_path):
    fx = Fixture(bin_path)
    try:
        links = [
            "https://example.com/?a=1&b=two",
            "http://localhost:8080/",
            "file:///tmp/page.html",
            "/tmp/a page.html",
            "chrome://version",
        ]
        args = run_args(fx, links)
        assert args[-len(links):] == links, args
    finally:
        fx.cleanup()


def test_06_honors_absolute_xdg_data_home(bin_path):
    fx = Fixture(bin_path)
    try:
        data = os.path.join(fx.root, "browser profiles")
        args = run_args(fx, env_extra={"XDG_DATA_HOME": data})
        assert f"--user-data-dir={data}/tase-browser" in args, args
    finally:
        fx.cleanup()


def test_07_os_theme_and_native_gtk_colors(bin_path):
    fx = Fixture(bin_path)
    try:
        fx.write_engine('#!/bin/sh\nprintf \'%s\' "$GTK_THEME"\n')
        for mode, gtk in [("dark", "TaseOS:dark"), ("light", "TaseOS")]:
            r = fx.run(env_extra={"TASE_THEME": mode})
            assert r.returncode == 0, r.stderr
            assert r.stdout == gtk, (mode, r.stdout)
            with open(os.path.join(fx.profile, "Default/Preferences")) as f:
                prefs = json.load(f)
            assert prefs["extensions"]["theme"]["system_theme"] == 0
            with open(os.path.join(fx.home, ".config/tase/appearance")) as f:
                assert f.read() == mode
    finally:
        fx.cleanup()


def test_08_open_browser_preferences_not_rewritten(bin_path):
    fx = Fixture(bin_path)
    try:
        os.makedirs(os.path.join(fx.profile, "Default"), exist_ok=True)
        with open(os.path.join(fx.profile, "Default/Preferences"), "w") as f:
            f.write("existing preferences")
        os.symlink("nano-1234", os.path.join(fx.profile, "SingletonLock"))
        r = fx.run()
        assert r.returncode == 0, r.stderr
        with open(os.path.join(fx.profile, "Default/Preferences")) as f:
            assert f.read() == "existing preferences"
    finally:
        fx.cleanup()


def test_09_crashed_local_browser_does_not_block_first_run(bin_path):
    fx = Fixture(bin_path)
    try:
        os.makedirs(fx.profile, exist_ok=True)
        os.symlink(f"{hostname()}-4294967295", os.path.join(fx.profile, "SingletonLock"))
        r = fx.run()
        assert r.returncode == 0, r.stderr
        with open(os.path.join(fx.profile, "Default/Preferences")) as f:
            prefs = json.load(f)
        assert prefs["browser"]["custom_chrome_frame"] is True
        assert prefs["vertical_tabs"]["enabled"] is True
        assert os.path.isfile(os.path.join(fx.profile, ".tase-appearance-v3"))
        assert os.path.lexists(os.path.join(fx.profile, "SingletonLock"))
    finally:
        fx.cleanup()


def test_10_live_local_browser_preferences_not_rewritten(bin_path):
    fx = Fixture(bin_path)
    try:
        os.makedirs(os.path.join(fx.profile, "Default"), exist_ok=True)
        with open(os.path.join(fx.profile, "Default/Preferences"), "w") as f:
            f.write("existing preferences")
        os.symlink(f"{hostname()}-{os.getpid()}", os.path.join(fx.profile, "SingletonLock"))
        r = fx.run()
        assert r.returncode == 0, r.stderr
        with open(os.path.join(fx.profile, "Default/Preferences")) as f:
            assert f.read() == "existing preferences"
        assert not os.path.exists(os.path.join(fx.profile, ".tase-appearance-v3"))
    finally:
        fx.cleanup()


def test_11_concurrent_launches_16_no_corruption(bin_path):
    fx = Fixture(bin_path)
    try:
        procs = [
            subprocess.Popen(
                [bin_path],
                env=fx.base_env(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(16)
        ]
        for p in procs:
            _, err = p.communicate(timeout=20)
            assert p.returncode == 0, err
        for fname in ["Default/Preferences", "Local State"]:
            with open(os.path.join(fx.profile, fname)) as f:
                json.load(f)
    finally:
        fx.cleanup()


def test_12_ignores_relative_xdg_data_home(bin_path):
    fx = Fixture(bin_path)
    try:
        args = run_args(fx, env_extra={"XDG_DATA_HOME": "relative"})
        assert any(a.endswith("/home/.local/share/tase-browser") for a in args), args
    finally:
        fx.cleanup()


def test_13_rejects_flag_injection_and_active_schemes(bin_path):
    fx = Fixture(bin_path)
    try:
        for val in ["--no-sandbox", "--user-data-dir=/tmp/other", "javascript:alert(1)", "data:text/html,hello", "example.com"]:
            r = fx.run([val])
            assert r.returncode != 0, f"accepted {val}"
            assert r.stdout == ""
    finally:
        fx.cleanup()


def test_14_requires_absolute_home(bin_path):
    fx = Fixture(bin_path)
    try:
        for home_val in [None, "relative"]:
            if home_val is None:
                r = fx.run(env_remove=["HOME"])
            else:
                r = fx.run(env_extra={"HOME": home_val})
            assert r.returncode != 0
            assert "HOME must be an absolute path" in r.stderr, r.stderr
    finally:
        fx.cleanup()


def test_15_reports_missing_engine_cleanly(bin_path):
    fx = Fixture(bin_path)
    try:
        r = fx.run_without_engine()
        assert r.returncode != 0
        assert "The Browser web engine is missing" in r.stderr, r.stderr
    finally:
        fx.cleanup()


def test_16_help_and_version_do_not_start_engine(bin_path):
    fx = Fixture(bin_path)
    try:
        for opt in ["--help", "-h", "--version"]:
            r = fx.run([opt], env_extra={"PATH": ""})
            assert r.returncode == 0, r.stderr
            assert r.stdout.startswith("Browser"), r.stdout
    finally:
        fx.cleanup()


def test_17_seeds_session_restore_and_download_policy_once(bin_path):
    fx = Fixture(bin_path)
    try:
        r = fx.run()
        assert r.returncode == 0, r.stderr
        prefs_path = os.path.join(fx.profile, "Default/Preferences")
        with open(prefs_path) as f:
            prefs = json.load(f)
        assert prefs["session"]["restore_on_startup"] == 1
        assert prefs["download"]["default_directory"] == os.path.join(fx.home, "Downloads")
        assert prefs["download"]["prompt_for_download"] is False
        assert os.path.isfile(os.path.join(fx.profile, ".tase-preferences-v1"))

        prefs["session"]["restore_on_startup"] = 4
        with open(prefs_path, "w") as f:
            json.dump(prefs, f)
        r2 = fx.run()
        assert r2.returncode == 0
        with open(prefs_path) as f:
            prefs2 = json.load(f)
        assert prefs2["session"]["restore_on_startup"] == 4
    finally:
        fx.cleanup()


def test_18_tab_layout_migrates_unset_and_keeps_explicit(bin_path):
    for legacy, saved, expected in [
        (True, None, True),
        (False, None, False),
        (True, False, False),
        (False, True, True),
    ]:
        fx = Fixture(bin_path)
        try:
            prefs_path = os.path.join(fx.profile, "Default/Preferences")
            os.makedirs(os.path.dirname(prefs_path), exist_ok=True)
            for m in [
                ".tase-appearance-v3",
                ".tase-preferences-v1",
                ".tase-arc-sidebar-v1",
                ".tase-toolbar-unpin-v1",
                ".tase-lean-prefs-v1",
                ".tase-performance-v1",
                ".tase-performance-v2",
            ]:
                with open(os.path.join(fx.profile, m), "w") as f:
                    f.write("1\n")
            prefs = {
                "browser": {"vertical_tabs": legacy},
                "session": {"restore_on_startup": 4},
                "download": {"default_directory": "/data/custom"},
                "vertical_tabs": {"collapsed_state": True},
                "bookmarks": {"keep": True},
            }
            if saved is not None:
                prefs["vertical_tabs"]["enabled"] = saved
            saved_bytes = json.dumps(prefs, indent=2).encode()
            with open(prefs_path, "wb") as f:
                f.write(saved_bytes)
            assert fx.run().returncode == 0
            with open(prefs_path, "rb") as f:
                migrated = f.read()
            if saved is not None:
                assert migrated == saved_bytes
            prefs["vertical_tabs"]["enabled"] = expected
            assert json.loads(migrated) == prefs
            assert os.path.isfile(os.path.join(fx.profile, ".tase-vertical-tabs-v1"))

            prefs["vertical_tabs"]["enabled"] = not expected
            changed = json.dumps(prefs, indent=2).encode()
            with open(prefs_path, "wb") as f:
                f.write(changed)
            assert fx.run().returncode == 0
            with open(prefs_path, "rb") as f:
                assert f.read() == changed
        finally:
            fx.cleanup()


def test_19_live_browser_skips_seeding_pass(bin_path):
    fx = Fixture(bin_path)
    try:
        prefs_path = os.path.join(fx.profile, "Default/Preferences")
        os.makedirs(os.path.dirname(prefs_path), exist_ok=True)
        with open(prefs_path, "w") as f:
            f.write('{"session":{"restore_on_startup":5}}')
        os.symlink(f"{hostname()}-{os.getpid()}", os.path.join(fx.profile, "SingletonLock"))
        assert fx.run().returncode == 0
        with open(prefs_path) as f:
            assert f.read() == '{"session":{"restore_on_startup":5}}'
        assert not os.path.exists(os.path.join(fx.profile, ".tase-preferences-v1"))
        assert not os.path.exists(os.path.join(fx.profile, ".tase-vertical-tabs-v1"))
    finally:
        fx.cleanup()


def test_20_doctor_reports_without_starting_engine(bin_path):
    fx = Fixture(bin_path)
    try:
        r = fx.run_without_engine(["--doctor"])
        assert r.returncode == 0, r.stderr
        out = r.stdout
        assert "tase-browser" in out
        assert "web engine: not installed" in out
        assert "stock browser command: none on PATH" in out
        assert "profile:" in out
        assert "flag: --ozone-platform=wayland" in out
        assert "capture host binary:" in out
        assert not os.path.exists(fx.profile)
    finally:
        fx.cleanup()


def test_21_doctor_shows_engine_version_without_branding(bin_path):
    fx = Fixture(bin_path)
    try:
        eng = os.path.join(fx.root, "engine-version")
        fx.write_engine("#!/bin/sh\necho 'Chromium 157.0.8103.78'\n", path=eng)
        r = fx.run(["--doctor"], env_extra={"TASE_BROWSER_ENGINE": eng})
        assert r.returncode == 0, r.stderr
        assert "web engine version: 157.0.8103.78" in r.stdout, r.stdout
        assert "Chromium" not in r.stdout
        assert eng not in r.stdout
    finally:
        fx.cleanup()


def test_22_doctor_flags_stock_browser_on_path(bin_path):
    fx = Fixture(bin_path)
    try:
        r = fx.run(["--doctor"], env_extra={"TASE_BROWSER_ENGINE": os.path.join(fx.root, "no-engine-here")})
        assert r.returncode == 0, r.stderr
        assert "stock browser command: exposed on PATH" in r.stdout, r.stdout
    finally:
        fx.cleanup()


def test_23_engine_runs_directly_and_strips_wrapper_env(bin_path):
    fx = Fixture(bin_path)
    try:
        fx.write_engine("#!/bin/sh\necho stock\nexit 7\n")
        eng = os.path.join(fx.root, "engine/chromium")
        fx.write_engine(
            "#!/bin/sh\n"
            'printf \'desktop=%s\\n\' "$CHROME_DESKTOP"\n'
            'printf \'wrapper=%s\\n\' "${CHROME_WRAPPER-unset}"\n'
            'printf \'user-flags=%s\\n\' "${CHROMIUM_USER_FLAGS-unset}"\n'
            'printf \'flags=%s\\n\' "${CHROMIUM_FLAGS-unset}"\n',
            path=eng,
        )
        args = run_args(
            fx,
            env_extra={
                "TASE_BROWSER_ENGINE": eng,
                "CHROME_WRAPPER": "/usr/bin/chromium",
                "CHROMIUM_USER_FLAGS": "--no-sandbox",
                "CHROMIUM_FLAGS": "--remote-debugging-port=9222",
                "CHROME_DESKTOP": "chromium.desktop",
            },
        )
        assert args == [
            "desktop=tase-browser.desktop",
            "wrapper=unset",
            "user-flags=unset",
            "flags=unset",
        ], args
    finally:
        fx.cleanup()


def test_24_prewarm_prepares_profile_without_spawning_engine(bin_path):
    fx = Fixture(bin_path)
    try:
        fx.write_engine("#!/bin/sh\nexit 42\n")
        r = fx.run(["--prewarm"])
        assert r.returncode == 0, r.stderr
        assert r.stdout == ""
        assert os.path.isfile(os.path.join(fx.profile, "Default/Preferences"))
        assert os.path.isfile(os.path.join(fx.profile, "Local State"))
        assert os.path.isfile(os.path.join(fx.profile, "fontconfig.conf"))
        assert not os.path.exists(os.path.join(fx.profile, "os-theme"))
        assert not os.path.exists(os.path.join(fx.profile, "browser-protection"))
        assert not os.path.exists(os.path.join(fx.profile, "context-extension"))
    finally:
        fx.cleanup()


def test_25_prewarm_engine_opt_in_and_skips_when_running(bin_path):
    fx = Fixture(bin_path)
    try:
        args = run_args(fx, ["--prewarm"], env_extra={"TASE_BROWSER_PREWARM_ENGINE": "1"})
        assert "--no-startup-window" in args, args
        assert "--tase-resident-bounded" in args, args
        assert args[-1] == "--", args

        os.symlink(f"{hostname()}-{os.getpid()}", os.path.join(fx.profile, "SingletonLock"))
        fx.write_engine("#!/bin/sh\nexit 42\n")
        r = fx.run(["--prewarm"], env_extra={"TASE_BROWSER_PREWARM_ENGINE": "1"})
        assert r.returncode == 0, r.stderr
        assert r.stdout == ""
    finally:
        fx.cleanup()


def test_26_no_prewarm_env_omits_resident_flag(bin_path):
    fx = Fixture(bin_path)
    try:
        args = run_args(fx, env_extra={"TASE_BROWSER_NO_PREWARM": "1"})
        assert "--tase-resident" not in args
        assert "--tase-resident-bounded" not in args
    finally:
        fx.cleanup()


def test_27_fast_path_singleton_notify_skips_engine_when_acked(bin_path):
    fx = Fixture(bin_path)
    sock_dir = tempfile.mkdtemp(prefix="tsb-s-", dir="/tmp")
    try:
        os.makedirs(fx.profile, exist_ok=True)
        fx.write_engine("#!/bin/sh\nexit 99\n")
        os.symlink(f"{hostname()}-{os.getpid()}", os.path.join(fx.profile, "SingletonLock"))
        real_sock = os.path.join(sock_dir, "SingletonSocket")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(real_sock)
        srv.listen(1)
        os.symlink(real_sock, os.path.join(fx.profile, "SingletonSocket"))

        received = []

        def serve():
            conn, _ = srv.accept()
            data = bytearray()
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data.extend(chunk)
            received.append(bytes(data))
            conn.sendall(b"ACK")
            conn.shutdown(socket.SHUT_WR)
            conn.close()
            srv.close()

        t = threading.Thread(target=serve)
        t.start()
        r = fx.run(["https://example.com/"], env_extra={"TASE_BROWSER_STARTUP_TRACE": "1"})
        t.join(timeout=10)
        assert r.returncode == 0, r.stderr
        assert "tase-browser: fast-path notify:" in r.stderr, r.stderr
        assert received and received[0].startswith(b"START\x00"), received
        assert received[0].endswith(b"\x00/usr/lib/chromium/chromium\x00https://example.com/"), received
    finally:
        shutil.rmtree(sock_dir, ignore_errors=True)
        fx.cleanup()


def test_28_hostile_appearance_fifo_replaced(bin_path):
    fx = Fixture(bin_path)
    try:
        fx.write_engine("#!/bin/sh\nexit 0\n")
        app = os.path.join(fx.home, ".config/tase/appearance")
        os.makedirs(os.path.dirname(app), exist_ok=True)
        os.mkfifo(app)
        r = fx.run(env_extra={"TASE_THEME": "light"}, timeout=10)
        assert r.returncode == 0, r.stderr
        assert stat.S_ISREG(os.lstat(app).st_mode)
        with open(app) as f:
            assert f.read() == "light"
    finally:
        fx.cleanup()


def test_29_hostile_appearance_oversized_replaced(bin_path):
    fx = Fixture(bin_path)
    try:
        fx.write_engine("#!/bin/sh\nexit 0\n")
        app = os.path.join(fx.home, ".config/tase/appearance")
        os.makedirs(os.path.dirname(app), exist_ok=True)
        with open(app, "w") as f:
            f.write(" " * (8 << 20) + "dark")
        r = fx.run(env_extra={"TASE_THEME": "light"}, timeout=10)
        assert r.returncode == 0, r.stderr
        assert stat.S_ISREG(os.lstat(app).st_mode)
        with open(app) as f:
            assert f.read() == "light"
    finally:
        fx.cleanup()


def test_30_system_proxy_manual_and_pac_switches(bin_path):
    fx = Fixture(bin_path)
    try:
        cfg = os.path.join(fx.home, ".config/tase/settings.json")
        os.makedirs(os.path.dirname(cfg), exist_ok=True)
        with open(cfg, "w") as f:
            json.dump({
                "values": {
                    "settings.network.proxy-mode": "manual",
                    "settings.network.proxy-http": "proxy.lan:3128",
                    "settings.network.proxy-https": "proxy.lan:3129",
                    "settings.network.proxy-bypass": "localhost, 10.0.0.0/8",
                }
            }, f)
        args = run_args(fx)
        assert "--proxy-server=http=proxy.lan:3128;https=proxy.lan:3129" in args, args
        assert "--proxy-bypass-list=localhost;10.0.0.0/8" in args, args

        with open(cfg, "w") as f:
            json.dump({
                "values": {
                    "settings.network.proxy-mode": "automatic",
                    "settings.network.proxy-pac": "https://corp.lan/proxy.pac",
                }
            }, f)
        args2 = run_args(fx)
        assert "--proxy-pac-url=https://corp.lan/proxy.pac" in args2, args2
    finally:
        fx.cleanup()


def test_31_local_state_performance_and_arc_sidebar(bin_path):
    fx = Fixture(bin_path)
    try:
        os.makedirs(os.path.join(fx.profile, "Default"), exist_ok=True)
        with open(os.path.join(fx.profile, "Local State"), "w") as f:
            json.dump({"os_crypt": {"encrypted_key": "keep"}}, f)
        with open(os.path.join(fx.profile, "Default/Preferences"), "w") as f:
            json.dump({"vertical_tabs": {"enabled": True, "collapsed_state": True}}, f)
        assert fx.run().returncode == 0
        with open(os.path.join(fx.profile, "Local State")) as f:
            ls = json.load(f)
        assert ls["os_crypt"]["encrypted_key"] == "keep"
        assert ls["performance_tuning"]["high_efficiency_mode"]["state"] == 2
        assert ls["performance_tuning"]["high_efficiency_mode"]["aggressiveness"] == 2
        assert ls["performance_tuning"]["battery_saver_mode"]["state"] == 2
        assert ls["performance_tuning"]["tab_freezing"]["enabled"] is True
        assert ls["background_mode"]["enabled"] is False
        with open(os.path.join(fx.profile, "Default/Preferences")) as f:
            pr = json.load(f)
        assert pr["vertical_tabs"]["collapsed_state"] is False
        assert pr["net"]["network_prediction_options"] == 2
        assert pr["background_mode"]["enabled"] is False
    finally:
        fx.cleanup()


def test_32_stale_singleton_socket_cleaned_leaving_lock(bin_path):
    fx = Fixture(bin_path)
    try:
        os.makedirs(fx.profile, exist_ok=True)
        os.symlink("/tmp/nonexistent-tase-sock-dir/SingletonSocket", os.path.join(fx.profile, "SingletonSocket"))
        os.symlink("deadbeef", os.path.join(fx.profile, "SingletonCookie"))
        os.symlink(f"{hostname()}-4294967295", os.path.join(fx.profile, "SingletonLock"))
        assert fx.run().returncode == 0
        assert not os.path.lexists(os.path.join(fx.profile, "SingletonSocket"))
        assert not os.path.lexists(os.path.join(fx.profile, "SingletonCookie"))
        assert os.path.lexists(os.path.join(fx.profile, "SingletonLock"))
    finally:
        fx.cleanup()


def test_33_prewarm_discovers_single_wayland_socket(bin_path):
    fx = Fixture(bin_path)
    rt = tempfile.mkdtemp(prefix="tsb-wl-", dir="/tmp")
    try:
        fx.write_engine('#!/bin/sh\nprintf \'%s\' "$WAYLAND_DISPLAY"\n')
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(os.path.join(rt, "wayland-7"))
        sock.listen(1)
        with open(os.path.join(rt, "wayland-7.lock"), "w") as f:
            f.write("")
        r = fx.run(
            ["--prewarm"],
            env_extra={"TASE_BROWSER_PREWARM_ENGINE": "1", "XDG_RUNTIME_DIR": rt},
        )
        sock.close()
        assert r.returncode == 0, r.stderr
        assert r.stdout == "wayland-7", repr(r.stdout)
    finally:
        shutil.rmtree(rt, ignore_errors=True)
        fx.cleanup()


TESTS = [
    test_01_sealed_caption_module,
    test_02_execs_engine_directly_no_wrapper,
    test_03_launches_wayland_persistent_profile_defaults,
    test_04_protection_settings_and_unpins_legacy_extensions,
    test_05_preserves_urls_and_file_paths,
    test_06_honors_absolute_xdg_data_home,
    test_07_os_theme_and_native_gtk_colors,
    test_08_open_browser_preferences_not_rewritten,
    test_09_crashed_local_browser_does_not_block_first_run,
    test_10_live_local_browser_preferences_not_rewritten,
    test_11_concurrent_launches_16_no_corruption,
    test_12_ignores_relative_xdg_data_home,
    test_13_rejects_flag_injection_and_active_schemes,
    test_14_requires_absolute_home,
    test_15_reports_missing_engine_cleanly,
    test_16_help_and_version_do_not_start_engine,
    test_17_seeds_session_restore_and_download_policy_once,
    test_18_tab_layout_migrates_unset_and_keeps_explicit,
    test_19_live_browser_skips_seeding_pass,
    test_20_doctor_reports_without_starting_engine,
    test_21_doctor_shows_engine_version_without_branding,
    test_22_doctor_flags_stock_browser_on_path,
    test_23_engine_runs_directly_and_strips_wrapper_env,
    test_24_prewarm_prepares_profile_without_spawning_engine,
    test_25_prewarm_engine_opt_in_and_skips_when_running,
    test_26_no_prewarm_env_omits_resident_flag,
    test_27_fast_path_singleton_notify_skips_engine_when_acked,
    test_28_hostile_appearance_fifo_replaced,
    test_29_hostile_appearance_oversized_replaced,
    test_30_system_proxy_manual_and_pac_switches,
    test_31_local_state_performance_and_arc_sidebar,
    test_32_stale_singleton_socket_cleaned_leaving_lock,
    test_33_prewarm_discovers_single_wayland_socket,
]


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path-to-tase-browser-binary>", file=sys.stderr)
        sys.exit(2)
    bin_path = os.path.abspath(sys.argv[1])
    print(f"=== Tase Browser Parity Test Suite ({len(TESTS)} tests) on {bin_path} ===")
    passed = 0
    failed = 0
    for fn in TESTS:
        try:
            fn(bin_path)
            passed += 1
            print(f"  [PASS] {fn.__name__}")
        except Exception as exc:
            failed += 1
            print(f"  [FAIL] {fn.__name__}: {exc}")
    print(f"\nTOTAL: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
