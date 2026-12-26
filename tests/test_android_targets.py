#!/usr/bin/env python3
"""Check Android static PIE loads, polling, SQLite backups and the build cache."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
ANDROID = 16384
POLL = """module mobile.main
use std.io (println)
use std.net (TcpListener, TcpStream)
use std.os (POLLIN, PollFd, poll_fd, poll_fds)
use std.unix (UnixStream)

@cfg(all(target_os = "linux", target_env = "android"))
fn platform_name() -> String { "android" }
@cfg(not(target_env = "android"))
fn platform_name() -> String { "linux" }

fn main() io fails IoError {
  let empty: List[PollFd] = List.empty()
  assert poll_fds(empty, 1i32)?.is_empty()
  let (reader, writer) = UnixStream.pair()?
  assert poll_fd(reader.fd, POLLIN, 0i32)? == 0u16
  writer.write_string("ok")?
  assert (poll_fd(reader.fd, POLLIN, -1i32)? & POLLIN) != 0u16
  assert reader.read_string(2usize)? == "ok"
  let listener = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let client = TcpStream.connect_ipv4_timeout(127u8, 0u8, 0u8, 1u8, listener.local_port(), 1250i32)?
  let server = listener.accept()?
  client.write_all("reply")?
  assert (poll_fd(server.fd, POLLIN, 1250i32)? & POLLIN) != 0u16
  assert server.read_chunk(5usize)? == "reply"
  server.close()
  client.close()
  listener.close()
  println(platform_name())
}
"""
GLOBALS = """module globals
use std.io (println)
var initialized: Int = 13
var zero: [Int; 4097]
fn main() unsafe io {
  assert zero[4096] == 0
  zero[4096] = initialized + 7
  initialized += zero[4096]
  assert initialized == 33
  println("globals")
}
"""


def inspect(exe, arch, page):
    data = exe.read_bytes()
    assert data[:6] == b"\x7fELF\x02\x01"
    assert struct.unpack_from("<HH", data, 16) == (3, 183 if arch == "aarch64" else 62)
    entry, phoff = struct.unpack_from("<QQ", data, 24)
    stride, count = struct.unpack_from("<HH", data, 54)
    assert stride == 56
    end = file_end = 0
    flags = []
    stack = False
    for i in range(count):
        kind, access, off, va, _, size, mem, align = struct.unpack_from("<II6Q", data, phoff + i * stride)
        assert kind != 3, "unexpected PT_INTERP"
        if kind == 0x6474E551:
            assert access == 6
            stack = True
        if kind == 1:
            assert align == page and off % page == va % page
            assert access in (4, 5, 6) and size <= mem and off + size <= len(data)
            if not flags:
                assert access == 5 and va <= entry < va + size
            assert va >= end, "load segments share a virtual page"
            end = (va + mem + page - 1) & -page
            if size and page == ANDROID:
                assert off >= file_end, "Android maps a file page with two sets of permissions"
                file_end = (off + size + page - 1) & -page
            flags.append(access)
    assert flags and stack
    return flags


def run(exe, arch, expected, *args, trace=None):
    qemu = (os.environ.get("SWEAT_QEMU_AARCH64") if arch == "aarch64" else None)
    qemu = qemu or shutil.which(f"qemu-{arch}-static") or shutil.which(f"qemu-{arch}")
    native = platform.system() == "Linux" and platform.machine() == arch
    if not native and not qemu:
        print("SKIP execution: missing qemu-" + arch)
        return
    prefix = [] if native else [qemu]
    strace = shutil.which("strace")
    if trace == "poll" and qemu:
        prefix = [qemu, "-strace"]
    elif trace == "poll" and strace:
        prefix = [strace, "-e", "trace=poll,ppoll"]
    elif trace == "backup" and strace:
        # The Android shell may create files but cannot hard-link them.
        # Trace the host call for both native and QEMU user-mode workers.
        prefix = [strace, "-qq", "-e", "trace=linkat,renameat2", "-e", "inject=linkat:error=EACCES", *prefix]
    result = subprocess.run([*prefix, exe, *args], cwd=exe.parent, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0 and result.stdout.strip() == expected, (
        result.args, result.returncode, result.stdout[-200:], result.stderr[-500:])
    if trace == "poll" and prefix:
        calls = re.findall(r"\b(p?poll)\(", result.stderr)
        assert len(calls) >= 4 and set(calls) == {"ppoll"}, result.stderr
    elif trace == "backup" and strace:
        assert re.search(r'renameat2\(.*"pinned.sqlite", RENAME_NOREPLACE\)\s+= 0', result.stderr), result.stderr
    elif trace:
        print(f"SKIP {trace} syscall trace: install strace")


def dispatch_source(cold=False):
    # Enough code for several guarded RX loads even with 16 KiB pages.
    lines = ["module dispatch_test", "use std.env (arg_view)", "use std.io (println)"]
    for i in range(200):
        if cold:
            lines.append("@cold")
        lines.append(f"""@inline(never)
fn h{i}(x: Int) -> Int {{
  assert x > 0
  var a = x + {i}
  var b = x * 3 + {i + 7}
  for j in 0..8 {{
    let t = (a + b + j) % {9000 + i}
    a = b
    b = t + (a % 17)
  }}
  a + b
}}""")
    lines.append("@inline(never)\nfn dispatch(k: Int, x: Int) -> Int {\n  match k {")
    lines.extend(f"    {i} {{ h{i}(x) }}" for i in range(200))
    lines.append("""    _ { 0 }
  }
}
fn main() io {
  let a = arg_view(1usize) else { return }
  assert dispatch(#a, 7) > 0
  println("dispatch")
}
""")
    return "\n".join(lines)


def check_baselines(compiler, root, linux):
    source = root / "baseline.swt"
    cache = root / "baselines"

    def invoke(command, mode, android, status=0):
        env = {**os.environ, "SWEAT_ANDROID": str(android), "SWEAT_CACHE_TRACE": "1"}
        result = subprocess.run([compiler, command, source, mode, "--json", "--cache-dir", cache,
                                 "--target", linux], env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == status, result
        return result

    source.write_text('''module baseline
@cfg(target_env = "android")
fn only_on_android() -> Int { "type error" }
fn main() {}
''')
    invoke("check", "--incremental", 0)
    assert "cache hit check" in invoke("check", "--incremental", 0).stderr
    bad = invoke("check", "--incremental", 1, status=1)
    assert "E0601" in bad.stderr + bad.stdout
    assert "cache hit check" in invoke("check", "--incremental", 0).stderr
    if platform.system() == "Linux" and linux == platform.machine() + "-linux":
        source.write_text('module baseline\ntest "baseline" { assert true }\n')
        for android, unchanged in [(0, 0), (0, 1), (1, 0), (1, 1), (0, 1)]:
            result = invoke("test", "--affected", android)
            summary = json.loads(result.stdout)
            assert summary["unchanged"] == unchanged and summary["passed"] == 1 - unchanged


def check(compiler, root, arch):
    linux = arch + "-linux"
    android = linux + "-android"
    exe = root / "worker"
    src = root / "globals.swt"
    src.write_text(GLOBALS)
    ws = root / "workspace"
    member = ws / "mobile"
    (member / "src").mkdir(parents=True)
    (ws / "out").mkdir()
    (ws / "sweat.json").write_text('{"workspace":{"members":["mobile"]}}')
    (member / "sweat.json").write_text('{"name":"mobile","src":"src"}')
    (member / "src/main.swt").write_text(POLL)

    def build(source, target, *args, output=exe, env_android=False, status=0):
        env = {**os.environ, "SWEAT_ANDROID": str(int(env_android)), "SWEAT_CACHE_TRACE": "1"}
        cache = root / ("workspace-cache" if "--workspace" in args else "cache")
        result = subprocess.run([compiler, "build", source, "--target", target, "--human",
                                 "--cache-dir", cache, "-o", output, *args],
                                env=env, text=True, capture_output=True, timeout=60)
        assert result.returncode == status, result
        return result.stderr

    flags = ["--release", "--strip"]
    hello = ROOT / "examples/hello"
    build(hello, linux, *flags)
    assert exe.stat().st_size == (792 if arch == "aarch64" else 840)
    assert inspect(exe, arch, 4096) == [5]
    build(hello, android, *flags)
    assert inspect(exe, arch, ANDROID) == [5, 4]
    run(exe, arch, "Hello, world!")
    for mode in [flags, ["--no-opt"], ["-g"]]:
        build(src, linux, *mode, env_android=True)
        assert inspect(exe, arch, ANDROID) == [5, 4, 6]
        run(exe, arch, "globals")
    for source, extra, output, binary in [(member, [], exe, exe),
                                          (ws, ["--workspace"], ws / "out", ws / "out/mobile")]:
        # One cache and the same argv except for the environment switch.
        def compile_mobile(target, enabled=False):
            return build(source, target, *flags, *extra, output=output, env_android=enabled)
        assert "cache hit" not in compile_mobile(linux)
        normal = binary.read_bytes()
        inspect(binary, arch, 4096)
        run(binary, arch, "linux")
        assert "cache hit" not in compile_mobile(linux, True)
        mobile = binary.read_bytes()
        assert mobile != normal and inspect(binary, arch, ANDROID) == [5, 4, 6]
        run(binary, arch, "android", trace="poll")
        assert "cache hit" in compile_mobile(android) and binary.read_bytes() == mobile
        assert "cache hit" in compile_mobile(linux) and binary.read_bytes() == normal
    for flag in ("--emit-obj", "--dylib", "--link-c", "--link-base=0", "--kernel"):
        assert "Android" in build(src, android, flag, status=2)
    build(ROOT / "tests/fixtures/sqlite_snapshots.swt", android, *flags)
    inspect(exe, arch, ANDROID)
    run(exe, arch, "SQLITE_SNAPSHOTS_OK", trace="backup")
    assert not list(root.glob("pinned.sqlite.sweat_bak.*"))
    check_baselines(compiler, root, linux)
    if arch == "aarch64":
        # The trailing literal fits in ADR's 1 MiB range with 4 KiB padding
        # but needs ADRP+ADD after aligning .rodata to a 16 KiB page.
        prefix = "x" * (1014 * 1024)
        for declaration, update in [("", ""), ("var n: Int = 1", "  unsafe { n += 1 }")]:
            src.write_text(f'''module adr_boundary
use std.io (println)
{declaration}
fn main() io {{
{update}
  println("{prefix}")
  println("end")
}}
''')
            build(src, android, *flags)
            assert inspect(exe, arch, ANDROID) == ([5, 4, 6] if declaration else [5, 4])
            run(exe, arch, prefix + "\nend")
    if arch == "x86_64":
        src.write_text(dispatch_source())
        build(src, android, *flags)
        assert inspect(exe, arch, ANDROID).count(5) >= 3
        for length in (1, 105, 199):
            run(exe, arch, "dispatch", "x" * length)
        src.write_text(dispatch_source(cold=True))
        build(src, android, *flags)
        assert inspect(exe, arch, ANDROID) == [5, 4, 5]
        run(exe, arch, "dispatch", "x" * 199)
    print(f"PASS {arch}: Android loads, globals, polling, SQLite backups and Linux cache isolation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    for target in ("x86_64", "aarch64"):
        with tempfile.TemporaryDirectory(prefix="sweat-android-") as folder:
            check(args.compiler.resolve(), Path(folder), target)
