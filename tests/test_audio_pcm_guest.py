#!/usr/bin/env python3
"""Live ALSA queue checks inside an isolated, offline QEMU guest.

Opt-in only. Unless both inputs below are set explicitly, this script
prints SKIP and exits 0 without invoking a compiler, QEMU or any audio
device:

    SWEAT_AUDIO_GUEST_KERNEL=/path/to/vmlinuz \\
    SWEAT_AUDIO_GUEST_MODULES=/path/to/kernel-modules-dir \\
    python3 tests/test_audio_pcm_guest.py [--compiler build/sweat-stage2]

SWEAT_AUDIO_GUEST_MODULES is either the modules directory of one kernel
release (containing kernel/sound/...) or a parent such as
/usr/lib/modules containing a release directory. The kernel image and
the modules must be the same release (for example both taken from one
distro ``linux`` package); a mismatch fails module loading in the guest.

When opted in, the test:

* builds a small Sweat guest program that adopts the bridge queues with
  AudioStream.capture_with_queue / playback_with_queue, feeds a known
  S16 stereo pattern through the playback queue, and verifies it arrives
  in the capture queue; then runs a @realtime DuplexBridge tick
  (take_capture, halve, put_playback) in a closed loop and verifies the
  halved pattern, counters and a zero allocation delta;
* boots the supplied kernel under qemu-system-x86_64 with an initramfs
  whose init loads soundcore, snd, snd-timer, snd-pcm and snd-aloop
  (copied from the supplied modules, decompressed when needed) from
  inside the guest, so the only sound card that exists is the kernel's
  virtual loopback (device 0 playback cabled to device 1 capture);
* runs QEMU with -audiodev none, -nic none, no disk image, no device
  passthrough and the serial console redirected to a log file. The host
  sound system, host /dev/snd nodes and host networking are never used:
  the guest binary is only ever executed inside the guest, and the host
  side merely builds it.

KVM is used when /dev/kvm is readable and writable, otherwise QEMU
falls back to TCG emulation (slower). See docs/AUDIO_PERFORMANCE.md
("Live loopback in an offline QEMU guest") for what this does and does
not cover.
"""
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
from elf_checks import parse_elf64  # noqa: E402

SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
if "--compiler" in sys.argv[1:-1]:
    SWEAT = os.path.abspath(sys.argv[sys.argv.index("--compiler") + 1])

KERNEL_ENV = "SWEAT_AUDIO_GUEST_KERNEL"
MODULES_ENV = "SWEAT_AUDIO_GUEST_MODULES"
QEMU_ENV = "SWEAT_AUDIO_GUEST_QEMU"
TIMEOUT_ENV = "SWEAT_AUDIO_GUEST_TIMEOUT"

FAILED = 0


def check(name, ok, detail=""):
    global FAILED
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILED += 1
        if detail:
            print("      " + str(detail)[-6000:].replace("\n", "\n      "))


def run(cmd, cwd=None, timeout=300):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, cwd=cwd, timeout=timeout)


# --------------------------------------------------------------------------
# Guest program. Built on the host, executed only inside the guest.
# snd-aloop cables card 0 device 0 playback to device 1 capture (and the
# reverse), so playback opens device 0 and capture opens device 1.
GUEST_SRC = r"""use std.audio (
  AudioConfig, AudioStream, DuplexBridge, open_pcm, AUDIO_CAPTURE, AUDIO_PLAYBACK,
  AUDIO_FORMAT_S16_LE, DUPLEX_BLOCK_SAMPLES
)
use std.io (println)
use std.rt (heap_alloc_count, to_int, to_usize)
use std.time (sleep_ms)

@realtime
fn tick_half(inout bridge: DuplexBridge, inout block: [F32; DUPLEX_BLOCK_SAMPLES], frames: Int) -> Int {
  let _got = bridge.take_capture(inout block, frames)
  var i = 0
  let n = frames * 2
  while i < n {
    block[to_usize(i)] = block[to_usize(i)] * 0.5f32
    i += 1
  }
  bridge.put_playback(block, 0, frames)
}

fn run_guest() io fails IoError -> Unit {
  let cfg = AudioConfig.new(AUDIO_FORMAT_S16_LE, 2, 48000)
  var bridge = DuplexBridge.new(cfg, 8192) else panic("duplex bridge")
  let cap_pcm = open_pcm(0, 1, AUDIO_CAPTURE, cfg)?
  var cap = AudioStream.capture_with_queue(cap_pcm, bridge.capture) else panic("capture config")
  let play_pcm = open_pcm(0, 0, AUDIO_PLAYBACK, cfg)?
  var play = AudioStream.playback_with_queue(play_pcm, bridge.playback) else panic("playback config")
  let period = cap.config().period_frames
  println("GUEST_CFG period={period} rate={cap.config().rate} ch={cap.config().channels} fmt={cap.config().format} buffer={cap.config().buffer_frames}")

  var src: [F32; DUPLEX_BLOCK_SAMPLES] = [0.0f32; DUPLEX_BLOCK_SAMPLES]
  var sidx = 0
  while sidx < 1024 {
    if sidx % 2 == 0 {
      src[to_usize(sidx)] = 0.5f32
    } else {
      src[to_usize(sidx)] = -0.25f32
    }
    sidx += 1
  }
  var block: [F32; DUPLEX_BLOCK_SAMPLES] = [0.0f32; DUPLEX_BLOCK_SAMPLES]

  /* Phase 1: pre-fill the playback queue, start both queue streams, and
     observe the pattern leaving playback, crossing the kernel loopback
     device and arriving in the capture queue. No DSP tick runs here. */
  let pre = bridge.playback.push_from(src, 0, 512)
  (inout cap).start()?
  (inout play).start()?
  var hits = 0
  var total1 = 0
  var nonzero1 = 0
  var polls = 0
  while hits < 256 && polls < 6000 {
    let avail = bridge.readable_frames()
    if avail > 0 {
      var want = avail
      if want > 512 {
        want = 512
      }
      let got = bridge.capture.pop_into(inout block, want)
      var i = 0
      while i < got {
        let l = block[to_usize(i * 2)]
        let r = block[to_usize(i * 2 + 1)]
        if l == 0.5f32 && r == -0.25f32 {
          hits += 1
        }
        if l != 0.0f32 || r != 0.0f32 {
          nonzero1 += 1
        }
        i += 1
      }
      total1 += got
    } else {
      sleep_ms(2u64)
    }
    polls += 1
  }
  println("GUEST_PHASE1 pre={pre} hits={hits} total={total1} nonzero={nonzero1} polls={polls}")

  /* Phase 2: closed DSP loop. Inject the pattern through the bridge and
     run the @realtime tick (take_capture, halve, put_playback) whenever a
     full chunk is waiting. The block after a tick holds half of what the
     capture queue delivered, so first-pass pattern frames read
     (0.25, -0.125) here. */
  let injected = bridge.put_playback(src, 0, 512)
  var ticks = 0
  var quarter = 0
  var post_nonzero = 0
  var tick_allocs = 0
  var polls2 = 0
  while quarter < 128 && polls2 < 8000 {
    if bridge.readable_frames() >= 256 {
      let before = heap_alloc_count()
      let queued = tick_half(inout bridge, inout block, 256)
      tick_allocs += to_int(heap_alloc_count() - before)
      ticks += queued
      var i = 0
      while i < 256 {
        let l = block[to_usize(i * 2)]
        let r = block[to_usize(i * 2 + 1)]
        if l == 0.25f32 && r == -0.125f32 {
          quarter += 1
        }
        if l != 0.0f32 || r != 0.0f32 {
          post_nonzero += 1
        }
        i += 1
      }
    } else {
      sleep_ms(2u64)
    }
    polls2 += 1
  }
  println("GUEST_PHASE2 injected={injected} ticks={ticks} quarter={quarter} post_nonzero={post_nonzero} tick_allocs={tick_allocs} polls={polls2}")

  (inout cap).stop()
  (inout play).stop()
  println("GUEST_COUNTERS cap_frames={cap.frames()} play_frames={play.frames()} cap_error={cap.error()} play_error={play.error()} cap_xruns={cap.xruns()} play_xruns={play.xruns()} cap_underruns={cap.underruns()} play_underruns={play.underruns()} bridge_underruns={bridge.underruns} bridge_padded={bridge.padded} bridge_overruns={bridge.overruns} bridge_processed={bridge.processed}")
  if hits >= 256 && quarter >= 128 && bridge.processed >= 512 && cap.frames() > 0 && play.frames() > 0 && cap.error() == 0 && play.error() == 0 {
    println("GUEST_PASS")
  } else {
    println("GUEST_FAIL hits={hits} quarter={quarter}")
    panic("guest assertions")
  }
}

fn main() io -> Unit {
  match run_guest() {
    .ok(_) {}
    .err(e) {
      println("GUEST_FAIL io={e.code} {e.message}")
      panic("guest io")
    }
  }
}
"""

# --------------------------------------------------------------------------
# Guest init: mounts, loads the ALSA modules in dependency order with
# finit_module, waits for the loopback nodes, runs /guest, powers off.
INIT_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void load_module(const char *path, const char *params) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("INIT module %s open failed errno=%d\n", path, errno);
        return;
    }
    int r = syscall(SYS_finit_module, fd, params, 0);
    printf("INIT module %s finit=%d errno=%d\n", path, r, errno);
    close(fd);
}

int main(void) {
    if (getpid() != 1) return 125;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("INIT start\n");
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/dev", 0755);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    int m = mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    printf("INIT mounts devtmpfs=%d errno=%d\n", m, errno);

    load_module("/modules/soundcore.ko", "");
    load_module("/modules/snd.ko", "");
    load_module("/modules/snd-timer.ko", "");
    load_module("/modules/snd-pcm.ko", "");
    load_module("/modules/snd-aloop.ko", "enable=1 index=0");

    const char *nodes[2] = {"/dev/snd/pcmC0D0p", "/dev/snd/pcmC0D1c"};
    for (int wait = 0; wait < 100; wait++) {
        if (access(nodes[0], F_OK) == 0 && access(nodes[1], F_OK) == 0) {
            printf("INIT devices ok after %d\n", wait);
            break;
        }
        if (wait == 99) {
            printf("INIT devices missing p=%d c=%d\n",
                   access(nodes[0], F_OK), access(nodes[1], F_OK));
        }
        usleep(100000);
    }

    pid_t pid = fork();
    if (pid == 0) {
        execl("/guest", "guest", (char *)NULL);
        printf("INIT exec guest failed errno=%d\n", errno);
        _exit(127);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid) {
        printf("INIT guest wait failed errno=%d\n", errno);
    } else if (WIFEXITED(status)) {
        printf("INIT guest_rc=%d\n", WEXITSTATUS(status));
    } else if (WIFSIGNALED(status)) {
        printf("INIT guest_rc=signal-%d\n", WTERMSIG(status));
    } else {
        printf("INIT guest_rc=status-%d\n", status);
    }
    fflush(stdout);
    sync();
    syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_CMD_POWER_OFF, NULL);
    _exit(0);
}
"""

# Modules the guest init loads, in dependency order:
# (relative path under the modules dir, name inside the initramfs).
MODULES = [
    ("kernel/sound/soundcore.ko", "soundcore.ko"),
    ("kernel/sound/core/snd.ko", "snd.ko"),
    ("kernel/sound/core/snd-timer.ko", "snd-timer.ko"),
    ("kernel/sound/core/snd-pcm.ko", "snd-pcm.ko"),
    ("kernel/sound/drivers/snd-aloop.ko", "snd-aloop.ko"),
]


def _has_aloop(cand):
    return any(os.path.exists(os.path.join(
        cand, "kernel/sound/drivers/snd-aloop.ko" + suffix))
        for suffix in ("", ".zst", ".xz"))


def resolve_modules_dir(path, kernel=""):
    """Accept a release dir or a parent holding release dirs.

    For a parent, prefer the subdirectory named after the kernel image's
    own release directory (``.../<release>/vmlinuz``); picking a different
    release would fail vermagic checks when the guest loads the modules.
    """
    if _has_aloop(path):
        return path
    cands = []
    release = os.path.basename(os.path.dirname(os.path.abspath(kernel))) if kernel else ""
    if release:
        cands.append(os.path.join(path, release))
    cands += sorted(glob.glob(os.path.join(path, "*")))
    for cand in cands:
        if _has_aloop(cand):
            return cand
    return None


def find_module(modules_dir, rel):
    for suffix in ("", ".zst", ".xz"):
        path = os.path.join(modules_dir, rel + suffix)
        if os.path.exists(path):
            return path
    return None


def unpack_module(src, dst):
    """Copy a .ko, or decompress .ko.zst/.ko.xz into dst. Returns error text or ''."""
    if src.endswith(".ko"):
        shutil.copyfile(src, dst)
        return ""
    tool, flag = ("zstd", "-d") if src.endswith(".zst") else ("xz", "-d")
    exe = shutil.which(tool)
    if not exe:
        return f"{src}: decompressor {tool} not found"
    with open(dst, "wb") as out:
        r = subprocess.run([exe, flag, "-q", "-c", src], stdout=out,
                           stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        return f"{src}: {tool} failed: {r.stderr.strip()}"
    return ""


def kv(text, marker):
    """Parse 'key=<int>' fields from the serial line containing marker."""
    m = re.search(rf"{re.escape(marker)}[^\n]*", text)
    if not m:
        return None
    out = {}
    for k, v in re.findall(r"(\w+)=(-?\d+)", m.group(0)):
        out[k] = int(v)
    return out


def main():
    kernel = os.environ.get(KERNEL_ENV, "")
    modules = os.environ.get(MODULES_ENV, "")
    if not kernel or not modules:
        print(f"  [SKIP] offline QEMU loopback guest (set {KERNEL_ENV} and "
              f"{MODULES_ENV} to opt in; see docs/AUDIO_PERFORMANCE.md)")
        return 0

    kernel = os.path.abspath(os.path.expanduser(kernel))
    modules = os.path.abspath(os.path.expanduser(modules))
    try:
        timeout = max(30, int(os.environ.get(TIMEOUT_ENV, "180")))
    except ValueError:
        timeout = 180

    print("=== std.audio live queues in an offline QEMU guest (snd-aloop) ===")
    check(f"{KERNEL_ENV} names an existing x86-64 bzImage",
          os.path.isfile(kernel) and _is_bzimage(kernel), kernel)
    modules_dir = resolve_modules_dir(modules, kernel) if os.path.isdir(modules) else None
    check(f"{MODULES_ENV} names a kernel modules dir with snd-aloop",
          modules_dir is not None, modules)

    qemu = os.environ.get(QEMU_ENV) or shutil.which("qemu-system-x86_64")
    gcc = shutil.which("gcc") or shutil.which("cc")
    tools_ok = bool(qemu and gcc and shutil.which("cpio") and shutil.which("gzip"))
    check("qemu-system-x86_64, gcc, cpio and gzip available", tools_ok,
          f"qemu={qemu} gcc={gcc}")
    check("compiler exists", os.path.exists(SWEAT), SWEAT)
    if FAILED:
        print(f"\nResults: FAIL ({FAILED} failures)")
        return 1

    work = tempfile.mkdtemp(prefix="audio-pcm-guest-")
    try:
        # --- build the guest program (never executed on the host) ---
        guest_src = os.path.join(work, "guest.swt")
        with open(guest_src, "w") as f:
            f.write(GUEST_SRC)
        guest_bin = os.path.join(work, "guest")
        b = run([SWEAT, "build", guest_src, "--no-cache", "-o", guest_bin])
        check("build guest program", b.returncode == 0, b.stdout + b.stderr)
        if b.returncode != 0:
            return _finish()
        _, machine, _, _ = parse_elf64(guest_bin)
        check("guest program is x86-64 ELF", machine == 62, f"machine={machine}")

        # --- build the guest init and assemble the initramfs ---
        init_c = os.path.join(work, "init.c")
        init_bin = os.path.join(work, "init")
        with open(init_c, "w") as f:
            f.write(INIT_C)
        b = run([gcc, "-static", "-O2", "-o", init_bin, init_c])
        check("build static guest init", b.returncode == 0, b.stdout + b.stderr)
        if b.returncode != 0:
            return _finish()

        rootfs = os.path.join(work, "rootfs")
        moddir = os.path.join(rootfs, "modules")
        os.makedirs(moddir)
        unpack_err = ""
        for rel, name in MODULES:
            src = find_module(modules_dir, rel)
            if src is None:
                unpack_err = f"missing module {rel} under {modules_dir}"
                break
            unpack_err = unpack_module(src, os.path.join(moddir, name))
            if unpack_err:
                break
        check("copy/decompress guest kernel modules", not unpack_err, unpack_err)
        if unpack_err:
            return _finish()
        shutil.copyfile(init_bin, os.path.join(rootfs, "init"))
        shutil.copyfile(guest_bin, os.path.join(rootfs, "guest"))
        os.chmod(os.path.join(rootfs, "init"), 0o755)
        os.chmod(os.path.join(rootfs, "guest"), 0o755)
        initrd = os.path.join(work, "initramfs.cpio.gz")
        with open(initrd, "wb") as out:
            find = subprocess.run(["find", ".", "-print0"], cwd=rootfs,
                                  stdout=subprocess.PIPE)
            cpio = subprocess.run(["cpio", "--null", "-o", "-H", "newc"],
                                  cwd=rootfs, input=find.stdout,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            gz = subprocess.run(["gzip", "-9c"], input=cpio.stdout, stdout=out)
        pack_ok = (find.returncode == 0 and cpio.returncode == 0
                   and gz.returncode == 0 and os.path.getsize(initrd) > 0)
        check("pack initramfs", pack_ok and os.path.getsize(initrd) > 0, initrd)
        if not pack_ok:
            return _finish()

        # --- boot the guest. Fixed command: no host audio backend is
        # attached (there is no audio device at all), no NIC, no disk. ---
        serial = os.path.join(work, "serial.log")
        kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
        cmd = [qemu, "-machine", "q35",
               "-accel", "kvm" if kvm_ok else "tcg",
               "-cpu", "host" if kvm_ok else "max",
               "-m", "512",
               "-display", "none", "-monitor", "none",
               "-serial", f"file:{serial}",
               "-audiodev", "none,id=aud0",
               "-nic", "none",
               "-no-reboot",
               "-kernel", kernel,
               "-initrd", initrd,
               "-append", "console=ttyS0,115200 panic=-1 loglevel=7"]
        try:
            r = run(cmd, timeout=timeout)
            qemu_detail = (r.stdout + r.stderr).strip()
            qemu_ok = r.returncode == 0
        except subprocess.TimeoutExpired:
            qemu_detail = f"QEMU timed out after {timeout}s"
            qemu_ok = False
        log = ""
        if os.path.exists(serial):
            with open(serial, errors="replace") as f:
                log = f.read()
        check("QEMU guest boots, runs and powers off", qemu_ok, qemu_detail)
        check("guest init found the loopback PCM nodes",
              "INIT devices ok" in log, _tail(log))
        check("guest init reports every module loaded",
              log.count("finit=0") >= len(MODULES), _tail(log))

        p1 = kv(log, "GUEST_PHASE1") or {}
        check("playback_with_queue pattern crossed snd-aloop to capture_with_queue",
              p1.get("pre") == 512 and p1.get("hits", 0) >= 256
              and p1.get("nonzero", 0) >= 256, _tail(log))
        p2 = kv(log, "GUEST_PHASE2") or {}
        check("@realtime DuplexBridge tick recirculated the halved pattern "
              "with zero allocations",
              p2.get("quarter", 0) >= 128 and p2.get("tick_allocs") == 0
              and p2.get("injected") == 512, _tail(log))
        counters = kv(log, "GUEST_COUNTERS") or {}
        print("  Loopback:", p1, p2, counters)
        check("stream/bridge counters healthy (frames moved, no device errors)",
              counters.get("cap_frames", 0) > 0 and counters.get("play_frames", 0) > 0
              and counters.get("cap_error") == 0 and counters.get("play_error") == 0
              and counters.get("bridge_processed", 0) >= 512, _tail(log))
        check("guest program reports PASS and exits 0",
              "GUEST_PASS" in log and "INIT guest_rc=0" in log, _tail(log))
        return _finish()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _is_bzimage(path):
    try:
        with open(path, "rb") as f:
            f.seek(0x202)
            return f.read(4) == b"HdrS"
    except OSError:
        return False


def _tail(log):
    lines = [ln for ln in log.splitlines()
             if "INIT" in ln or "GUEST" in ln or "panic" in ln]
    return "\n".join(lines[-30:])


def _finish():
    print(f"\nResults: {'FAIL' if FAILED else 'PASS'} ({FAILED} failures)")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
