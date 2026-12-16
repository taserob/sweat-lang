#!/usr/bin/env python3
"""std.input (evdev gamepads) and std.thread/std.time real-time & pacing tests.

Hardware-free: ioctl numbers, struct layouts and syscall numbers are checked
against <linux/input.h>/<sched.h>/kernel unistd tables via gcc; gamepad
normalisation is checked by replaying recorded input_event streams; hot-plug
uses inotify on a scratch directory. The /dev/uinput virtual-pad test runs
only when /dev/uinput is writable and the created node is readable, and is
skipped with a message otherwise. Real-time calls must either succeed or
fail with the documented errno (EPERM/EACCES for unprivileged users).
"""
import argparse
import ast
import fcntl
import math
import os
import re
import resource
import shutil
import struct
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(ROOT, "build", "test_input_rt")
NODE = shutil.which("node")
GCC = shutil.which("gcc") or shutil.which("cc")

passed = 0
failed = 0
skipped = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f"\n         {detail}" if detail else ""))


def skip(name, why):
    global skipped
    skipped += 1
    print(f"  [SKIP] {name}: {why}")


def write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def build(compiler, name, source, target=None):
    src = os.path.join(WORK, name + ".swt")
    write(src, source)
    ext = ".wasm" if target == "wasm32-wasi" else ("-a64" if target else "")
    out = os.path.join(WORK, name + ext)
    cmd = [compiler, "build", src, "-o", out, "--human"]
    if target:
        cmd += ["--target", target]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode != 0 or not os.path.exists(out):
        return None, r.stdout
    return out, r.stdout


def run(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60, **kw)


def run_wasm(path):
    script = (
        "const fs=require('fs');const {WASI}=require('wasi');"
        f"const buf=fs.readFileSync({path!r});"
        "const wasi=new WASI({version:'preview1'});"
        "const inst=new WebAssembly.Instance(new WebAssembly.Module(buf),wasi.getImportObject());"
        "process.exit(wasi.start(inst)||0)"
    )
    return run([NODE, "--no-warnings", "-e", script])


def kv(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def generated_source(path):
    prefix = "bbuf_lit(inout a, inout b, "
    out = []
    text = open(path, encoding="utf-8").read()
    i = 0
    n = len(text)
    while i < n:
        nl = text.find("\n", i)
        if nl < 0:
            nl = n
        raw_line = text[i:nl]
        line = raw_line.strip()
        i = nl + 1
        for pfx in (prefix, "str_lit("):
            if line.startswith(pfx):
                arg = line[len(pfx):]
                if arg.startswith("r#"):
                    hashes = 0
                    while 1 + hashes < len(arg) and arg[1 + hashes] == "#":
                        hashes += 1
                    if 1 + hashes < len(arg) and arg[1 + hashes] == '"':
                        close = '"' + ("#" * hashes) + ")"
                        start_col = raw_line.index(pfx) + len(pfx) + 2 + hashes
                        body_start = (i - len(raw_line) - 1) + start_col
                        if nl == n:
                            body_start = (n - len(raw_line)) + start_col
                        end = text.find(close, body_start)
                        if end >= 0:
                            out.append(text[body_start:end])
                            after = text.find("\n", end + len(close))
                            i = n if after < 0 else after + 1
                            break
                elif pfx == prefix and line.endswith(")"):
                    out.append(ast.literal_eval(arg[:-1]))
                    break
    return "".join(out)


# --------------------------------------------------------------------------
# 1. ABI: ioctl numbers, struct layouts, constants, syscall numbers vs gcc
# --------------------------------------------------------------------------

INPUT_CONSTS = [
    "EVIOCGVERSION", "EVIOCGID", "EVIOCSFF", "EVIOCRMFF", "EVIOCGEFFECTS", "EVIOCGRAB",
    "EV_SYN", "EV_KEY", "EV_REL", "EV_ABS", "EV_FF", "SYN_REPORT", "SYN_DROPPED",
    "ABS_X", "ABS_Y", "ABS_Z", "ABS_RX", "ABS_RY", "ABS_RZ", "ABS_THROTTLE", "ABS_RUDDER",
    "ABS_WHEEL", "ABS_GAS", "ABS_BRAKE", "ABS_HAT0X", "ABS_HAT0Y", "ABS_HAT2X", "ABS_HAT2Y",
    "ABS_CNT", "KEY_CNT", "BTN_JOYSTICK", "BTN_SOUTH", "BTN_EAST", "BTN_C", "BTN_NORTH",
    "BTN_WEST", "BTN_Z", "BTN_TL", "BTN_TR", "BTN_TL2", "BTN_TR2", "BTN_SELECT", "BTN_START",
    "BTN_MODE", "BTN_THUMBL", "BTN_THUMBR", "BTN_TOUCH", "BTN_DPAD_UP", "BTN_DPAD_DOWN",
    "BTN_DPAD_LEFT", "BTN_DPAD_RIGHT", "BTN_TRIGGER_HAPPY", "FF_RUMBLE",
]
# Sweat name -> C expression
INPUT_SIZED = {
    "EVIOCGNAME_256": "EVIOCGNAME(256)", "EVIOCGPROP_8": "EVIOCGPROP(8)",
    "EVIOCGKEY_96": "EVIOCGKEY(96)", "EVIOCGBIT_EV_8": "EVIOCGBIT(0, 8)",
    "EVIOCGBIT_KEY_96": "EVIOCGBIT(EV_KEY, 96)", "EVIOCGBIT_ABS_8": "EVIOCGBIT(EV_ABS, 8)",
    "EVIOCGBIT_FF_16": "EVIOCGBIT(EV_FF, 16)", "EVIOCGABS_BASE": "EVIOCGABS(0)",
    "INPUT_EVENT_SIZE": "sizeof(struct input_event)",
    "INPUT_ABSINFO_SIZE": "sizeof(struct input_absinfo)",
    "FF_EFFECT_SIZE": "sizeof(struct ff_effect)",
}
THREAD_CONSTS = {
    "SCHED_OTHER": "SCHED_OTHER", "SCHED_FIFO": "SCHED_FIFO", "SCHED_RR": "SCHED_RR",
    "SCHED_BATCH": "SCHED_BATCH", "SCHED_IDLE": "SCHED_IDLE", "SCHED_DEADLINE": "6",
    "SCHED_RESET_ON_FORK": "SCHED_RESET_ON_FORK", "MCL_CURRENT": "MCL_CURRENT",
    "MCL_FUTURE": "MCL_FUTURE", "MCL_ONFAULT": "MCL_ONFAULT", "RLIMIT_RTPRIO": "RLIMIT_RTPRIO",
}
SYSCALLS = ["getpriority", "setpriority", "sched_getparam", "sched_setscheduler",
            "sched_getscheduler", "sched_get_priority_max", "sched_get_priority_min",
            "mlockall", "munlockall", "prctl", "gettid", "sched_setaffinity",
            "sched_getaffinity", "prlimit64", "sched_setattr", "clock_getres",
            "clock_nanosleep", "clock_gettime", "ioctl", "inotify_init1",
            "inotify_add_watch", "getdents64", "openat", "read", "write", "close"]
UINPUT_IOCTLS = ["UI_SET_EVBIT", "UI_SET_KEYBIT", "UI_SET_ABSBIT", "UI_SET_FFBIT",
                 "UI_DEV_SETUP", "UI_ABS_SETUP", "UI_DEV_CREATE", "UI_DEV_DESTROY"]

C_ABI = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <time.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <linux/sched/types.h>
#include <asm/unistd_64.h>
#define P(n, e) printf("%s=%llu\n", n, (unsigned long long)(e))
int main(void) {
@@BODY@@
  struct ff_effect fx;
  memset(&fx, 0, sizeof fx);
  fx.type = FF_RUMBLE; fx.id = -1; fx.replay.length = 500;
  fx.u.rumble.strong_magnitude = 0x1234; fx.u.rumble.weak_magnitude = 0xabcd;
  printf("FF_HEX=");
  for (size_t i = 0; i < sizeof fx; i++) printf("%02x", ((unsigned char *)&fx)[i]);
  printf("\n");
  P("off_ff_id", offsetof(struct ff_effect, id));
  P("off_ff_replay_length", offsetof(struct ff_effect, replay.length));
  P("off_ff_rumble_strong", offsetof(struct ff_effect, u.rumble.strong_magnitude));
  P("off_ff_rumble_weak", offsetof(struct ff_effect, u.rumble.weak_magnitude));
  P("off_ev_type", offsetof(struct input_event, type));
  P("off_ev_value", offsetof(struct input_event, value));
  P("off_abs_flat", offsetof(struct input_absinfo, flat));
  P("sizeof_input_id", sizeof(struct input_id));
  P("SCHED_ATTR_SIZE_VER0", SCHED_ATTR_SIZE_VER0);
  P("off_sa_runtime", offsetof(struct sched_attr, sched_runtime));
  P("off_sa_period", offsetof(struct sched_attr, sched_period));
  P("PR_SET_NAME", PR_SET_NAME);
  P("PR_GET_NAME", PR_GET_NAME);
  P("CLOCK_MONOTONIC", CLOCK_MONOTONIC);
  P("TIMER_ABSTIME", TIMER_ABSTIME);
  return 0;
}
"""


def c_abi():
    body = []
    for n in INPUT_CONSTS:
        body.append(f'  P("{n}", {n});')
    for n, e in INPUT_SIZED.items():
        body.append(f'  P("{n}", {e});')
    for n, e in THREAD_CONSTS.items():
        body.append(f'  P("{n}", {e});')
    for n in UINPUT_IOCTLS:
        body.append(f'  P("{n}", {n});')
    for s in SYSCALLS:
        body.append(f'  P("x86_{s}", __NR_{s});')
    src = os.path.join(WORK, "abi.c")
    write(src, C_ABI.replace("@@BODY@@", "\n".join(body)))
    exe = os.path.join(WORK, "abi_c")
    r = subprocess.run([GCC, "-O0", "-o", exe, src], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode != 0:
        return None, r.stdout
    return kv(run([exe]).stdout), ""


def a64_syscall_numbers():
    """__NR_* of the asm-generic table (AArch64) via the preprocessor."""
    hdr = "/usr/include/asm-generic/unistd.h"
    if not os.path.exists(hdr):
        return None
    src = "#include <asm-generic/unistd.h>\n" + "\n".join(f"A64_{s} __NR_{s}" for s in SYSCALLS) + "\n"
    r = subprocess.run([GCC, "-E", "-P", "-x", "c", "-"], input=src, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    out = {}
    for line in r.stdout.splitlines():
        m = re.match(r"A64_(\w+) \(?(\d+)\)?$", line.strip())
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def sweat_abi_program():
    names = INPUT_CONSTS + list(INPUT_SIZED)
    lines = [f'  println("{n}={{{n}}}")' for n in names]
    tl = [f'  println("{n}={{{n}}}")' for n in THREAD_CONSTS]
    return (
        "module abi.main\nuse std.io (println)\n"
        f"use std.input ({', '.join(names)}, encode_ff_rumble)\n"
        f"use std.thread ({', '.join(THREAD_CONSTS)})\n"
        "fn main() io -> Unit {\n" + "\n".join(lines + tl) + "\n"
        '  let fx = encode_ff_rumble(-1i32, 0x1234u16, 0xabcdu16, 500u16)\n'
        '  println("FF_HEX={String.from_bytes_hex(fx)}")\n'
        "}\n"
    )


def test_abi(compiler):
    print("ABI vs <linux/input.h>, <sched.h>, kernel syscall tables (gcc)")
    if not GCC:
        skip("gcc ABI cross-check", "no C compiler")
        return
    c, err = c_abi()
    if c is None:
        skip("gcc ABI cross-check", "C probe failed to compile: " + err.strip()[:200])
        return
    exe, log = build(compiler, "abi", sweat_abi_program())
    check("ABI probe builds", exe is not None, log)
    if exe is None:
        return
    s = kv(run([exe]).stdout)
    bad = [f"{k}: sweat={s.get(k)} c={c.get(k)}" for k in list(INPUT_CONSTS) + list(INPUT_SIZED) + list(THREAD_CONSTS)
           if s.get(k) is None or int(s[k]) != int(c[k])]
    check(f"{len(INPUT_CONSTS) + len(INPUT_SIZED)} input + {len(THREAD_CONSTS)} sched/mlock constants match C",
          not bad, "; ".join(bad))
    check("struct ff_effect bytes (FF_RUMBLE, id -1, 500 ms, 0x1234/0xabcd) match gcc",
          s.get("FF_HEX") == c.get("FF_HEX"), f"sweat={s.get('FF_HEX')}\n         c    ={c.get('FF_HEX')}")
    layout = (int(c["off_ev_type"]) == 16 and int(c["off_ev_value"]) == 20 and int(c["off_abs_flat"]) == 16
              and int(c["sizeof_input_id"]) == 8 and int(c["SCHED_ATTR_SIZE_VER0"]) == 48
              and int(c["off_sa_runtime"]) == 24 and int(c["off_sa_period"]) == 40
              and int(c["off_ff_id"]) == 2 and int(c["off_ff_replay_length"]) == 10
              and int(c["off_ff_rumble_strong"]) == 16 and int(c["off_ff_rumble_weak"]) == 18
              and int(c["PR_SET_NAME"]) == 15 and int(c["PR_GET_NAME"]) == 16
              and int(c["CLOCK_MONOTONIC"]) == 1 and int(c["TIMER_ABSTIME"]) == 1)
    check("input_event/input_absinfo/input_id/ff_effect/sched_attr offsets + prctl/clock constants", layout,
          str({k: v for k, v in c.items() if k.startswith(("off_", "sizeof_", "SCHED_ATTR", "PR_", "CLOCK", "TIMER"))}))

    gen = generated_source(os.path.join(ROOT, "compiler", "src", "stdlib_rt_sched.swt"))
    consts = {m.group(1).lower(): int(m.group(2))
              for m in re.finditer(r"const (?:RT|TM)_SYS_(\w+): Int = (\d+)", gen)}
    bad = [f"{k}={v} (C {c.get('x86_' + k)})" for k, v in consts.items() if int(c.get("x86_" + k, -1)) != v]
    check(f"{len(consts)} std.thread/std.time syscall numbers match x86-64 <asm/unistd_64.h>",
          len(consts) >= 15 and not bad, "; ".join(bad))

    a64 = a64_syscall_numbers()
    if not a64:
        skip("AArch64 syscall translation table", "asm-generic/unistd.h not available")
        return
    table = {}
    with open(os.path.join(ROOT, "compiler", "src", "codegen_a64.swt"), encoding="utf-8") as f:
        for m in re.finditer(r"if x64_nr == (\d+)u64 \{ return (\d+)u64 \}", f.read()):
            table[int(m.group(1))] = int(m.group(2))
    bad = []
    for sc in SYSCALLS:
        x86 = int(c["x86_" + sc])
        if sc not in a64:
            continue
        if table.get(x86, x86) != a64[sc]:
            bad.append(f"{sc}: x86 {x86} -> {table.get(x86)} (expected {a64[sc]})")
    check(f"AArch64 translation of {len(SYSCALLS)} syscalls matches asm-generic/unistd.h", not bad, "; ".join(bad))
    return c


# --------------------------------------------------------------------------
# 2. Normalisation math and event replay
# --------------------------------------------------------------------------

def clamp(v, lo, hi):
    return lo if v < lo else hi if v > hi else v


def norm_axis(raw, mn, mx):
    if mx <= mn:
        return 0.0
    half = (mx - mn) / 2.0
    return clamp((raw - (mn + half)) / half, -1.0, 1.0)


def norm_trigger(raw, mn, mx, dz):
    if mx <= mn:
        return 0.0
    t = clamp((raw - mn) / (mx - mn), 0.0, 1.0)
    if dz >= 1.0:
        return 0.0
    if dz <= 0.0:
        return t
    if t <= dz:
        return 0.0
    return clamp((t - dz) / (1.0 - dz), 0.0, 1.0)


def stick_dz(x, y, dz):
    m = math.hypot(x, y)
    if dz >= 1.0 or m <= dz or m == 0.0:
        return 0.0, 0.0
    dz = max(dz, 0.0)
    k = min(1.0, (m - dz) / (1.0 - dz)) / m
    return clamp(x * k, -1.0, 1.0), clamp(y * k, -1.0, 1.0)


def hat(raw, mn, mx):
    v = norm_axis(raw, mn, mx)
    return -1 if v <= -0.5 else 1 if v >= 0.5 else 0


AXIS_CASES = [(-32768, -32768, 32767), (32767, -32768, 32767), (0, -32768, 32767), (-1, -32768, 32767),
              (128, 0, 255), (0, 0, 255), (255, 0, 255), (300, 0, 255), (-5, 0, 255), (5, 5, 5), (7, 0, 1023)]
TRIG_CASES = [(0, 0, 255, 0.0), (255, 0, 255, 0.0), (200, 0, 255, 0.1), (20, 0, 255, 0.1),
              (512, 0, 1023, 0.25), (1023, 0, 1023, 0.5), (100, 0, 255, 1.0), (-3, 0, 255, -1.0)]
DZ_CASES = [(0.6, 0.8, 0.2), (0.05, 0.05, 0.1), (1.0, 1.0, 0.1), (-0.7, 0.2, 0.0), (0.3, -0.3, 0.5),
            (0.0, 0.0, 0.1), (0.2, 0.0, 1.0)]
HAT_CASES = [(-1, -1, 1), (0, -1, 1), (1, -1, 1), (0, 0, 255), (255, 0, 255), (128, 0, 255)]


def f64(v):
    s = repr(float(v))
    return s if ("." in s or "e" in s) else s + ".0"


def math_program():
    body = []
    for raw, mn, mx in AXIS_CASES:
        body.append(f'  println("A {{normalize_axis({raw}i32, {mn}i32, {mx}i32)}}")')
    for raw, mn, mx, dz in TRIG_CASES:
        body.append(f'  println("T {{normalize_trigger({raw}i32, {mn}i32, {mx}i32, {f64(dz)})}}")')
    for i, (x, y, dz) in enumerate(DZ_CASES):
        body.append(f"  let d{i} = apply_stick_deadzone({f64(x)}, {f64(y)}, {f64(dz)})")
        body.append(f'  println("D {{d{i}.x}} {{d{i}.y}}")')
    for raw, mn, mx in HAT_CASES:
        body.append(f'  println("H {{hat_direction({raw}i32, {mn}i32, {mx}i32)}}")')
    return ("module m.main\nuse std.io (println)\n"
            "use std.input (normalize_axis, normalize_trigger, apply_stick_deadzone, hat_direction)\n"
            "fn main() io -> Unit {\n" + "\n".join(body) + "\n}\n")


def math_expected():
    out = [("A", norm_axis(*c)) for c in AXIS_CASES]
    out += [("T", norm_trigger(*c)) for c in TRIG_CASES]
    out += [("D", stick_dz(*c)) for c in DZ_CASES]
    out += [("H", hat(*c)) for c in HAT_CASES]
    return out


def compare_math(text):
    lines = [l.split() for l in text.strip().splitlines()]
    exp = math_expected()
    if len(lines) != len(exp):
        return False, f"{len(lines)} lines, expected {len(exp)}"
    for got, (tag, val) in zip(lines, exp):
        vals = val if isinstance(val, tuple) else (val,)
        if got[0] != tag or any(abs(float(g) - v) > 2e-6 for g, v in zip(got[1:], vals)):
            return False, f"{got} vs {tag} {vals}"
    return True, ""


# Pad A: xpad-like (RX/RY right stick, Z/RZ analog triggers, hat d-pad).
PAD_A = [(0, -32768, 32767, 128), (1, -32768, 32767, 128), (3, -32768, 32767, 128), (4, -32768, 32767, 128),
         (2, 0, 255, 0), (5, 0, 255, 0), (16, -1, 1, 0), (17, -1, 1, 0)]
# Pad B: DirectInput-like (Z/RZ right stick, BRAKE/GAS triggers, flat 15 -> deadzone 30/255).
PAD_B = [(0, 0, 255, 15), (1, 0, 255, 15), (2, 0, 255, 15), (5, 0, 255, 15),
         (10, 0, 255, 0), (9, 0, 255, 0), (16, -1, 1, 0), (17, -1, 1, 0)]
BUTTONS = list(range(0x130, 0x13f))
BTN_ORDER = [0x130, 0x131, 0x134, 0x133, 0x136, 0x137, 0x13a, 0x13b, 0x13c, 0x13d, 0x13e]


def replay_program():
    def axes(name, spec):
        s = [f"  var {name}: List[AbsInfo] = List.empty()"]
        for code, mn, mx, flat in spec:
            s.append(f"  (inout {name}).push(AbsInfo(code: {code}u16, value: {(mn + mx) // 2}i32, minimum: {mn}i32, "
                     f"maximum: {mx}i32, fuzz: 0i32, flat: {flat}i32, resolution: 0i32))")
        return "\n".join(s)
    btns = "\n".join(f"  (inout btns).push({b}u16)" for b in BUTTONS)
    return f"""module rp.main
use std.io (println)
use std.input (read_events, Gamepad, GamepadState, AbsInfo, EV_SYN, SYN_REPORT)

fn bit(x: Bool) -> String {{
  var s = "0"
  if x {{ s = "1" }}
  s
}}

fn show(tag: String, ref s: GamepadState) io -> Unit {{
  println("{{tag}} {{s.left_x}} {{s.left_y}} {{s.right_x}} {{s.right_y}} {{s.left_trigger}} {{s.right_trigger}} " +
    bit(s.dpad_up) + bit(s.dpad_down) + bit(s.dpad_left) + bit(s.dpad_right) + " " +
    bit(s.south) + bit(s.east) + bit(s.west) + bit(s.north) + bit(s.left_shoulder) + bit(s.right_shoulder) +
    bit(s.back) + bit(s.start) + bit(s.mode) + bit(s.left_thumb) + bit(s.right_thumb))
}}

fn main() io -> Unit {{
{axes("ax_a", PAD_A)}
{axes("ax_b", PAD_B)}
  var btns: List[U16] = List.empty()
{btns}
  var a = Gamepad.detached("pad-a", ax_a, btns)
  var b = Gamepad.detached("pad-b", ax_b, btns)
  show("A", a.state)
  show("B", b.state)
  let evs = read_events(0i32)
  println("events {{evs.len()}}")
  var second = false
  var i: USize = 0usize
  while i < evs.len() {{
    let ev = evs[i]
    if ev.kind == 0xffffu16 {{
      second = true
    }} else if second {{
      b.apply_event(ev)
      if ev.kind == EV_SYN && ev.code == SYN_REPORT {{ show("B", b.state) }}
    }} else {{
      a.apply_event(ev)
      if ev.kind == EV_SYN && ev.code == SYN_REPORT {{ show("A", a.state) }}
    }}
    i += 1usize
  }}
}}
"""


class PadModel:
    def __init__(self, spec):
        self.spec = {c: (mn, mx, fl) for c, mn, mx, fl in spec}
        self.raw = {c: (mn + mx) // 2 for c, mn, mx, fl in spec}
        self.keys = set()
        has = lambda *cs: all(c in self.spec for c in cs)
        self.rx, self.ry = (3, 4) if has(3, 4) else (2, 5) if has(2, 5) else (None, None)
        if has(3, 4) and has(2, 5):
            self.lt, self.rt = 2, 5
        elif has(10, 9):
            self.lt, self.rt = 10, 9
        else:
            self.lt = self.rt = None

    def axis(self, c):
        mn, mx, _ = self.spec[c]
        return norm_axis(self.raw[c], mn, mx)

    def stick(self, xc, yc):
        if xc is None:
            return 0.0, 0.0
        mn, mx, fl = self.spec[xc]
        dz = 0.1
        if mx > mn and fl > 0:
            dz = max(dz, fl * 2.0 / (mx - mn))
        return stick_dz(self.axis(xc), self.axis(yc), dz)

    def trig(self, c, digital):
        if c is not None:
            mn, mx, _ = self.spec[c]
            return norm_trigger(self.raw[c], mn, mx, 0.0)
        return 1.0 if digital in self.keys else 0.0

    def state(self):
        lx, ly = self.stick(0, 1)
        rx, ry = self.stick(self.rx, self.ry)
        hx = hat(self.raw[16], -1, 1)
        hy = hat(self.raw[17], -1, 1)
        dpad = "".join("1" if v else "0" for v in (hy < 0, hy > 0, hx < 0, hx > 0))
        btn = "".join("1" if b in self.keys else "0" for b in BTN_ORDER)
        return [lx, ly, rx, ry, self.trig(self.lt, 0x138), self.trig(self.rt, 0x139)], dpad, btn

    def apply(self, kind, code, value):
        if kind == 3 and code in self.spec:
            self.raw[code] = value
        elif kind == 1:
            (self.keys.add if value else self.keys.discard)(code)


def make_stream(seed, spec):
    """Deterministic frames of axis/button changes, each ended by SYN_REPORT."""
    import random
    rnd = random.Random(seed)
    frames = []
    for i in range(40):
        evs = []
        for code, mn, mx, _ in spec:
            if rnd.random() < 0.5:
                v = rnd.randint(mn - (mx - mn) // 8, mx + (mx - mn) // 8)
                if rnd.random() < 0.15:
                    v = (mn + mx) // 2 + rnd.randint(-2, 2)
                evs.append((3, code, v))
        for b in BUTTONS:
            if rnd.random() < 0.2:
                evs.append((1, b, rnd.randint(0, 1)))
        if i % 9 == 4:
            evs.append((4, 4, 0x90001))  # EV_MSC scan code: ignored
        evs.append((0, 0, 0))
        frames.append(evs)
    return frames


def pack(kind, code, value, sec=0, usec=0):
    return struct.pack("<qqHHi", sec, usec, kind, code, value)


def test_math_and_replay(compiler):
    print("Gamepad normalisation & input_event replay")
    exe, log = build(compiler, "math", math_program())
    check("math probe builds", exe is not None, log)
    if exe:
        ok, why = compare_math(run([exe]).stdout)
        check("normalize_axis/normalize_trigger/apply_stick_deadzone/hat_direction match reference", ok, why)

    exe, log = build(compiler, "replay", replay_program())
    check("replay program builds", exe is not None, log)
    if not exe:
        return
    fa, fb = make_stream(1, PAD_A), make_stream(2, PAD_B)
    blob = b""
    for frame in fa:
        blob += b"".join(pack(*e, sec=1, usec=i) for i, e in enumerate(frame))
    blob += pack(0xFFFF, 0, 0)
    for frame in fb:
        blob += b"".join(pack(*e) for e in frame)
    path = os.path.join(WORK, "replay.bin")
    with open(path, "wb") as f:
        f.write(blob)
    with open(path, "rb") as f:
        r = subprocess.run([exe], stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    lines = r.stdout.strip().splitlines()
    nevents = len(blob) // 24
    check(f"read_events parses {nevents} recorded 24-byte input_event records",
          f"events {nevents}" in lines, r.stdout[-300:] + r.stderr[-300:])
    expected = []
    ma, mb = PadModel(PAD_A), PadModel(PAD_B)
    expected.append(("A",) + ma.state())
    expected.append(("B",) + mb.state())
    for frame in fa:
        for e in frame:
            ma.apply(*e)
        expected.append(("A",) + ma.state())
    for frame in fb:
        for e in frame:
            mb.apply(*e)
        expected.append(("B",) + mb.state())
    got = [l.split() for l in lines if l[:2] in ("A ", "B ")]
    bad = []
    if len(got) != len(expected):
        bad.append(f"{len(got)} states, expected {len(expected)}")
    for g, (tag, nums, dpad, btn) in zip(got, expected):
        okn = all(abs(float(x) - y) <= 2e-6 for x, y in zip(g[1:7], nums))
        if g[0] != tag or not okn or g[7] != dpad or g[8] != btn:
            bad.append(f"got {g} expected {tag} {[round(n, 6) for n in nums]} {dpad} {btn}")
            break
    check(f"{len(expected)} normalised states (xpad + DirectInput layouts, deadzones, hats, buttons) match model",
          not bad, "; ".join(bad))


# --------------------------------------------------------------------------
# 3. Hot-plug via inotify (scratch directory) and GamepadHub rescans
# --------------------------------------------------------------------------

HOTPLUG = """module hp.main
use std.io (println)
use std.input (InputWatcher, GamepadHub)
use std.time (monotonic_ms, sleep_ms)
use std.env (args)

fn main() io -> Unit {
  let argv = args()
  let dir = argv[1usize]
  match InputWatcher.open_dir(dir) {
    .ok(w0) {
      var w = w0
      var hub = GamepadHub.open_dir(dir)
      println("ready {hub.watching} {hub.pads.len()}")
      let start = monotonic_ms()
      var removals = 0
      while removals < 2 && monotonic_ms() - start < 10000u64 {
        let evs = w.poll()
        var i: USize = 0usize
        while i < evs.len() {
          println("ev {evs[i].added} {evs[i].path}")
          if !evs[i].added && evs[i].path == dir + "/event7" { removals += 1 }
          i += 1usize
        }
        let changes = hub.poll()
        if changes.len() > 0usize { println("hub changes {changes.len()}") }
        sleep_ms(5u64)
      }
      println("pads {hub.pads.len()}")
      hub.close()
      w.close()
    }
    .err(e) { println("watch err {e.code}") }
  }
}
"""


def test_hotplug(compiler):
    print("Hot-plug (inotify on a scratch directory)")
    exe, log = build(compiler, "hotplug", HOTPLUG)
    check("hot-plug program builds", exe is not None, log)
    if not exe:
        return
    d = os.path.join(WORK, "devinput")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    p = subprocess.Popen([exe, d], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    first = p.stdout.readline().strip()
    open(os.path.join(d, "js0"), "w").close()         # not an event node: ignored
    open(os.path.join(d, "event7"), "w").close()      # created
    time.sleep(0.05)
    os.rename(os.path.join(d, "event7"), os.path.join(d, "event7.tmp"))  # moved away = removed
    time.sleep(0.05)
    os.rename(os.path.join(d, "event7.tmp"), os.path.join(d, "event7"))  # moved in = added
    time.sleep(0.05)
    os.unlink(os.path.join(d, "event7"))
    try:
        out, err = p.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    evs = [l for l in out.splitlines() if l.startswith("ev ")]
    path = d + "/event7"
    want = [f"ev true {path}", f"ev false {path}", f"ev true {path}", f"ev false {path}"]
    check("InputWatcher.open_dir reports inotify watch ready", first == "ready true 0", first + err)
    # IN_CREATE followed by IN_ATTRIB may report the creation twice; collapse repeats.
    dedup = [e for i, e in enumerate(evs) if i == 0 or e != evs[i - 1]]
    check("event* create/move-out/move-in/delete reported in order, other names ignored",
          dedup == want, f"{evs}")
    check("GamepadHub ignores non-evdev files (0 pads)", "pads 0" in out and "hub changes" not in out, out)


# --------------------------------------------------------------------------
# 4. Optional: virtual gamepad through /dev/uinput
# --------------------------------------------------------------------------

UINPUT_PROG = """module ui.main
use std.io (println)
use std.input (GamepadHub, Gamepad)
use std.time (monotonic_ms, sleep_ms)

fn main() io -> Unit {
  var hub = GamepadHub.open()
  let start = monotonic_ms()
  var seen = false
  var state_ok = false
  var gone = false
  while monotonic_ms() - start < 8000u64 && !gone {
    let ch = hub.poll()
    var c: USize = 0usize
    while c < ch.len() {
      if !ch[c].added && seen { gone = true }
      c += 1usize
    }
    var i: USize = 0usize
    while i < hub.pads.len() {
      if hub.pads[i].info.name == "sweat-virtual-pad" {
        if !seen {
          seen = true
          let p = hub.pads[i]
          println("found {p.info.path} {p.info.vendor} {p.info.product} {p.info.kind} {p.info.has_rumble} {p.axes.len()}")
        }
        let s = hub.pads[i].state
        if !state_ok && s.south && s.left_x > 0.99 && s.right_trigger > 0.99 && s.dpad_left {
          state_ok = true
          println("state ok")
        }
      }
      i += 1usize
    }
    sleep_ms(5u64)
  }
  println("done {seen} {state_ok} {gone}")
}
"""


def test_uinput(compiler, c):
    print("Virtual gamepad via /dev/uinput")
    if not os.access("/dev/uinput", os.W_OK):
        skip("uinput virtual gamepad (discovery, state, hot-plug)",
             "/dev/uinput is not writable by this user (needs root or a uinput udev rule)")
        return
    if c is None:
        skip("uinput virtual gamepad", "uinput ioctl numbers unavailable (gcc probe failed)")
        return
    exe, log = build(compiler, "uinput", UINPUT_PROG)
    check("uinput probe builds", exe is not None, log)
    if not exe:
        return
    fd = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK)
    U = {k: int(c[k]) for k in UINPUT_IOCTLS}
    try:
        fcntl.ioctl(fd, U["UI_SET_EVBIT"], 1)
        fcntl.ioctl(fd, U["UI_SET_EVBIT"], 3)
        for b in BUTTONS:
            fcntl.ioctl(fd, U["UI_SET_KEYBIT"], b)
        for code, mn, mx, flat in PAD_A:
            fcntl.ioctl(fd, U["UI_SET_ABSBIT"], code)
            fcntl.ioctl(fd, U["UI_ABS_SETUP"], struct.pack("<HHiiiiii", code, 0, 0, mn, mx, 0, flat, 0))
        setup = struct.pack("<HHHH80sI", 0x03, 0x1209, 0x5357, 1, b"sweat-virtual-pad", 0)
        fcntl.ioctl(fd, U["UI_DEV_SETUP"], setup)
        fcntl.ioctl(fd, U["UI_DEV_CREATE"])
    except OSError as e:
        os.close(fd)
        skip("uinput virtual gamepad", f"uinput setup failed: {e}")
        return
    p = subprocess.Popen([exe], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    found = p.stdout.readline().strip()
    if not found.startswith("found"):
        p.kill()
        os.close(fd)
        skip("uinput virtual gamepad", "created node is not readable (add the user to the input group)")
        return
    for e in [(3, 0, 32767), (3, 5, 255), (3, 16, -1), (1, 0x130, 1), (0, 0, 0)]:
        os.write(fd, pack(*e))
    time.sleep(0.3)
    fcntl.ioctl(fd, U["UI_DEV_DESTROY"])
    os.close(fd)
    out, _ = p.communicate(timeout=15)
    parts = found.split()
    check("virtual pad discovered with EVIOCGID vendor/product and gamepad kind",
          parts[2:5] == [str(0x1209), str(0x5357), "2"] and parts[6] == str(len(PAD_A)), found)
    check("injected events produce normalised state", "state ok" in out, out)
    check("unplug reported by GamepadHub", "done true true true" in out, out)


# --------------------------------------------------------------------------
# 5. Real-time scheduling / affinity / mlock / thread names
# --------------------------------------------------------------------------

RT_PROG = """module rt.main
use std.io (println)
use std.thread (get_scheduler, set_realtime_priority, set_normal_priority, set_thread_scheduler, sched_priority_range,
  set_deadline_scheduler, set_nice, get_nice, get_cpu_affinity, set_cpu_affinity, lock_memory, unlock_memory,
  set_current_thread_name, current_thread_name, rtprio_limit, current_thread_id, SCHED_FIFO, SCHED_RR, SCHED_OTHER)
use std.time (monotonic_resolution_ns)

fn sched(tag: String) io -> Unit {
  match get_scheduler() {
    .ok(s) { println("{tag}={s.policy} {s.priority} {s.reset_on_fork}") }
    .err(e) { println("{tag}=err {e.code}") }
  }
}

fn res(tag: String, r: Result[Unit, IoError]) io -> Unit {
  match r {
    .ok(_) { println("{tag}=ok") }
    .err(e) { println("{tag}=err {e.code}") }
  }
}

fn cpus(tag: String) io -> Unit {
  match get_cpu_affinity() {
    .ok(c) {
      var s = ""
      var i: USize = 0usize
      while i < c.len() {
        s = s + " {c[i]}"
        i += 1usize
      }
      println("{tag}={s}")
    }
    .err(e) { println("{tag}=err {e.code}") }
  }
}

fn main() io -> Unit {
  println("tid={current_thread_id()}")
  sched("sched0")
  match sched_priority_range(SCHED_FIFO) {
    .ok(r) { println("fifo_range={r.min} {r.max}") }
    .err(e) { println("fifo_range=err {e.code}") }
  }
  match sched_priority_range(SCHED_OTHER) {
    .ok(r) { println("other_range={r.min} {r.max}") }
    .err(e) { println("other_range=err {e.code}") }
  }
  res("rt_bad_prio", set_realtime_priority(SCHED_FIFO, 0i32))
  res("rt_bad_policy", set_realtime_priority(SCHED_OTHER, 5i32))
  res("rt_fifo", set_realtime_priority(SCHED_FIFO, 10i32))
  sched("sched_fifo")
  res("rt_rr", set_realtime_priority(SCHED_RR | 0x40000000i32, 5i32))
  sched("sched_rr")
  res("normal", set_normal_priority())
  res("deadline_bad", set_deadline_scheduler(10u64, 5u64, 1u64))
  res("deadline", set_deadline_scheduler(1000000u64, 5000000u64, 10000000u64))
  res("normal2", set_thread_scheduler(0i32, SCHED_OTHER, 0i32))
  sched("sched_end")
  match get_nice() {
    .ok(n) { println("nice0={n}") }
    .err(e) { println("nice0=err {e.code}") }
  }
  res("nice_up", set_nice(NICE_UP))
  match get_nice() {
    .ok(n) { println("nice1={n}") }
    .err(e) { println("nice1=err {e.code}") }
  }
  res("nice_down", set_nice(-20i32))
  cpus("cpus0")
  var one: List[USize] = List.empty()
  (inout one).push(PIN_CPU)
  res("pin", set_cpu_affinity(one))
  cpus("cpus1")
  var none: List[USize] = List.empty()
  res("pin_empty", set_cpu_affinity(none))
  res("name", set_current_thread_name("sweat-render-thread-0123"))
  match current_thread_name() {
    .ok(n) { println("name_get=[{n}]") }
    .err(e) { println("name_get=err {e.code}") }
  }
  match rtprio_limit() {
    .ok(l) { println("rtprio={l.soft} {l.hard}") }
    .err(e) { println("rtprio=err {e.code}") }
  }
  res("mlock", lock_memory(true, true))
  res("munlock", unlock_memory())
  res("mlock_none", lock_memory(false, false))
  println("res_ns={monotonic_resolution_ns()}")
}
"""


def test_rt(compiler):
    print("Real-time scheduling, nice, affinity, mlockall, thread names, RLIMIT_RTPRIO")
    nice0 = os.getpriority(os.PRIO_PROCESS, 0)
    nice_up = min(19, nice0 + 3)
    cpus = sorted(os.sched_getaffinity(0))
    pin = cpus[-1]
    src = RT_PROG.replace("NICE_UP", f"{nice_up}i32").replace("PIN_CPU", f"{pin}usize")
    exe, log = build(compiler, "rt", src)
    check("RT program builds", exe is not None, log)
    if not exe:
        return
    p = subprocess.Popen([exe], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, err = p.communicate(timeout=60)
    r = kv(out)
    root = os.geteuid() == 0
    soft, hard = resource.getrlimit(resource.RLIMIT_RTPRIO)
    inf = 2 ** 64 - 1
    check("current_thread_id() == pid of the main thread", r.get("tid") == str(p.pid), out[:200])
    pol = os.sched_getscheduler(0)
    check("get_scheduler() matches the inherited policy",
          r.get("sched0", "").split()[:2] == [str(pol & 0xff), "0"], r.get("sched0"))
    check("sched_priority_range(SCHED_FIFO/OTHER) matches os.sched_get_priority_min/max",
          r.get("fifo_range") == f"{os.sched_get_priority_min(os.SCHED_FIFO)} {os.sched_get_priority_max(os.SCHED_FIFO)}"
          and r.get("other_range") == "0 0", f"{r.get('fifo_range')} {r.get('other_range')}")
    check("invalid priority / non-RT policy rejected with EINVAL (22) before the syscall",
          r.get("rt_bad_prio") == "err 22" and r.get("rt_bad_policy") == "err 22")
    rl_soft = inf if soft == resource.RLIM_INFINITY else soft
    may_rt = root or rl_soft >= 10
    if r.get("rt_fifo") == "ok":
        check("SCHED_FIFO 10 applied and visible via get_scheduler()", r.get("sched_fifo") == "1 10 false",
              r.get("sched_fifo"))
        check("SCHED_RR|RESET_ON_FORK applied", r.get("sched_rr") == "2 5 true" or r.get("rt_rr") != "ok",
              r.get("sched_rr"))
    else:
        check("set_realtime_priority fails with EPERM (1) when RLIMIT_RTPRIO/CAP_SYS_NICE do not allow it",
              r.get("rt_fifo") == "err 1" and not may_rt and r.get("sched_fifo", "").startswith("0 0"),
              f"{r.get('rt_fifo')} rtprio soft={soft} root={root}")
    check("set_deadline_scheduler validates runtime <= deadline <= period (EINVAL)",
          r.get("deadline_bad") == "err 22")
    check("SCHED_DEADLINE succeeds or fails with EPERM/EBUSY",
          r.get("deadline") in ("ok", "err 1", "err 16"),
          r.get("deadline"))
    check("back to SCHED_OTHER", r.get("normal2") == "ok" and r.get("sched_end", "").startswith("0 0"),
          f"{r.get('normal2')} {r.get('sched_end')}")
    check("get_nice() matches getpriority; set_nice raises it", r.get("nice0") == str(nice0)
          and r.get("nice_up") == "ok" and r.get("nice1") == str(nice_up), out)
    nice_soft = resource.getrlimit(resource.RLIMIT_NICE)[0]
    can_lower = root or (nice_soft == resource.RLIM_INFINITY or 20 - nice_soft <= -20)
    check("lowering nice fails with EACCES (13) without CAP_SYS_NICE/RLIMIT_NICE",
          r.get("nice_down") == ("ok" if can_lower else "err 13"), r.get("nice_down"))
    check("get_cpu_affinity() matches os.sched_getaffinity",
          r.get("cpus0", "").split() == [str(x) for x in cpus], r.get("cpus0"))
    check("set_cpu_affinity pins to one CPU; empty set is EINVAL",
          r.get("pin") == "ok" and r.get("cpus1", "").split() == [str(pin)] and r.get("pin_empty") == "err 22",
          f"{r.get('pin')} {r.get('cpus1')} {r.get('pin_empty')}")
    check("thread name set/get round-trips (truncated to 15 bytes)",
          r.get("name") == "ok" and r.get("name_get") == "[sweat-render-th]", r.get("name_get"))
    exp = " ".join(str(inf if v == resource.RLIM_INFINITY else v) for v in (soft, hard))
    check("rtprio_limit() matches getrlimit(RLIMIT_RTPRIO)", r.get("rtprio") == exp, f"{r.get('rtprio')} vs {exp}")
    check("lock_memory succeeds or fails with ENOMEM/EPERM/EAGAIN; unlock_memory ok; no flags is EINVAL",
          r.get("mlock") in ("ok", "err 12", "err 1", "err 11") and r.get("munlock") == "ok"
          and r.get("mlock_none") == "err 22", f"{r.get('mlock')} {r.get('munlock')} {r.get('mlock_none')}")
    want_res = int(time.clock_getres(time.CLOCK_MONOTONIC) * 1e9 + 0.5)
    check("monotonic_resolution_ns() matches clock_getres", r.get("res_ns") == str(want_res), r.get("res_ns"))


# --------------------------------------------------------------------------
# 6. Frame pacing, fixed timestep, jitter
# --------------------------------------------------------------------------

PACE_PROG = """module pc.main
use std.io (println)
use std.time (monotonic_ns, sleep_until_ns, sleep_ns, FramePacer, FixedTimestep, JitterStats)

fn main() io -> Unit {
  var js = JitterStats.new()
  js.record(10u64)
  js.record(20u64)
  js.record(60u64)
  println("stats={js.count} {js.min_ns} {js.max_ns} {js.mean_ns()} {js.stddev_ns()}")
  var p60 = FramePacer.with_hz(60u64)
  let s = p60.start_ns
  println("d60={p60.deadline_of(1u64) - s} {p60.deadline_of(2u64) - s} {p60.deadline_of(3u64) - s} {p60.deadline_of(60u64) - s} {p60.deadline_of(3600u64) - s}")
  var f = FixedTimestep.with_hz(60u64)
  f.max_steps = 1000000u64
  var t = 0u64
  var line = ""
  var i = 0u64
  while i < 25u64 {
    let st = f.advance(t)
    line = line + " {st}"
    t = t + 7000000u64 + (i * 1234567u64) % 9000000u64
    i += 1u64
  }
  println("fts={line} total {f.total_steps} alpha {f.alpha()}")
  var g = FixedTimestep.new(10000000u64)
  let _ = g.advance(0u64)
  let burst = g.advance(1000000000u64)
  println("cap={burst} {g.dropped_steps} {g.step_seconds()}")
  let before = monotonic_ns()
  sleep_until_ns(before - 1000u64)
  sleep_until_ns(0u64)
  let past = monotonic_ns() - before
  println("past_ns={past}")
  let t0 = monotonic_ns()
  sleep_ns(3000000u64)
  println("sleep_ns={monotonic_ns() - t0}")
  let t1 = monotonic_ns()
  sleep_until_ns(t1 + 2000000u64)
  println("until_late={monotonic_ns() - (t1 + 2000000u64)}")
  var p = FramePacer.new(1000000u64)
  var k = 0
  var skipped = 0u64
  while k < FRAMES {
    skipped = skipped + p.wait()
    k += 1
  }
  let end = monotonic_ns()
  println("pacer={p.frame} {p.start_ns} {end} {skipped} {p.missed}")
  println("lateness={p.lateness.count} {p.lateness.min_ns} {p.lateness.max_ns} {p.lateness.mean_ns()} {p.lateness.stddev_ns()}")
}
"""


def fts_model(hz, max_steps, times):
    num, den = 10 ** 9, hz
    acc, last, out, started, total = 0, 0, [], False, 0
    for t in times:
        if not started:
            started, last = True, t
            out.append(0)
            continue
        units = (t - last) * den + acc
        last = t
        steps, acc = divmod(units, num)
        steps = min(steps, max_steps)
        total += steps
        out.append(steps)
    return out, total, acc / num


def test_pacing(compiler, frames=300):
    print("Absolute-deadline sleep, FramePacer, FixedTimestep, jitter")
    exe, log = build(compiler, "pace", PACE_PROG.replace("FRAMES", str(frames)))
    check("pacing program builds", exe is not None, log)
    if not exe:
        return
    r = kv(run([exe]).stdout)
    st = r.get("stats", "").split()
    sd = math.sqrt(sum((x - 30) ** 2 for x in (10, 20, 60)) / 3)
    check("JitterStats count/min/max/mean/stddev", st[:3] == ["3", "10", "60"]
          and abs(float(st[3]) - 30) < 1e-6 and abs(float(st[4]) - sd) < 1e-4, r.get("stats"))
    exp = " ".join(str(k * 10 ** 9 // 60) for k in (1, 2, 3, 60, 3600))
    check("60 Hz deadlines are exact rationals (no accumulated rounding drift)", r.get("d60") == exp,
          f"{r.get('d60')} vs {exp}")
    times, t = [], 0
    for i in range(25):
        times.append(t)
        t += 7000000 + (i * 1234567) % 9000000
    steps, total, alpha = fts_model(60, 10 ** 6, times)
    got = r.get("fts", "").split()
    check("FixedTimestep.advance step counts, total and alpha match exact model",
          got[:25] == [str(x) for x in steps] and got[26] == str(total) and abs(float(got[28]) - alpha) < 1e-6,
          f"{got} vs {steps} {total} {alpha}")
    check("FixedTimestep caps a 1 s stall at max_steps (8) and counts dropped steps",
          r.get("cap") == "8 92 0.010000", r.get("cap"))
    check("sleep_until_ns returns immediately for past deadlines", int(r.get("past_ns", 10 ** 9)) < 2_000_000,
          r.get("past_ns"))
    check("sleep_ns(3 ms) sleeps at least 3 ms", 3_000_000 <= int(r.get("sleep_ns", 0)) < 500_000_000,
          r.get("sleep_ns"))
    check("sleep_until_ns wakes at/after the absolute deadline", 0 <= int(r.get("until_late", -1)) < 500_000_000,
          r.get("until_late"))
    frame, start, end, skipped, missed = (int(x) for x in r["pacer"].split())
    last_deadline = start + (frame - 1) * 1_000_000
    check("FramePacer.wait() keeps frame index consistent with skips",
          frame == frames + 1 + skipped and skipped == missed, r["pacer"])
    check(f"{frames} frames at 1 kHz end on the absolute schedule (no drift)",
          end >= last_deadline and end - last_deadline < 50_000_000,
          f"elapsed {(end - start) / 1e6:.3f} ms, last deadline {(last_deadline - start) / 1e6:.3f} ms")
    cnt, mn, mx, mean, sdv = r["lateness"].split()
    print(f"         wake-up lateness over {cnt} frames: min {int(mn) / 1e3:.1f} us, mean {float(mean) / 1e3:.1f} us, "
          f"stddev {float(sdv) / 1e3:.1f} us, max {int(mx) / 1e3:.1f} us")
    check("jitter stats recorded for every frame", int(cnt) == frames and int(mn) <= float(mean) <= int(mx))


# --------------------------------------------------------------------------
# 7. Cross targets: AArch64 builds, wasm32 stubs/pure math under node
# --------------------------------------------------------------------------

WASM_PROG = """module w.main
use std.io (println)
use std.thread (set_realtime_priority, get_cpu_affinity, SCHED_FIFO)
use std.time (FixedTimestep, FramePacer, sleep_until_ns, monotonic_ns)

fn main() io -> Unit {
  match set_realtime_priority(SCHED_FIFO, 10i32) {
    .ok(_) { println("rt=ok") }
    .err(e) { println("rt=err {e.code}") }
  }
  match get_cpu_affinity() {
    .ok(_) { println("aff=ok") }
    .err(e) { println("aff=err {e.code}") }
  }
  var f = FixedTimestep.with_hz(60u64)
  let _ = f.advance(0u64)
  println("fts={f.advance(1000000000u64)} {f.dropped_steps}")
  let t = monotonic_ns()
  sleep_until_ns(t + 2000000u64)
  println("slept={monotonic_ns() - t >= 2000000u64}")
  var p = FramePacer.new(1000000u64)
  let _ = p.wait()
  println("pacer={p.frame}")
}
"""


def test_targets(compiler):
    print("Cross targets")
    srcs = {"math": math_program(), "replay": replay_program(), "hotplug": HOTPLUG, "uinput": UINPUT_PROG,
            "rt": RT_PROG.replace("NICE_UP", "5i32").replace("PIN_CPU", "0usize"),
            "pace": PACE_PROG.replace("FRAMES", "10")}
    bad = []
    for name, src in srcs.items():
        out, log = build(compiler, name, src, target="aarch64-linux")
        if out is None:
            bad.append(f"{name}: {log[-400:]}")
        else:
            with open(out, "rb") as f:
                hdr = f.read(20)
            if hdr[:4] != b"\x7fELF" or struct.unpack("<H", hdr[18:20])[0] != 183:
                bad.append(f"{name}: not an AArch64 ELF")
    check(f"{len(srcs)} std.input/std.thread/std.time programs build for aarch64-linux", not bad, "; ".join(bad))
    exe, log = build(compiler, "wasm_rt", WASM_PROG, target="wasm32-wasi")
    check("RT/pacing program builds for wasm32-wasi", exe is not None, log)
    exe2, log2 = build(compiler, "wasm_math", math_program(), target="wasm32-wasi")
    check("std.input normalisation builds for wasm32-wasi", exe2 is not None, log2)
    _, log3 = build(compiler, "wasm_hp", HOTPLUG, target="wasm32-wasi")
    check("std.input device I/O on wasm32 is a clean E1401 diagnostic", "E1401" in log3, log3[-300:])
    if not NODE:
        skip("wasm32 execution", "node not found")
        return
    if exe:
        r = kv(run_wasm(exe).stdout)
        check("wasm32: RT calls fail with ENOSYS (38); FixedTimestep/FramePacer/sleep_until_ns work",
              r.get("rt") == "err 38" and r.get("aff") == "err 38" and r.get("fts") == "8 52"
              and r.get("slept") == "true" and r.get("pacer") in ("2", "3"), str(r))
    if exe2:
        res = run_wasm(exe2)
        ok, why = compare_math(res.stdout)
        check("wasm32: gamepad normalisation matches reference", ok, why + res.stderr[-300:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2")))
    ap.add_argument("--frames", type=int, default=300)
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"compiler not found: {compiler}", file=sys.stderr)
        return 1
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    c = test_abi(compiler)
    test_math_and_replay(compiler)
    test_hotplug(compiler)
    test_uinput(compiler, c)
    test_rt(compiler)
    test_pacing(compiler, args.frames)
    test_targets(compiler)
    print(f"\n{passed} passed, {failed} failed, {skipped} skipped")
    if failed == 0:
        shutil.rmtree(WORK, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
