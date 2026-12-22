#!/usr/bin/env python3
"""Hot code reload: `sweat build --dylib`, `@layout_hash` and `std.hotreload`.

Covers the native ET_DYN writer (x86-64 run + AArch64 cross-build inspected
with readelf/objdump), the zero-libc in-process loader (relocations, symbol
lookup, W^X via /proc/self/maps, malformed-ELF rejection, layout-hash
refusal) and a live reload of examples/hot-reload with preserved state.
Scratch files live in build/test_hotreload (never /tmp).
"""
import argparse
import os
import random
import shutil
import struct
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(ROOT, "build", "test_hotreload")
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0
SKIP = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print("    " + str(detail).replace("\n", "\n    ")[:3000])


def skip(name, why):
    global SKIP
    SKIP += 1
    print(f"  [SKIP] {name}: {why}")


def w(name, text):
    path = os.path.join(WORK, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def run(cmd, timeout=120, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def sweat(*args, timeout=180):
    return run([SWEAT, *args, "--human"], timeout=timeout, cwd=ROOT)


def tool(name):
    return shutil.which(name)


GAME_V1 = r"""
module game

use std.io (println)
use std.rt (to_int)

@repr(C)
pub struct State {
  pub frame: Int
  pub pos: F64
  pub hp: I32
}

export "C" fn sweat_hot_layout() -> U64 {
  @layout_hash(State)
}

export "C" fn update(inout s: State, dt: F64) -> Int {
  s.frame += 1
  s.pos = s.pos + dt * 2.0
  s.hp = s.hp - 1i32
  s.frame * 10
}

export "C" fn heap_sum(n: Int) -> Int {
  var v: List[Int] = List.empty()
  var i = 0
  while i < n {
    v.push(i * 3)
    i += 1
  }
  var s = 0
  for x in v {
    s += x
  }
  let msg = "len={n}"
  s + to_int(msg.len())
}

export "C" fn scale(x: F64) -> F64 {
  x * 1.5 + 0.25
}

export "C" fn say(n: Int) io -> Unit {
  println("module says {n}")
}
"""

PROBE = r"""
module probe

use std.io (println)
use std.env (args)
use std.fs (read_to_string, write_string)
use std.time (sleep_ms)
use std.rt (c_call_i64, c_call_f64, c_call_void, addr_of, load_u64, ptr_from_int, to_usize, to_int, to_u64, to_u32)
use std.hotreload (HotModule, Reloader, EM_X86_64, EM_AARCH64, HR_ERR_FORMAT, HR_ERR_INVALID)

@repr(C)
struct State {
  frame: Int
  pos: F64
  hp: I32
}

@repr(C)
struct OtherState {
  frame: Int
  pos: F64
  hp: I64
}

fn show_err(e: IoError) io -> Unit {
  println("err {e.code} {e.message}")
}

fn mode_load(ref xs: List[String]) unsafe io -> Unit {
  var i: USize = 2usize
  while i < xs.len() {
    match HotModule.load(xs[i]) {
      .ok(m) {
        println("ok {m.symbol_count()}")
      }
      .err(e) {
        show_err(e)
      }
    }
    i += 1usize
  }
}

fn mode_bytes(path: String) unsafe io fails IoError -> Unit {
  let data = read_to_string(path)?
  var bytes: List[U8] = List.empty()
  match HotModule.load_bytes(bytes, EM_X86_64, false) {
    .ok(_) { panic("empty module") }
    .err(e) { assert e.code == HR_ERR_FORMAT }
  }
  bytes.extend(data)
  var shared = bytes
  let m = HotModule.load_bytes(bytes, EM_X86_64, false)?
  assert String.from_bytes(bytes) == data && String.from_bytes(shared) == data
  // Mutate the only remaining input handle. The image and its names are owned.
  shared = List.empty()
  let entry = m.addr("update")
  assert entry != 0u64
  let first = load_u64(ptr_from_int(to_usize(entry)), 0usize)
  for i in 0usize..bytes.len() { bytes[i] = 0u8 }
  assert m.addr("update") == entry && m.has("heap_sum")
  assert load_u64(ptr_from_int(to_usize(entry)), 0usize) == first
  match HotModule.load_for(path + "\0suffix", EM_X86_64, false) {
    .ok(_) { panic("NUL in path") }
    .err(e) { assert e.code == HR_ERR_INVALID }
  }
  println("bytes ok")
}

fn mode_game(path: String) unsafe io fails IoError -> Unit {
  var m = HotModule.load(path)?
  var st = State(frame: 0, pos: 0.0, hp: 100i32)
  let upd = m.sym("update")?
  let r1 = c_call_i64(upd, addr_of(st), 0.5)
  let r2 = c_call_i64(upd, addr_of(st), 0.5)
  println("update {r1} {r2} frame={st.frame} pos={st.pos} hp={st.hp}")
  println("heap_sum {c_call_i64(m.sym(\"heap_sum\")?, 100)}")
  println("scale {c_call_f64(m.sym(\"scale\")?, 2.0)}")
  c_call_void(m.sym("say")?, 7)
  println("layout_ok {m.layout_hash()? == @layout_hash(State)}")
  println("has_missing {m.has(\"nope\")}")
  match m.sym("nope") {
    .ok(_) { println("missing_sym unexpected") }
    .err(e) { println("missing_sym {e.code}") }
  }
  var k: USize = 0usize
  while k < m.segment_count() {
    println("seg {m.segment_start(k) - m.base()} {m.segment_len(k)} {m.segment_prot(k)}")
    k += 1usize
  }
  let maps = read_to_string("/proc/self/maps")?
  println("MAPS-BEGIN")
  println(maps)
  println("MAPS-END")
  println("range {m.base()} {m.base() + m.size()}")
  m.unload()
  m.unload()
  println("loaded_after_unload {m.is_loaded()}")
  match m.sym("update") {
    .ok(_) { println("sym_after_unload unexpected") }
    .err(e) { println("sym_after_unload {e.code}") }
  }
}

fn mode_rel(path: String) unsafe io fails IoError -> Unit {
  let m = HotModule.load(path)?
  println("dispatch0 {c_call_i64(m.sym(\"dispatch\")?, 0, 21)}")
  println("dispatch1 {c_call_i64(m.sym(\"dispatch\")?, 1, 5)}")
  println("call_helper {c_call_i64(m.sym(\"call_helper\")?, 1)}")
  println("bump {c_call_i64(m.sym(\"bump\")?)} {c_call_i64(m.sym(\"bump\")?)}")
  println("msg_len {c_call_i64(m.sym(\"msg_len\")?)}")
  let cp = load_u64(m.sym("counter_ptr")?, 0usize)
  println("counter_ptr_ok {cp == m.addr(\"counter\")}")
}

fn mode_inspect(path: String, machine: U32, ref names: List[String]) unsafe io fails IoError -> Unit {
  let m = HotModule.load_for(path, machine, false)?
  println("machine {m.machine()} exec {m.is_executable()} syms {m.symbol_count()}")
  var k: USize = 0usize
  while k < m.segment_count() {
    println("prot {m.segment_prot(k)}")
    k += 1usize
  }
  var i: USize = 0usize
  while i < names.len() {
    let a = m.addr(names[i])
    if a == 0u64 {
      println("{names[i]} missing")
    } else {
      let v = load_u64(ptr_from_int(to_usize(a)), 0usize)
      println("{names[i]} at={a - m.load_bias()} val={v - m.load_bias()}")
    }
    i += 1usize
  }
}

fn mode_layout(path: String) unsafe io -> Unit {
  match Reloader.open(path, @layout_hash(State)) {
    .ok(r) { println("same ok gen={r.generation()} watching={r.is_watching()}") }
    .err(e) { show_err(e) }
  }
  match Reloader.open(path, @layout_hash(OtherState)) {
    .ok(_) { println("other unexpected-ok") }
    .err(e) { show_err(e) }
  }
  match Reloader.open(path, 0u64) {
    .ok(_) { println("unchecked ok") }
    .err(e) { show_err(e) }
  }
}

fn mode_watch(path: String, flag: String) unsafe io fails IoError -> Unit {
  var r = Reloader.open(path, @layout_hash(State))?
  var st = State(frame: 0, pos: 0.0, hp: 100i32)
  var n = 0
  var last = 0
  while n < 400 {
    match r.poll() {
      .ok(sw) {
        if sw {
          println("reloaded gen={r.generation()}")
        }
      }
      .err(e) {
        println("rejected {e.code}")
      }
    }
    last = to_int(c_call_i64(r.sym("update")?, addr_of(st), 0.5))
    if n == 2 {
      println("ready")
      let _ = write_string(flag, "go")
    }
    if r.generation() >= 2u64 && st.frame > 5 {
      break
    }
    sleep_ms(25u64)
    n += 1
  }
  println("final gen={r.generation()} frame={st.frame} ret={last} hp={st.hp}")
}

fn main() unsafe io -> Unit {
  let xs = args()
  let mode = xs[1]
  if mode == "load" {
    mode_load(xs)
    return
  }
  if mode == "layout" {
    mode_layout(xs[2])
    return
  }
  let r = if mode == "game" {
    mode_game(xs[2])
  } else if mode == "bytes" {
    mode_bytes(xs[2])
  } else if mode == "rel" {
    mode_rel(xs[2])
  } else if mode == "watch" {
    mode_watch(xs[2], xs[3])
  } else {
    var names: List[String] = List.empty()
    var i: USize = 4usize
    while i < xs.len() {
      names.push(xs[i])
      i += 1usize
    }
    let mach = if xs[3] == "aarch64" { EM_AARCH64 } else { EM_X86_64 }
    mode_inspect(xs[2], mach, names)
  }
  match r {
    .ok(_) {}
    .err(e) { show_err(e) }
  }
}
"""


# ---------------------------------------------------------------- ELF helpers

def craft_dylib(machine, rel_types, reloc_target_ro=False, bad_type=False):
    """Minimal ET_DYN: R segment (dynsym/dynstr/hash/rela) + RW data page."""
    em = {"x86_64": 62, "aarch64": 183}[machine]
    rel_relative, rel_abs, rel_glob = rel_types
    f = bytearray(0x2000)
    ehsize, phoff, phnum = 64, 64, 3
    struct.pack_into("<4sBBBBB7xHHIQQQIHHHHHH", f, 0, b"\x7fELF", 2, 1, 1, 0, 0,
                     3, em, 1, 0, phoff, 0, 0, ehsize, 56, phnum, 64, 0, 0)
    # PT_LOAD R [0, 0x1000), PT_LOAD RW [0x1000, 0x1200), PT_DYNAMIC
    struct.pack_into("<IIQQQQQQ", f, phoff, 1, 4, 0, 0, 0, 0x600, 0x600, 0x1000)
    struct.pack_into("<IIQQQQQQ", f, phoff + 56, 1, 6, 0x1000, 0x1000, 0x1000, 0x200, 0x200, 0x1000)
    struct.pack_into("<IIQQQQQQ", f, phoff + 112, 2, 6, 0x1100, 0x1100, 0x1100, 0x80, 0x80, 8)
    dynstr = b"\0slot\0target\0glob\0"
    f[0x300:0x300 + len(dynstr)] = dynstr
    syms = [(0, 0, 0, 0), (1, 0x11, 1, 0x1000), (6, 0x11, 1, 0x1008), (13, 0x11, 1, 0x1010)]
    for i, (name, info, shndx, value) in enumerate(syms):
        struct.pack_into("<IBBHQQ", f, 0x200 + i * 24, name, info, 0, shndx, value, 8)
    struct.pack_into("<IIIIIII", f, 0x340, 1, 4, 1, 0, 2, 3, 0)  # nbucket=1 nchain=4
    target_slot = 0x500 if reloc_target_ro else 0x1000
    relas = [
        (target_slot, rel_relative if not bad_type else 0x7777, 0x1234),
        (0x1008, (2 << 32) | rel_abs, 16),
        (0x1010, (1 << 32) | rel_glob, 0),
    ]
    for i, (off, info, add) in enumerate(relas):
        struct.pack_into("<QQQ", f, 0x400 + i * 24, off, info, add)
    dyn = [(4, 0x340), (5, 0x300), (6, 0x200), (10, len(dynstr)), (11, 24),
           (7, 0x400), (8, 72), (9, 24), (0, 0)]
    for i, (tag, val) in enumerate(dyn):
        struct.pack_into("<QQ", f, 0x1100 + i * 16, tag, val)
    return bytes(f[:0x1200])


def phdrs(data):
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    return [(phoff + i * 56, struct.unpack_from("<IIQQQQQQ", data, phoff + i * 56)) for i in range(phnum)]


def dyn_entries(data):
    for off, ph in phdrs(data):
        if ph[0] == 2:
            base = ph[2]
            out = []
            i = 0
            while True:
                tag, val = struct.unpack_from("<QQ", data, base + i * 16)
                out.append((base + i * 16, tag, val))
                if tag == 0:
                    return out
                i += 1
    return []


def corruptions(good):
    out = {}
    seg_end = max(p[2] + p[5] for _, p in phdrs(good) if p[0] == 1)
    for n in (0, 4, 16, 63, 64, 100, 200, 352, len(good) // 2, seg_end - 1):
        out[f"trunc{n}"] = good[:n]

    def patch(name, off, fmt, val, base=good):
        b = bytearray(base)
        struct.pack_into(fmt, b, off, val)
        out[name] = bytes(b)

    patch("magic", 0, "<B", 0x7e)
    patch("class32", 4, "<B", 1)
    patch("bigendian", 5, "<B", 2)
    patch("et_exec", 16, "<H", 2)
    patch("machine", 18, "<H", 183)
    patch("phentsize", 54, "<H", 40)
    patch("phoff_huge", 32, "<Q", 1 << 62)
    patch("phnum_huge", 56, "<H", 0xffff)
    phs = phdrs(good)
    loads = [(o, p) for o, p in phs if p[0] == 1]
    text = [(o, p) for o, p in loads if p[1] & 1][0]
    patch("wx_segment", text[0] + 4, "<I", 7)
    patch("filesz_gt_file", loads[0][0] + 32, "<Q", 1 << 40)
    patch("filesz_gt_memsz", loads[-1][0] + 32, "<Q", loads[-1][1][6] + 0x10000)
    patch("vaddr_huge", loads[-1][0] + 16, "<Q", 1 << 50)
    patch("incongruent", text[0] + 16, "<Q", text[1][3] + 8)
    patch("pt_interp", phs[-1][0], "<I", 3)
    patch("pt_tls", phs[-1][0], "<I", 7)
    dyn_ph = [(o, p) for o, p in phs if p[0] == 2][0]
    patch("dynamic_oob", dyn_ph[0] + 16, "<Q", 1 << 40)
    dyn = dyn_entries(good)
    patch("dt_needed", dyn[0][0], "<Q", 1)
    patch("dt_textrel", dyn[0][0], "<Q", 22)
    patch("dt_init", dyn[0][0], "<Q", 12)
    patch("dt_rel", dyn[0][0], "<Q", 17)
    syment = [d for d in dyn if d[1] == 11][0]
    patch("syment", syment[0] + 8, "<Q", 23)
    strsz = [d for d in dyn if d[1] == 10][0]
    patch("strsz_oob", strsz[0] + 8, "<Q", 1 << 40)
    hsh = [d for d in dyn if d[1] == 4][0]
    patch("hash_oob", hsh[0] + 8, "<Q", 1 << 40)
    b = bytearray(good)
    hash_off = hsh[2]  # p_vaddr == p_offset for the R segment in the dylib layout
    rodata_ph = [p for o, p in loads if p[3] <= hash_off < p[3] + p[6]][0]
    struct.pack_into("<I", b, hash_off - rodata_ph[3] + rodata_ph[2] + 4, 0x7fffffff)
    out["nchain_huge"] = bytes(b)
    return out


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    SWEAT = os.path.abspath(args.compiler)
    if os.path.isdir(WORK):
        shutil.rmtree(WORK)
    os.makedirs(WORK)
    readelf = tool("readelf") or tool("llvm-readelf")

    print("== sweat build --dylib (x86-64) ==")
    game_src = w("game.swt", GAME_V1)
    game_so = os.path.join(WORK, "libgame.so")
    r = sweat("build", game_src, "--dylib", "-o", game_so)
    check("dylib builds", r.returncode == 0 and os.path.isfile(game_so), r.stdout + r.stderr)
    data = open(game_so, "rb").read()
    check("ELF ET_DYN x86-64", data[:4] == b"\x7fELF" and struct.unpack_from("<HH", data, 16) == (3, 62))
    check("dylib is not executable (0644)", (os.stat(game_so).st_mode & 0o111) == 0)
    if readelf:
        lw = run([readelf, "-lW", game_so]).stdout
        check("no PT_INTERP", "INTERP" not in lw, lw)
        check("no RWX segment", not any(l.split()[0] == "LOAD" and "RWE" in l for l in lw.splitlines() if l.strip()), lw)
        check("GNU_STACK not executable", any("GNU_STACK" in l and "RWE" not in l for l in lw.splitlines()), lw)
        ds = run([readelf, "--dyn-syms", "-W", game_so]).stdout
        for s in ("update", "heap_sum", "scale", "say", "sweat_hot_layout"):
            check(f"dynsym exports {s}", any(l.split()[-1] == s and "GLOBAL" in l and "FUNC" in l for l in ds.splitlines() if l.split()), ds)
        dd = run([readelf, "-dW", game_so]).stdout
        check("no DT_NEEDED", "NEEDED" not in dd, dd)
    else:
        skip("readelf checks", "readelf not found")

    print("== --dylib rejections ==")
    g = w("glob.swt", 'module g\nvar COUNTER: Int = 0\nexport "C" fn bump() -> Int {\n  COUNTER += 1\n  COUNTER\n}\n')
    r = sweat("build", g, "--dylib", "-o", os.path.join(WORK, "glob.so"))
    check("module globals rejected (E1401)", r.returncode != 0 and "E1401" in r.stdout + r.stderr, r.stdout + r.stderr)
    r = sweat("build", game_src, "--dylib", "--shared", "-o", os.path.join(WORK, "x.so"))
    check("--dylib --shared rejected", r.returncode != 0, r.stdout + r.stderr)
    r = sweat("run", game_src, "--dylib")
    check("run --dylib rejected", r.returncode != 0, r.stdout + r.stderr)

    print("== sweat build --dylib (AArch64 cross) ==")
    a64_so = os.path.join(WORK, "libgame_a64.so")
    r = sweat("build", game_src, "--dylib", "--target", "aarch64-linux", "-o", a64_so)
    check("aarch64 dylib builds", r.returncode == 0 and os.path.isfile(a64_so), r.stdout + r.stderr)
    if os.path.isfile(a64_so):
        ad = open(a64_so, "rb").read()
        check("ELF ET_DYN AArch64", struct.unpack_from("<HH", ad, 16) == (3, 183))
        if readelf:
            lw = run([readelf, "-lW", a64_so]).stdout
            check("aarch64: no RWX / no INTERP", "INTERP" not in lw and "RWE" not in lw, lw)
            ds = run([readelf, "--dyn-syms", "-W", a64_so]).stdout
            check("aarch64 dynsym exports update", any(l.split() and l.split()[-1] == "update" for l in ds.splitlines()), ds)
        objdump = tool("llvm-objdump")
        if objdump:
            dis = run([objdump, "-d", "--no-show-raw-insn", a64_so]).stdout
            check("aarch64 disassembles with ret/adrp", "ret" in dis and "adrp" in dis, dis[:2000])
        else:
            skip("aarch64 disassembly", "llvm-objdump not found")

    print("== @layout_hash ==")
    lh = w("lh/main.swt", r"""
module lh
use std.io (println)
struct A { x: Int, y: F64 }
struct B { x: Int, y: F64 }
struct C { x: Int, y: F32 }
struct D { y: F64, x: Int }
const HA: U64 = @layout_hash(A)
fn main() io -> Unit {
  let a = @layout_hash(A)
  println("{a == HA} {a == @layout_hash(A)} {a != @layout_hash(C)} {a != @layout_hash(D)} {a != 0u64}")
}
""")
    exe = os.path.join(WORK, "lh_bin")
    r = sweat("build", lh, "-o", exe)
    out = run([exe]).stdout.strip() if r.returncode == 0 else r.stdout + r.stderr
    check("layout_hash deterministic, const-evaluable, sensitive to field type/order", out == "true true true true true", out)

    print("== std.hotreload loader ==")
    probe_src = w("probe/main.swt", PROBE)
    probe = os.path.join(WORK, "probe_bin")
    r = sweat("build", probe_src, "-o", probe)
    check("probe builds", r.returncode == 0, r.stdout + r.stderr)
    if r.returncode != 0:
        return finish()

    out = run([probe, "bytes", game_so]).stdout
    check("load_bytes owns its image, preserves shared input and rejects empty input and paths with NUL", "bytes ok" in out, out)

    out = run([probe, "game", game_so]).stdout
    check("calls exported fn with host state", "update 10 20 frame=2 pos=2.000000 hp=98" in out, out[:1500])
    check("module heap + string formatting works", "heap_sum 14857" in out, out[:1500])
    check("F64 return", "scale 3.250000" in out, out[:1500])
    check("module io (println) works", "module says 7" in out, out[:1500])
    check("layout hash matches host", "layout_ok true" in out, out[:1500])
    check("missing symbol -> error 2", "has_missing false" in out and "missing_sym 2" in out, out[:1500])
    check("unload idempotent; sym after unload fails", "loaded_after_unload false" in out and "sym_after_unload 22" in out, out[:1500])
    if "MAPS-BEGIN" in out:
        maps = out.split("MAPS-BEGIN", 1)[1].split("MAPS-END", 1)[0]
        rng = [l for l in out.splitlines() if l.startswith("range ")]
        lo, hi = (int(x) for x in rng[0].split()[1:3])
        mod = set()
        covered = 0
        writable_exec = []
        for line in maps.strip().splitlines():
            span, perms = line.split()[:2]
            if "w" in perms and "x" in perms:
                writable_exec.append(line)
            # Linux can merge the last data mapping with adjacent anonymous
            # pages. Count only the part of each mapping inside the module.
            a, b = (int(x, 16) for x in span.split("-"))
            overlap = min(b, hi) - max(a, lo)
            if overlap > 0:
                mod.add(perms)
                covered += overlap
        check("no rwx mapping in the whole process", not writable_exec, writable_exec)
        check("module mapped r-x / r-- / rw- (W^X)",
              covered == hi - lo and mod == {"r-xp", "rw-p", "r--p"}, maps)
    else:
        check("/proc/self/maps read", False, out)

    clang = tool("clang")
    if clang:
        csrc = w("rel.c", r"""
static long twice(long x) { return 2 * x; }
static long thrice(long x) { return 3 * x; }
long (*const table[2])(long) = { twice, thrice };
long counter = 5;
long *counter_ptr = &counter;
static const char msg[] = "reloc-ok";
const char *msg_ptr = msg;
__attribute__((noinline)) long helper(long x) { return x + 1000; }
long dispatch(long i, long x) { return table[i & 1](x); }
long call_helper(long x) { return helper(x) + *counter_ptr; }
long bump(void) { counter += 1; return counter; }
long msg_len(void) { long n = 0; while (msg_ptr[n]) n++; return n; }
""")
        flags = ["-O1", "-fPIC", "-shared", "-nostdlib", "-fno-builtin", "-fno-stack-protector"]
        variants = [("sysv hash, -z now", ["-Wl,--hash-style=sysv", "-Wl,-z,now"]),
                    ("gnu hash, RELR, lazy PLT", ["-Wl,--hash-style=gnu", "-Wl,-z,pack-relative-relocs"])]
        for label, extra in variants:
            so = os.path.join(WORK, "rel_" + label.split()[0] + ".so")
            cr = run([clang, *flags, *extra, "-o", so, csrc])
            if cr.returncode != 0:
                skip(f"clang reloc ({label})", cr.stderr[:200])
                continue
            out = run([probe, "rel", so]).stdout
            want = ["dispatch0 42", "dispatch1 15", "call_helper 1006", "bump 6 7", "msg_len 8", "counter_ptr_ok true"]
            check(f"RELATIVE/64/GLOB_DAT/JUMP_SLOT relocations ({label})", all(x in out for x in want), out)
        undef = os.path.join(WORK, "undef.so")
        cr = run([clang, "-O1", "-fPIC", "-shared", "-nostdlib", "-o", undef, w("undef.c", "long ext(long);\nlong f(long x) { return ext(x); }\n")])
        if cr.returncode == 0:
            out = run([probe, "load", undef]).stdout
            check("undefined symbol reference rejected (95)", out.startswith("err 95"), out)
    else:
        skip("clang relocation tests", "clang not found")

    for mach, types in (("x86_64", (8, 1, 6)), ("aarch64", (1027, 257, 1025))):
        p = os.path.join(WORK, f"crafted_{mach}.so")
        open(p, "wb").write(craft_dylib(mach, types))
        out = run([probe, "inspect", p, mach, "slot", "target", "glob"]).stdout
        want = ["exec false", "slot at=4096 val=4660", "target at=4104 val=4120", "glob at=4112 val=4096"]
        check(f"{mach} RELATIVE/ABS64/GLOB_DAT applied (non-exec inspection)", all(x in out for x in want), out)
        check(f"{mach} inspection mode maps nothing executable", "prot 5" not in out and "prot 7" not in out, out)
        bad = os.path.join(WORK, f"crafted_{mach}_ro.so")
        open(bad, "wb").write(craft_dylib(mach, types, reloc_target_ro=True))
        out = run([probe, "inspect", bad, mach]).stdout
        check(f"{mach} relocation into read-only segment rejected", out.startswith("err 8"), out)
        bad = os.path.join(WORK, f"crafted_{mach}_type.so")
        open(bad, "wb").write(craft_dylib(mach, types, bad_type=True))
        out = run([probe, "inspect", bad, mach]).stdout
        check(f"{mach} unknown relocation type rejected", out.startswith("err 95"), out)
    if os.path.isfile(a64_so):
        out = run([probe, "inspect", a64_so, "aarch64", "update"]).stdout
        check("sweat aarch64 dylib parses in inspection mode", "machine 183 exec false" in out and "update at=" in out, out)
        out = run([probe, "load", a64_so]).stdout
        check("foreign-machine module refused for execution", out.startswith("err 8"), out)

    print("== malformed ELF rejection ==")
    cases = corruptions(data)
    paths = []
    for name, blob in cases.items():
        p = os.path.join(WORK, "bad", name + ".so")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(blob)
        paths.append((name, p))
    paths.append(("not_elf", probe_src))
    paths.append(("executable", probe))
    paths.append(("missing", os.path.join(WORK, "does-not-exist.so")))
    pr = run([probe, "load", *[p for _, p in paths]])
    lines = pr.stdout.splitlines()
    check("probe survives every malformed input", pr.returncode == 0 and len(lines) == len(paths), pr.stdout[-2000:] + pr.stderr[-500:])
    for (name, _), line in zip(paths, lines):
        check(f"rejects {name}", line.startswith("err "), line)
    rng = random.Random(1234)
    fuzz = []
    for i in range(300):
        b = bytearray(data)
        for _ in range(rng.randint(1, 8)):
            pos = rng.randrange(0, min(len(b), 1024))
            b[pos] = rng.randrange(256)
        p = os.path.join(WORK, "fuzz", f"f{i}.so")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(bytes(b))
        fuzz.append(p)
    pr = run([probe, "load", *fuzz])
    lines = pr.stdout.splitlines()
    check("300 header-mutated modules: ok or error, never a crash",
          pr.returncode == 0 and len(lines) == len(fuzz) and all(l.startswith(("ok ", "err ")) for l in lines),
          pr.stdout[-1500:] + pr.stderr[-500:])

    print("== layout hash refusal ==")
    out = run([probe, "layout", game_so]).stdout.splitlines()
    check("matching layout accepted", len(out) == 3 and out[0].startswith("same ok gen=1"), out)
    check("mismatched layout refused (71)", len(out) == 3 and out[1].startswith("err 71"), out)
    check("layout check skipped with 0", len(out) == 3 and out[2] == "unchecked ok", out)

    print("== Reloader: rebuild while running ==")
    live = os.path.join(WORK, "live")
    os.makedirs(live)
    live_so = os.path.join(live, "libgame.so")
    shutil.copy(game_so, live_so)
    flag = os.path.join(WORK, "ready.flag")
    v2 = GAME_V1.replace("s.frame * 10", "s.frame * 1000").replace("s.hp - 1i32", "s.hp - 5i32")
    v2_src = w("game_v2.swt", v2)
    v2_so = os.path.join(WORK, "libgame_v2.so")
    r = sweat("build", v2_src, "--dylib", "-o", v2_so)
    check("v2 module builds", r.returncode == 0, r.stdout + r.stderr)
    p = subprocess.Popen([probe, "watch", live_so, flag], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    t0 = time.time()
    while not os.path.exists(flag) and time.time() - t0 < 10:
        time.sleep(0.02)
    tmp = live_so + ".tmp"
    shutil.copy(v2_so, tmp)
    os.replace(tmp, live_so)
    try:
        o, e = p.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        p.kill()
        o, e = p.communicate()
    fin = [l for l in o.splitlines() if l.startswith("final ")]
    ok = bool(fin)
    if ok:
        f = dict(kv.split("=") for kv in fin[0].split()[1:])
        frame, ret, hp = int(f["frame"]), int(f["ret"]), int(f["hp"])
        ok = f["gen"] == "2" and ret == frame * 1000 and 100 - frame * 5 < hp < 100 - frame
    check("poll() swaps the rebuilt module; state carried across the swap", ok and "reloaded gen=2" in o, o + e)

    print("== examples/hot-reload ==")
    ex = os.path.join(ROOT, "examples", "hot-reload")
    exw = os.path.join(WORK, "example")
    os.makedirs(exw)
    shutil.copy(os.path.join(ex, "game.swt"), os.path.join(exw, "game.swt"))
    host = os.path.join(exw, "host")
    lib = os.path.join(exw, "libgame.so")
    r1 = sweat("build", os.path.join(ex, "host.swt"), "-o", host)
    r2 = sweat("build", os.path.join(exw, "game.swt"), "--dylib", "-o", lib)
    check("example host + module build", r1.returncode == 0 and r2.returncode == 0, r1.stdout + r1.stderr + r2.stdout + r2.stderr)
    if r1.returncode == 0 and r2.returncode == 0:
        p = subprocess.Popen([host, lib, "40", "40"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(0.4)
        src = open(os.path.join(exw, "game.swt")).read()
        src2 = src.replace("const SPEED: F64 = 1.0", "const SPEED: F64 = 60.0").replace('println("v1', 'println("v2')
        open(os.path.join(exw, "game.swt"), "w").write(src2)
        r3 = sweat("build", os.path.join(exw, "game.swt"), "--dylib", "-o", lib)
        time.sleep(0.4)
        src3 = src2.replace("pub score: Int", "pub score: I32").replace("s.score += 1\n", "s.score += 1i32\n")
        open(os.path.join(exw, "game.swt"), "w").write(src3)
        r4 = sweat("build", os.path.join(exw, "game.swt"), "--dylib", "-o", lib)
        try:
            o, _ = p.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()
            o, _ = p.communicate()
        lines = o.splitlines()
        v1 = [l for l in lines if l.startswith("v1 ")]
        v2l = [l for l in lines if l.startswith("v2 ")]
        frames = [int(l.split()[1].split("=")[1]) for l in v1 + v2l]
        check("example: rebuilt module picked up live (v1 -> v2)", r3.returncode == 0 and v1 and v2l and "host: reloaded generation 2" in o, o)
        check("example: state preserved across reload (frames continuous)", frames == list(range(1, len(frames) + 1)) and len(frames) == 40, o)
        check("example: layout change refused, old code keeps running", r4.returncode == 0 and "reload rejected" in o and "layout hash mismatch" in o and lines[-1].startswith("v2 "), o)
    check_function_reload()
    return finish()


def check_function_reload():
    state = "@repr(C)\nstruct State { count: Int }\n"
    mod = ('module slot\n' + state +
           'export "C" fn sweat_hot_layout() -> U64 { @layout_hash(State) }\n'
           'export "C" fn step(inout state: State) { state.count += 1 }\n')
    for version, source in enumerate((mod, mod.replace("+= 1", "+= 7"),
                                      mod.replace("state: State)", "state: State, n: Int)"),
                                      mod.replace("fn step", "fn removed"))):
        path = w("slot.swt", source)
        result = sweat("build", path, "--dylib", "-o", os.path.join(WORK, f"slot{version}.so"))
        check(f"function revision {version} builds", result.returncode == 0, result.stderr)
    source = w("host_slot.swt", """
module host_slot
use std.hotreload (Reloader)
use std.fs (atomic_write, read_bounded)
use std.rt (addr_of, c_call_void)
""" + state + """
fn main() unsafe io {
  var a = Reloader.open_function("slot0.so", "step", @layout_hash(State)) else panic("initial load")
  let b = Reloader.open_function("slot0.so", "step", @layout_hash(State)) else panic("second handle")
  var s = State(count: 0)
  for path in ["slot1.so", "slot2.so", "slot3.so"] {
    let data = read_bounded(path, 1048576usize) else panic("read")
    atomic_write("slot0.so", data) else panic("replace")
    match a.reload() {
      .ok(_) { assert path == "slot1.so" }
      .err(_) { assert path != "slot1.so" }
    }
    assert a.generation() == 2u64
    assert b.generation() == 1u64
    let hot = a.function() else panic("lost slot")
    let original = b.function() else panic("lost original")
    c_call_void(hot, addr_of(s))
    c_call_void(original, addr_of(s))
  }
  assert s.count == 24
}
""")
    host = os.path.join(WORK, "host_slot")
    result = sweat("build", source, "-o", host)
    check("function host builds", result.returncode == 0, result.stderr)
    if result.returncode == 0:
        result = run([host], cwd=WORK)
        check("independent slots preserve state and reject changed signatures and removed exports",
              result.returncode == 0, result.stdout + result.stderr)


def finish():
    print(f"\nhotreload: {PASS} passed, {FAIL} failed, {SKIP} skipped")
    if FAIL == 0:
        shutil.rmtree(WORK, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
