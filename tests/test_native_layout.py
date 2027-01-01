#!/usr/bin/env python3
"""Regression tests for native ELF layout, branch relaxation, backtraces, and ordering.

Run with a Sweat compiler:
  python3 test_native_layout.py --compiler /abs/path/to/sweat
"""
import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import (
    ET_DYN,
    PF_R,
    PF_W,
    PF_X,
    PT_LOAD,
    assert_zero_libc_pie,
    parse_elf64,
)
from test_backends import QEMU
from test_stack_depth import x64_instructions

ROOT = Path(__file__).resolve().parents[1]
OBJDUMP = shutil.which("objdump") or "/usr/bin/objdump"
READELF = shutil.which("readelf") or "/usr/bin/readelf"
NM = shutil.which("nm") or "/usr/bin/nm"
PAGE = 4096
DATA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN"

BOUNDARY_SOURCE = r'''module boundary_fixed
use std.env (args)
use std.io (BufWriter)

fn fwd_short(x: Int) -> Int {
  var v: Int = x
  if v == 12345 {
    v = v * 3 + 1
    v = v * 3 + 1
    v = v * 3 + 1
    v = v * 3 + 1
  }
  v + 7
}

fn back_short(x: Int) -> Int {
  var v: Int = x
  var i: Int = 0
  while i < x {
    v = 123
    v = v
    v = v
    i += 1
  }
  v
}

fn long_fwd(x: Int) -> Int {
  var v: Int = x
  var i: Int = 0
  while i < x {
    v = -v
    v = -v
    v = v & -1
    i += 1
  }
  v
}

fn main() io fails IoError -> Unit {
  let a = args()
  if a.len < 2 { return }
  let x = a[1].parse_int().unwrap_or(0)
  var o = BufWriter.with_capacity(1, 4096)
  o.write_int_line(fwd_short(x))?
  o.write_int_line(back_short(x))?
  o.write_int_line(long_fwd(x))?
  o.flush()?
}
'''

JUMP_TABLE = """fn jump_table(x: Int) -> Int {
  var v: Int = 0
  match x {
""" + "".join(f"    {i} {{ v = {11 * (i + 1)} }}\n" for i in range(16)) + """    _ { v = -7 }
  }
  v
}
"""

META_SOURCE = r'''module native_meta
use std.env (args)
use std.io (BufWriter)
use std.rt (to_usize)

fn branchy(x: Int) -> Int {
  var v: Int = x
  if v == 7 { v = v + 1 }
  else if v == 11 { v = v - 3 }
  else { v = v ^ 5 }
  var i: Int = 0
  while i < 12 {
    let k = i & 3
    if k == 0 { v += i * 3 }
    else if k == 1 { v -= i }
    else if k == 2 { v = v ^ (i << 1) }
    else { v += 2 }
    if v > 100000 { v = v & 65535 }
    i += 1
  }
  v
}

''' + JUMP_TABLE + r'''
fn large_frame(n: Int) -> Int {
  var table: [Int; 640] = [0; 640]
  var i: Int = 0
  while i < n && i < 640 {
    table[to_usize(i)] = i * i + 1
    i += 1
  }
  var s: Int = 0
  i = 0
  while i < n && i < 640 {
    if table[to_usize(i)] > 100 { s += table[to_usize(i)] & 255 }
    else { s += table[to_usize(i)] }
    i += 1
  }
  s
}

fn trap_kind(mode: Int, arg: Int) -> Int {
  if mode == 0 {
    var a: [Int; 8] = [0; 8]
    a[to_usize(arg)] = 1
    return a[to_usize(arg)]
  }
  if mode == 1 {
    let x = 9223372036854775807
    return x + arg
  }
  if mode == 2 { return 100 / arg }
  if mode == 3 {
    assert arg != 0
    return arg
  }
  0
}

fn main() io fails IoError -> Unit {
  let argv = args()
  if argv.len < 2usize { return }
  let mode = argv[1].parse_int().unwrap_or(-1)
  let arg = if argv.len > 2usize { argv[2].parse_int().unwrap_or(0) } else { 0 }
  var o = BufWriter.with_capacity(1, 4096usize)
  if mode == 0 { o.write_int_line(branchy(arg))? }
  else if mode == 1 { o.write_int_line(jump_table(arg))? }
  else if mode == 2 { o.write_int_line(large_frame(arg))? }
  else if mode >= 10 { o.write_int_line(trap_kind(mode - 10, arg))? }
  o.flush()?
}
'''

DWARF_SOURCE = r'''module native_dwarf
use std.env (args)
use std.io (BufWriter)

fn work(x: Int) -> Int {
  var v: Int = x
  if v > 3 { v += 11 } else { v -= 7 }
  var i: Int = 0
  while i < 8 {
    if (v + i) & 1 == 0 { v += i } else { v -= i }
    i += 1
  }
  v
}

fn main() io fails IoError -> Unit {
  let av = args()
  if av.len < 2 { return }
  let x = av[1].parse_int().unwrap_or(0)
  var o = BufWriter.with_capacity(1, 64usize)
  o.write_int_line(work(x))?
  o.flush()?
}
'''

EMPTY_IF_SOURCE = r'''module empty_if
use std.env (args)
use std.io (BufWriter)

fn f(x: Int) -> Int {
  var v = x
  if v > 0 { }
  if v < 100 { }
  if v == 5 {
    if v > 1 { }
    let y = 100 / (v - 5)
    return y
  }
  if v != 5 { }
  v + 1
}

fn main() io fails IoError -> Unit {
  let av = args()
  if av.len < 2 { return }
  let x = av[1].parse_int().unwrap_or(0)
  var o = BufWriter.with_capacity(1, 64usize)
  o.write_int_line(f(x))?
  o.flush()?
}
'''

NESTED_INLINE_SOURCE = r'''module nested_inline
use std.io (println)

@inline(always)
fn leaf_inline(x: Int) -> Int {
  assert x > 0
  x * 3
}

@inline(always)
fn mid_inline(x: Int) -> Int {
  leaf_inline(x)
}

fn main() io -> Unit {
  println("{mid_inline(0)}")
}
'''

INLINE_PARENT_SOURCE = r'''module inline_panic
use std.env (arg_view)
use std.io (println)
fn main() io -> Unit {
  let a = arg_view(1usize) else { return }
  let b = a.byte_at(100usize)
  println("{b}")
}
'''

CAPTURE_SOURCE = r'''module capture_test
use std.io (println)
use std.rt (capture_backtrace)
fn leaf(x: Int) -> Int {
  assert x > 0
  x
}
fn main() io -> Unit {
  let s = capture_backtrace()
  println(s)
}
'''

LAYOUT_SOURCE = r'''@forbid(unsafe)
module native_order
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (to_int, to_usize)

fn sum(ref av: ArgView) -> Int {
  var s = 0
  for i in 0..av.size() { s += av[i] }
  s
}
@cold
@inline(never)
fn cold_path(ref av: ArgView, n: Int) -> Int { sum(av) + n }
@inline(never)
fn leaf(ref av: ArgView) -> Int { sum(av) }
@inline(never)
fn branch_b(ref av: ArgView) -> Int { leaf(av) + 1 }
@inline(never)
fn branch_a(ref av: ArgView) -> Int { branch_b(av) + 2 }
@inline(never)
fn dead_fn(x: Int) -> Int { x * 7 }
fn main() io {
  let av = arg_view(1usize) else panic("arg")
  var mode = 0
  match arg_view(2usize) {
    .some(m) { mode = m.parse_int() else 0 }
    .none {}
  }
  var out = branch_a(av)
  if mode != 0 { out += cold_path(av, mode) }
  println("{out}")
}
'''

GUIDED_SOURCE = r'''@forbid(unsafe)
module native_guided
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (to_int, to_usize)

fn sum(ref av: ArgView) -> Int {
  var s = 0
  for i in 0..av.size() { s += av[i] }
  s
}
@cold
@inline(never)
fn cold_fn(ref av: ArgView, n: Int) -> Int { sum(av) + n }
@inline(never)
fn hot_fn(ref av: ArgView, n: Int) -> Int { sum(av) + n * 2 }
@inline(never)
fn warm_fn(ref av: ArgView) -> Int { sum(av) * 3 }
@inline(never)
fn unobserved_fn(ref av: ArgView) -> Int { sum(av) * 5 }
fn main() io {
  let av = arg_view(1usize) else panic("arg")
  var n = 0
  match arg_view(2usize) {
    .some(m) { n = m.parse_int() else 0 }
    .none {}
  }
  var out = 0
  if n == 0 {
    for k in 0..20 { out += hot_fn(av, k) + cold_fn(av, k) }
    out += warm_fn(av) + unobserved_fn(av)
  } else {
    out = hot_fn(av, n) + cold_fn(av, n) + warm_fn(av) + unobserved_fn(av)
  }
  println("{out}")
}
'''


def run(cmd, *, env=None, cwd=None, timeout=120):
    e = os.environ.copy()
    if env:
        e.update(env)
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True,
                          timeout=timeout, env=e, cwd=cwd)


def build(compiler, src, out, flags, *, env=None, cwd=None, timeout=120):
    p = run([compiler, "build", src, "-o", out, "--human", *flags],
            env=env, cwd=cwd, timeout=timeout)
    assert p.returncode == 0, f"build failed: {src} {flags}\n{p.stdout}\n{p.stderr}"
    return p


def execute(exe, *args, qemu=False, timeout=30):
    cmd = ([QEMU] if qemu else []) + [str(exe), *map(str, args)]
    return run(cmd, timeout=timeout)


def line_of(text, needle):
    for i, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return i
    raise AssertionError(f"needle {needle!r} not found")


def write_source(work, name, text):
    path = work / name
    path.write_text(text)
    return path


def elf_loads(path):
    kind, machine, headers, size = parse_elf64(path)
    ok, error = assert_zero_libc_pie(path)
    assert ok, f"{path}: {error}"
    loads = [h for h in headers if h[0] == PT_LOAD]
    assert loads, f"{path}: missing PT_LOAD"
    end = 0
    for _, flags, offset, addr, filesz, memsz in loads:
        assert flags in (PF_R, PF_R | PF_X, PF_R | PF_W), (path, loads)
        assert filesz <= memsz and offset + filesz <= size, (path, loads)
        assert offset % PAGE == addr % PAGE, (path, "incongruent PT_LOAD", loads)
        assert addr >= end, (path, "out-of-order or shared virtual page", loads)
        end = (addr + memsz + PAGE - 1) & -PAGE
    sections = run([READELF, "-SW", path]).stdout
    text = re.search(r"\]\s+\.text\s+PROGBITS\s+(\w+)\s+(\w+)\s+(\w+).*?\s+(\d+)$", sections, re.M)
    assert text, sections
    addr, off, length = (int(value, 16) for value in text.groups()[:3])
    assert int(text[4]) >= 16 and addr % 16 == off % 16 == 0, text[0]
    assert any(flags == PF_R | PF_X and 0 <= off - file == addr - va <= n - length
               for _, flags, file, va, n, _ in loads), (path, loads, text[0])
    return kind, machine, loads, size


def instruction_starts(exe):
    out = run([OBJDUMP, "-d", exe]).stdout
    return {int(m.group(1), 16)
            for line in out.splitlines()
            if (m := re.match(r"^\s+([0-9a-f]+):", line))}


def nm_symbols(exe):
    p = run([NM, "-n", exe])
    assert p.returncode == 0, p.stderr
    rows = []
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            try:
                rows.append((int(parts[0], 16), parts[2]))
            except ValueError:
                pass
    return rows


def symbol_addr(rows, needle):
    found = [addr for addr, name in rows if needle in name]
    assert len(found) == 1, (needle, found)
    return found[0]


def check_panic(exe, args, src_path, line, fragment, qemu=False):
    p = execute(exe, *args, qemu=qemu)
    assert p.returncode == 101, (args, p.returncode, p.stdout, p.stderr)
    assert f"{src_path}:{line}" in p.stderr and fragment in p.stderr, (args, p.stderr)
    return p


def elf_sections(path):
    # readelf -W keeps the section index and the alignment on one line.
    dump = run([READELF, "-SW", path])
    assert dump.returncode == 0, dump.stderr
    sections = {}
    for index, row in re.findall(r"^\s*\[\s*(\d+)\]\s+(.+)$", dump.stdout, re.M):
        if int(index) == 0:
            continue
        fields = row.split()
        name, kind, addr, off, size = fields[:5]
        sections[name] = (int(index), kind, int(addr, 16), int(off, 16),
                          int(size, 16), fields[6] if len(fields) == 10 else "", int(fields[-1]))
    return sections


def elf_functions(path):
    dump = run([READELF, "-sW", path])
    assert dump.returncode == 0, dump.stderr
    return {name: (int(index), int(addr, 16), int(size))
            for addr, size, index, name in re.findall(
                r"\d+:\s+(\w+)\s+(\d+)\s+FUNC\s+\w+\s+\w+\s+(\d+)\s+(\S+)", dump.stdout)}


def test_section_validation(compiler, work):
    src, out = work / "sections.swt", work / "sections"
    conflicts = [
        ('@section(".bss")\nvar x: Int = 7', "NOBITS"),
        ('@section(".bss")\nvar z: [U8; 0] = []', "NOBITS"),
        ('@section(".text")\nvar x: Int = 1', "executable"),
        ('@section(".rodata")\nvar x: Int = 1', "read-only"),
        ('@section(".mixed")\nexport fn f() {}\n@section(".mixed")\nvar x: Int = 1', "executable"),
        ('@section(".mixed")\nvar x: Int\n@section(".mixed")\nvar y: Int = 7', "NOBITS"),
    ]

    def source(declarations):
        src.write_text(f"module sections\n{declarations}\nfn main() {{}}\n")

    def reject(flags, reason, code="E1701"):
        out.unlink(missing_ok=True)
        cmd = [compiler, "build", src, "--human", "-o", out, *flags]
        p, repeat = run(cmd), run(cmd)
        assert p.returncode > 0 and not out.exists(), p
        assert code in p.stderr and reason in p.stderr, p
        assert (p.returncode, p.stdout, p.stderr) == (repeat.returncode, repeat.stdout, repeat.stderr), p

    many = "\n".join(f'@section(".s{i}")\nvar v{i}: Int = {i}' for i in range(61))
    for target in ("x86_64-linux", "aarch64-linux"):
        base = ["--no-cache", "--target", target]
        for flags in (base, [*base, "--emit-obj"]):
            for decl, reason in conflicts:
                source(decl)
                reject(flags, reason)
            # Three built-in sections leave room for exactly 61 more.
            source(many)
            build(compiler, src, out, flags)
            assert elf_sections(out)[".s60"][0] == 64
            source(many + '\n@section(".extra")\nvar extra: Int = 8')
            reject(flags, "maximum 64")
        for decl, kind, perms in (("export fn f() {}", "PROGBITS", "AX"),
                                   ("var x: Int = 1", "PROGBITS", "WA"),
                                   ("var x: Int", "NOBITS", "WA")):
            source(f'@section(".aligned")\n@align(8192)\n{decl}')
            reject(base, "4096")
            build(compiler, src, out, [*base, "--emit-obj"])
            _, actual, _, _, _, flags, alignment = elf_sections(out)[".aligned"]
            assert (actual, flags, alignment) == (kind, perms, 8192)
        reject([*base, "--link-base", "0x100008"], "4096-byte aligned", "--link-base")


def test_section_symbols(compiler, work):
    src = write_source(work, "markers.swt", """module markers
use std.io (println)
use std.rt (fn_addr, int_from_ptr)
@inline(never)
export fn before() -> Int { 3 }
@naked
export fn plain_zero() {}
@section(".empty")
@align(128)
@naked
export fn empty() {}
@section(".custom")
@align(64)
@naked
export fn first() {}
@section(".custom")
@inline(never)
export fn placed() -> Int { 7 }
@naked
export fn after_zero() {}
@section(".text")
@align(256)
@inline(never)
export fn pinned() -> Int { 11 }
fn main() io {
  let a = unsafe { int_from_ptr(fn_addr(plain_zero)) }
  let b = unsafe { int_from_ptr(fn_addr(first)) }
  let c = unsafe { int_from_ptr(fn_addr(placed)) }
  let d = unsafe { int_from_ptr(fn_addr(empty)) }
  println("{a==b} {b==c} {d%128usize} {before()+placed()+pinned()}")
}
""")
    entry = write_source(work, "boot.swt", """module boot
@section(".boot")
@align(64)
@naked
export fn _start() {}
export fn next_fn() -> Int { 5 }
""")
    out = work / "markers"
    for target, arm in (("x86_64-linux", False), ("aarch64-linux", True)):
        base = ["--target", target, "--no-cache"]
        for mode in ([], ["--link-base", "0x400000"], ["--emit-obj"]):
            build(compiler, src, out, [*base, *mode])
            sections, symbols = elf_sections(out), elf_functions(out)
            text, hot, empty = (sections[name] for name in (".text", ".custom", ".empty"))
            assert text[-1] == 256 and hot[-1] == 64 and empty[4:] == (0, "AX", 128), sections
            assert symbols["empty"] == (empty[0], empty[2], 0), symbols
            assert symbols["first"] == (hot[0], hot[2], 0), symbols
            assert symbols["placed"][:2] == symbols["first"][:2], symbols
            for name in ("plain_zero", "after_zero"):
                assert symbols[name] == (text[0], sum(symbols["before"][1:]), 0), symbols
            assert symbols["pinned"][1] % 256 == 0, symbols
            if "--emit-obj" in mode:
                continue
            if not arm or os.path.exists(QEMU):
                p = execute(out, qemu=arm)
                assert p.returncode == 0 and p.stdout == "false true 0 21\n", p
            build(compiler, entry, out, [*base, *mode, "--freestanding"])
            addr = int.from_bytes(out.read_bytes()[24:32], "little")
            symbols = elf_functions(out)
            assert symbols["_start"] == (elf_sections(out)[".boot"][0], addr, 0), symbols
            assert addr != symbols["next_fn"][1], symbols


def test_section_backtraces(compiler, work):
    # The same section occurs on either side of an ordinary function.
    # Moves change the PC order and the encoded size of the line deltas.
    text = """module section_frames
use std.env (arg_view)
@inline(always)
fn leaf(x: Int) -> Int {
  assert x > 0
  x
}
@section(".hot")
@align(64)
@inline(never)
fn inner(x: Int) -> Int {
  leaf(x)
}
@inline(never)
fn middle(x: Int) -> Int {
  assert x != -2
  inner(x)
}
@section(".cold")
@align(4096)
@inline(never)
fn outer(x: Int) -> Int {
  assert x != -3
  middle(x)
}
@section(".hot")
@align(128)
@inline(never)
fn top(x: Int) -> Int {
  outer(x)
}
fn main() io {
  let arg = arg_view(1usize) else { return }
  let x = arg.parse_int() else { return }
  let _ = top(x)
}
"""
    src = write_source(work, "section_frames.swt", text)
    out = work / "section_frames"
    frames = [("leaf", "assert x > 0"), ("inner", "  leaf(x)"),
              ("middle", "  inner(x)"), ("outer", "  middle(x)"),
              ("top", "  outer(x)"), ("main", "let _ = top(x)")]
    for target, arm in (("x86_64-linux", False), ("aarch64-linux", True)):
        for mode in (["--release", "--strip"], ["--release", "-g"], ["--no-opt", "-g", "--link-base", "0x400000"]):
            build(compiler, src, out, ["--target", target, "--no-cache", *mode])
            sections = elf_sections(out)
            assert sections[".hot"][-1] == 128 and sections[".cold"][-1] == PAGE, sections
            if "--link-base" not in mode:
                elf_loads(out)
            if "-g" in mode:
                _, _, phdrs, _ = parse_elf64(out)
                end = max(h[2] + h[4] for h in phdrs if h[0] == PT_LOAD)
                for name in (".debug_line", ".debug_info", ".debug_frame", ".debug_abbrev", ".debug_str"):
                    assert sections[name][3] >= end and sections[name][4], (name, sections)
                fdes = run([READELF, "--debug-dump=frames", out])
                lines = run([READELF, "--debug-dump=decodedline", out])
                assert not fdes.stderr and not lines.stderr, (fdes, lines)
                starts = {int(pc, 16) for pc in re.findall(r"FDE cie=\S+ pc=([\da-f]+)", fdes.stdout)}
                symbols = nm_symbols(out)
                for name in ("inner", "middle", "outer", "top"):
                    pc = symbol_addr(symbols, name)
                    assert pc in starts, (name, pc, fdes.stdout)
                    # The declaration span starts at the first attribute.
                    decl = line_of(text, "fn " + name + "(")
                    while text.splitlines()[decl-2].startswith("@"):
                        decl -= 1
                    assert re.search(rf"\b{decl}\s+0x0*{pc:x}\b", lines.stdout), (name, pc, lines.stdout)
            else:
                assert not any(s.startswith(".debug_") for s in sections)
            if arm and not os.path.exists(QEMU):
                continue
            assert execute(out, 1, qemu=arm).returncode == 0
            for arg, start, marker in ((-1, 0, "assert x > 0"), (-2, 2, "assert x != -2"), (-3, 3, "assert x != -3")):
                p = execute(out, arg, qemu=arm)
                stack = [(frames[start][0], marker), *frames[start+1:]]
                want = f"panic: assertion failed at {src}:{line_of(text, marker)} in {stack[0][0]}\n"
                want += "".join(f"  #{i} {name} ({src}:{line_of(text, loc)})\n" for i, (name, loc) in enumerate(stack))
                assert p.returncode == 101 and p.stderr == want, (target, mode, arg, p, want)


def test_elf_adaptive_layout(compiler, work):
    big = "A" * 8000
    small = "B" * 1000
    fixtures = [
        ("big", big, big + "\n", True),
        ("small", small, small + "\n", False),
    ]
    for target, machine, qemu in (("x86_64-linux", 62, False),
                                  ("aarch64-linux", 183, True)):
        for name, payload, expected, aligned in fixtures:
            src = write_source(
                work, f"{name}.swt",
                f'module layout_{name}\nuse std.io (println)\n'
                f'const DATA: String = "{payload}"\n'
                f'fn main() io {{ println(DATA) }}\n')
            out = work / f"{name}-{target}"
            build(compiler, src, out, ["--release", "--strip", "--no-cache",
                                       "--target", target])
            kind, mach, loads, _ = elf_loads(out)
            assert kind == ET_DYN and mach == machine, (target, kind, mach)
            assert loads[0][1] == PF_R | PF_X, (target, name, loads)
            ro, = [h for h in loads if h[1] == PF_R]
            mapped = ((ro[3] & (PAGE - 1)) + ro[5] + PAGE - 1) // PAGE
            minimal = (ro[5] + PAGE - 1) // PAGE
            assert mapped == minimal, (target, name, "duplicate rodata page", mapped, minimal)
            if aligned:
                assert ro[2] % PAGE == 0 and ro[3] % PAGE == 0 and ro[2] == ro[3], (
                    target, name, "adaptive alignment", hex(ro[2]), hex(ro[3]))
            else:
                assert ro[2] % PAGE != 0, (target, name, "unnecessary page padding")
            if qemu and not os.path.exists(QEMU):
                continue
            p = execute(out, qemu=qemu)
            assert p.returncode == 0 and p.stdout == expected, (target, name, p.stderr)


def test_loop_placement(compiler, work):
    # Reuse the same cache and move an unchanged loop by growing its caller's
    # preceding callee. A cached function has to recalculate its leading pad.
    src = work / "placement.swt"
    cache = ["--incremental", "--cache-dir", work / "cache"]
    flags = ["--release", "--strip"]
    for mode, data, action, section in (
        ("plain", "", "", ""),
        ("data", "var counter: Int = 5", "counter += 1", ""),
        ("asm", "", 'unsafe { asm!("nop") }', ""),
        ("section", "", "", '@section(".text.hot")\n@align(64)'),
    ):
        starts = []
        pads = set()
        for count in ((1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 14, 15) if mode == "plain" else (1, 13)):
            src.write_text(f'''module placement
use std.io (println)
@inline(never)
fn shift(n: Int) -> Int {{ n{" + 1" * count} }}
@inline(never)
fn sum_loop(n: Int) -> Int {{
  var sum
  for i in n {{ sum += i * 3 }}
  sum
}}
{data}
{section}
@inline(never)
fn tagged(n: Int) -> Int {{ var sum; for i in n {{ sum += i }}; sum }}
fn main() io {{
{action}
  let _ = "ab".slice(0usize, 1usize)
  println("{{shift(3)}} {{sum_loop(11)}} {{tagged(7)}}")
}}
''')
            exe = work / f"{mode}-{count}"
            clean = work / "clean"
            proc = build(compiler, src, exe, [*flags, *cache], env={"SWEAT_CACHE_TRACE": "1"})
            if count > 1:
                assert re.search(r"fn-cache: hits=[1-9]", proc.stderr), (mode, proc.stderr)
            build(compiler, src, clean, [*flags, "--no-cache"])
            assert exe.read_bytes() == clean.read_bytes(), (mode, count, proc.stderr)
            result = execute(exe)
            assert result.returncode == 0 and result.stdout == f"{count + 3} 165 21\n", result
            symbols = nm_symbols(exe)
            starts.append(symbol_addr(symbols, "sum_loop"))
            if mode == "section":
                assert symbol_addr(symbols, "tagged") % 64 == 0, symbols
            if mode != "plain":
                continue
            assert symbol_addr(symbols, "_start") % 32 == 16, symbols
            code = run([OBJDUMP, "-d", "--no-show-raw-insn", exe]).stdout
            # The AVX helper is aligned in virtual addresses, including the
            # ELF header. No AVX instructions need to run on the test host.
            helper = code.split("<_SW_str_concat>:\n", 1)[1].split("\n\n", 1)[0]
            loop = re.search(r"^\s*([0-9a-f]+):\s+vmovdqu\b", helper, re.M)
            assert loop and int(loop[1], 16) % 32 == 0, helper
            body = re.search(r"^[0-9a-f]+ <\w*sum_loop_\w+>:\n(.*?)\n\n", code, re.M | re.S)
            assert body, code
            edges = [(int(end, 16), int(head, 16)) for end, head in
                     re.findall(r"^\s*([0-9a-f]+):\s+j\w+\s+([0-9a-f]+)", body[1], re.M)
                     if int(end, 16) > int(head, 16)]
            # Derive the unpadded position from the preceding function.
            # Prologue size changes can move either side of the 7-byte
            # budget. Require the smallest sufficient pad or none at all.
            assert len(edges) == 1, body[1]
            end, head = edges[0]
            _, prev, size = next(v for k, v in elf_functions(exe).items() if "5shift_" in k)
            pad = starts[-1] - (prev + size)
            assert 0 <= pad <= 7, (count, pad, body[1])
            after = int(re.search(rf"^\s*{end:x}:.*\n\s*([0-9a-f]+):", body[1], re.M)[1], 16)
            assert 0 < after - head <= 32, body[1]
            needed = next(k for k in range(32) if
                          (head - pad + k) // 32 == (after - 1 - pad + k) // 32)
            assert pad == (needed if needed <= 7 else 0), (count, pad, needed, body[1])
            pads.add(needed)
            if count == 1:
                arm = work / "placement-a64"
                build(compiler, src, arm, [*flags, "--no-cache", "--target", "aarch64-linux"])
                _, _, headers, _ = parse_elf64(arm)
                start = (64 + 56 * len(headers) + 15) & ~15
                assert symbol_addr(nm_symbols(arm), "_start") == start, headers
        assert starts[0] != starts[-1], (mode, "loop never moved", starts)
        if mode == "plain":
            assert 0 in pads and any(0 < k <= 7 for k in pads) and max(pads) > 7, pads


def test_island_placement(compiler, work):
    if platform.machine() != "x86_64":
        return
    # Different relaxed lengths and loop offsets give the linker a choice
    # of placements. Vary the dispatcher without invalidating its callees.
    count = 84
    functions = []
    for i in range(count):
        more = "".join(f"  v += n * {j + 2}\n" for j in range(i * 7 % 9))
        functions.append(f'''@inline(never)
fn stage{i}(n: Int) -> Int {{
  var v = n + {i + 1}
  if n == -1 {{ panic("stage {i} rejected input") }}
{more}  for j in 0..n {{ v += j * {i + 2} }}
  v
}}''')
    arms = "\n".join(f"    {i} {{ stage{i}(n) }}" for i in range(count))
    program = """module staged
use std.env (arg_view)
use std.io (StackBufWriter)
""" + "\n".join(functions) + """
@inline(never)
fn route(k: Int, n: Int) -> Int {
  match k {
""" + arms + """
    _ { -100 }
  }
}
fn main() io fails IoError -> Unit {
  let key = arg_view(1usize) else { return }
  let arg = arg_view(2usize) else { return }
  let k = key.parse_int().unwrap_or(0)
  let n = arg.parse_int().unwrap_or(0)
  let value = route(k, n)
  var output = StackBufWriter.new(1)
  output.write_int_line(value)?
  output.flush()?
}
"""
    src, clean = work / "staged.swt", work / "clean"
    flags = ["--release", "--strip"]
    cache = ["--incremental", "--cache-dir", work / "cache"]
    layouts = []
    for edit, text in enumerate((program, program.replace("_ { -100 }", "_ { -100 + n * 3 }"))):
        src.write_text(text)
        exe = work / f"staged-{edit}"
        proc = build(compiler, src, exe, flags + cache, env={"SWEAT_CACHE_TRACE": "1"})
        if edit:
            hits = re.search(r"fn-cache: hits=(\d+) misses=[1-9]", proc.stderr)
            assert hits and int(hits[1]) >= count, proc.stderr
        build(compiler, src, clean, flags + ["--no-cache", "--verify-codegen"])
        assert exe.read_bytes() == clean.read_bytes(), proc.stderr
        rx = [h for h in elf_loads(exe)[2] if h[1] & PF_X]
        sections = {s[0]: s for s in elf_sections(exe).values() if s[5] == "AX"}
        stages = {int(m[1]): row for name, row in elf_functions(exe).items()
                  if (m := re.search(r"stage(\d+)_", name))}
        assert set(stages) == set(range(count)), stages
        assert len({row[0] for row in stages.values()}) >= 3, rx
        # The symbol table retains emission order; at least one body must
        # actually have been reordered, independently of the exact packing.
        addresses = [addr for _, addr, _ in stages.values()]
        assert addresses != sorted(addresses), addresses
        layouts.append(stages)
        p = execute(exe, count, 5)
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{-100 + 15 * edit}\n", ""), p
        main = line_of(text, "let value = route")
        for i, (section, addr, size) in stages.items():
            _, _, va, off, length, _, _ = sections[section]
            assert size > 0 and va <= addr < addr + size <= va + length, (i, stages[i])
            assert any(0 <= off - file == va - base <= n - length
                       for _, _, file, base, n, _ in rx), (i, sections[section], rx)
            p = execute(exe, i, 5)
            value = 5 + i + 1 + 5 * sum(range(2, 2 + i * 7 % 9)) + 10 * (i + 2)
            assert (p.returncode, p.stdout, p.stderr) == (0, f"{value}\n", ""), p
            route = line_of(text, f"    {i} {{ stage{i}(n) }}")
            for n, message, line in (
                (-1, f"stage {i} rejected input", line_of(text, f'panic("stage {i} ')),
                (2**63 - 1, "integer overflow", line_of(text, f"fn stage{i}(") + 1),
            ):
                p = execute(exe, i, n)
                want = (f"panic: {message} at {src}:{line} in stage{i}\n"
                        f"  #0 stage{i} ({src}:{line})\n"
                        f"  #1 route ({src}:{route})\n"
                        f"  #2 main ({src}:{main})\n")
                assert (p.returncode, p.stdout, p.stderr) == (101, "", want), (p, want)
    before, after = layouts
    assert any(before[i][1] != after[i][1] for i in before), "no cached body moved"
    assert all(before[i][2] == after[i][2] for i in before), "placement changed body size"


def test_branch_relaxation_boundaries(compiler, work):
    src = write_source(work, "boundary.swt", BOUNDARY_SOURCE)
    modes = {
        "opt": ["--release", "--strip", "--no-cache"],
        "noopt": ["--release", "--strip", "--no-opt", "--no-cache"],
    }
    cases = [("0",), ("1",), ("7",), ("12345",), ("12346",), ("-3",)]
    outputs = {}
    for tag, flags in modes.items():
        exe = work / f"boundary-{tag}"
        build(compiler, src, exe, flags)
        results = []
        for case in cases:
            p = execute(exe, *case)
            assert p.returncode == 0, (tag, case, p.stderr)
            results.append(p.stdout)
        outputs[tag] = results
    assert outputs["opt"] == outputs["noopt"]
    assert outputs["opt"][0] == "7\n0\n0\n"
    assert outputs["opt"][-1] == "4\n-3\n-3\n"
    # test_compiler_text exercises the exact +/- rel8 limits at assembler level.
    # Here verify that real functions use short branches without depending on
    # the instruction sizes of a specific loop body.
    out = run([OBJDUMP, "-d", work / "boundary-opt"]).stdout
    assert re.search(r":\s+(?:7[0-9a-f]|eb) [0-9a-f]{2}\s+j\w+\s+\w+ <[^>]*short_", out)


def test_jump_table_object(compiler, work):
    # A table entry is relative to the start of the table, which precedes
    # every entry except the first. A relocation bias must allow either sign.
    src = write_source(work, "dispatch.swt", 'module dispatch\nexport "C" ' + JUMP_TABLE)
    obj = work / "dispatch.o"
    build(compiler, src, obj, ["--release", "--no-cache", "--emit-obj"])
    caller = write_source(work, "caller.c", """\
#include <stdint.h>
extern int64_t jump_table(int64_t);
int main(void) {
    for (int i = -1; i <= 16; i++) {
        int want = i < 0 || i == 16 ? -7 : 11 * (i + 1);
        if (jump_table(i) != want) return i + 2;
    }
    return 0;
}
""")
    exe = work / "dispatch"
    link = run([os.environ.get("CC", "cc"), caller, obj, "-o", exe])
    assert link.returncode == 0, link.stderr
    p = execute(exe)
    assert p.returncode == 0, (p.returncode, p.stderr)


def test_dense_dispatch(compiler, work):
    # Cover a short table, a larger one with shared exit jumps, and an arm
    # beyond the halfword limit. The exact cutoffs are in test_compiler_text.
    arms = "\n".join(f"    {i} {{ checked(pair, a, b) }}" for i in range(48))
    increments = "      acc += 1\n" * 2000
    text = """module dispatch
use std.env (arg_view)
use std.io (println)
struct Pair { x: Int, y: Int }
@inline(never)
fn checked(p: Pair, a: Int, b: Int) -> Int {
  assert a > 0
  p.x * 1000 + p.y * 100 + a * 10 + b
}
@inline(never)
fn key(k: Int, inout a: Int) -> Int { a += 1; k }
@inline(never)
fn dispatch(k: Int, seed: Int, b: Int) -> Int {
  var a = seed
  let pair = Pair(x: 1, y: 2)
  match key(k, inout a) {
""" + arms + """
    _ { checked(pair, b, a + 1) }
  }
}
@inline(never)
fn sparse(k: Int, x: Int, y: Int) -> Int {
  match k {
    -8 | -7 { key_copy(x) }
    -4 { key_copy(y) }
    -2 { key_copy(x + y) }
    0 { key_copy(x) }
    6 { key_copy(x) }
    12 { key_copy(x) }
    _ { -1 }
  }
}
@inline(never)
fn key_copy(x: Int) -> Int { x + 2 }
@inline(never)
fn large(k: Int, inout acc: Int) {
  match k {
    0 {
""" + increments + """
    }
    1 { acc += 1 }
    2 { acc += 2 }
    3 { acc += 3 }
    4 { acc += 4 }
    5 { acc += sparse(-2, 1, 2) }
    _ { acc += 20 }
  }
}
fn main() io {
  let arg = arg_view(1usize) else { return }
  let k = arg.parse_int().unwrap_or(-1)
  if k >= 0 { let _ = dispatch(k, -1, 4) }
  for i in 0..48 { assert dispatch(i, 2, 4) == 1234 }
  assert dispatch(-1, 2, 4) == 1244 && dispatch(48, 2, 4) == 1244
  assert sparse(-8, 2, 3) == 4 && sparse(-7, 2, 3) == 4 && sparse(-4, 2, 3) == 5
  assert sparse(-2, 2, 3) == 7 && sparse(12, 2, 3) == 4
  assert sparse(-9, 2, 3) == -1 && sparse(3, 2, 3) == -1 && sparse(13, 2, 3) == -1
  var total = 0
  for i in -1..7 { large(i, inout total) }
  assert total == 2055
  println("first")
}
"""
    src = write_source(work, "dense.swt", text)
    cache = ["--incremental", "--cache-dir", work / "cache"]
    for label, opts in (("noopt", ["--no-opt", "--no-cache"]), ("hardened", ["--hardened", "--no-cache"]),
                        ("first", cache), ("second", cache)):
        if label == "second":
            src.write_text(text.replace('println("first")', 'println("second")'))
        exe = work / label
        result = build(compiler, src, exe, ["--release", "--strip", *opts], env={"SWEAT_CACHE_TRACE": "1"})
        if label == "second":
            assert re.search(r"fn-cache: hits=[1-9]", result.stderr), result.stderr
        p = execute(exe, -1)
        want = "second\n" if label == "second" else "first\n"
        assert (p.returncode, p.stdout, p.stderr) == (0, want, ""), (label, p)
        # The shared arguments are evaluated after the scrutinee, and the
        # distinct call PCs must still name the arm that failed.
        for i in (0, 9, 23, 47):
            p = check_panic(exe, [i], src, line_of(text, "assert a > 0"), "assertion failed")
            line = line_of(text, f"    {i} {{ checked(pair, a, b) }}")
            assert f"  #1 dispatch ({src}:{line})" in p.stderr, (label, i, p.stderr)


def test_tail_table_layout(compiler, work):
    # A signed short tail table can point both backwards (missing selector)
    # and forwards (callee). One dispatcher uses a dense table with a hole,
    # the other a byte index and an extra slot for its wildcard. Replay both
    # from the function cache as the callee wave grows beyond the rel16 limit.
    if platform.machine() != "x86_64":
        return
    src = work / "tails.swt"
    functions = [
        f"@inline(never) fn leaf{i}(n: Int) -> Int {{ n + {i + 1} }}"
        for i in range(35)
    ]
    dense = "\n".join(f"    {i} {{ leaf{i}(n) }}" for i in range(35) if i != 7)
    sparse = "\n".join(f"    {3*i} {{ leaf{i}(n) }}" for i in range(19))
    program = """module tails
use std.env (arg_view)
use std.io (println)
""" + "\n".join(functions) + """
@inline(never) fn direct(k: Int, n: Int) -> Int {
  match k {
""" + dense + """
    _ { -9 }
  }
}
@inline(never) fn indexed(n: Int, k: Int) -> Int {
  match k {
""" + sparse + """
    _ { -3 }
  }
}
fn main() io {
  let input = arg_view(1usize).unwrap().parse_int().unwrap()
  for k in -1..56 {
    let value = direct(k, input)
    let other = indexed(input, k)
    if k >= 0 && k < 35 && k != 7 { assert value == input + k + 1 }
    else { assert value == -9 }
    if k >= 0 && k <= 54 && k % 3 == 0 { assert other == input + k / 3 + 1 }
    else { assert other == -3 }
  }
  println("done")
}
"""
    flags = ["--release", "--strip"]
    cache = ["--incremental", "--cache-dir", work / "cache"]
    # Use checked operations to grow a callee, with neither asm nor @section:
    # those would independently disable relaxation. The added branch is cold
    # on these inputs, but its emitted bytes affect the dispatch distances.
    def grown(count):
        return program.replace("n + 35 }", "var a = n\n  if n == -42 {\n" +
                               "    a += 1\n" * count + "  }\n  a + 35 }")

    for label, text, short in (("fresh", program, True),
                               ("hit", program.replace('"done"', '"hit"'), True),
                               ("split", grown(1000), True),
                               ("guard", grown(2000), False),
                               ("far", grown(3000), False),
                               ("back", program.replace('"done"', '"back"'), True)):
        src.write_text(text)
        exe = work / label
        result = build(compiler, src, exe, flags + cache, env={"SWEAT_CACHE_TRACE": "1"})
        if label != "fresh":
            hits = re.search(r"fn-cache: hits=(\d+)", result.stderr)
            assert hits and int(hits[1]) >= 34, result.stderr
        clean = work / (label + "-clean")
        build(compiler, src, clean, flags + ["--no-cache"])
        assert exe.read_bytes() == clean.read_bytes(), label
        _, _, loads, _ = elf_loads(exe)
        rx = [row for row in loads if row[1] & PF_X]
        if label in ("split", "guard"):
            assert len(rx) >= 2 and rx[1][3] >= 2 * PAGE, rx
        if label == "guard":
            # The raw text fits; the intervening unmapped pages make the
            # hot address interval too wide for the conservative proof.
            assert sum(row[4] for row in rx) < 32768 < rx[1][3] + rx[1][4], rx
        symbols = elf_functions(exe)
        data = exe.read_bytes()
        for fn in ("direct", "indexed"):
            _, addr, size = next(info for name, info in symbols.items() if fn + "_" in name)
            pos = next(file + addr - va for _, flags, file, va, n, _ in loads
                       if flags & PF_X and va <= addr and addr + size <= va + n)
            code = data[pos:pos + size]
            narrow = bytes.fromhex("49 0f bf 04 42 4c 01 d0 ff e0")
            wide = bytes.fromhex("4d 63 1c 82 4d 01 da 41 ff e2")
            assert (narrow in code, wide in code) == (short, not short), (label, fn, size)
        p = execute(exe, 1000)
        want = label if label in ("back", "hit") else "done"
        assert (p.returncode, p.stdout, p.stderr) == (0, want + "\n", ""), (label, p)
        p = check_panic(exe, [2**63 - 1], src, line_of(text, "fn leaf0("), "integer overflow")
        assert "#0 leaf0 (" in p.stderr, p.stderr


def test_relaxation_metadata_cache_hardened(compiler, work):
    src = write_source(work, "meta.swt", META_SOURCE)
    normal_cases = [
        ("0", "0"), ("0", "7"), ("0", "11"), ("0", "-5"), ("0", "100"),
        ("1", "0"), ("1", "15"), ("1", "-1"), ("1", "16"),
        ("2", "0"), ("2", "1"), ("2", "50"), ("2", "640"), ("2", "700"),
    ]
    trap_cases = [
        (("10", "8"), "a[to_usize(arg)] = 1", "index out of bounds"),
        (("11", "1"), "return x + arg", "integer overflow"),
        (("12", "0"), "return 100 / arg", "division by zero"),
        (("13", "0"), "assert arg != 0", "assertion failed"),
    ]
    mode_flags = {
        "release": ["--release", "--strip", "--no-cache"],
        "noopt": ["--release", "--strip", "--no-opt", "--no-cache"],
        "debug": ["--release", "-g", "--no-cache"],
    }
    exes = {}
    for tag, flags in mode_flags.items():
        exe = work / f"meta-{tag}"
        build(compiler, src, exe, flags)
        exes[tag] = exe
    expected_outputs = None
    for tag, exe in exes.items():
        got = []
        for case in normal_cases:
            p = execute(exe, *case)
            assert p.returncode == 0, (tag, case, p.stderr)
            got.append(p.stdout)
        if expected_outputs is None:
            expected_outputs = got
        assert got == expected_outputs, (tag, got, expected_outputs)
        for case, needle, fragment in trap_cases:
            check_panic(exe, case, src, line_of(META_SOURCE, needle), fragment)

    # DWARF line metadata stays monotonic, inside .text, and on instruction starts.
    dsrc = write_source(work, "dwarf.swt", DWARF_SOURCE)
    dbg = work / "dwarf-debug"
    build(compiler, dsrc, dbg, ["--release", "-g", "--no-cache"])
    p = run([READELF, "--debug-dump=decodedline", dbg])
    assert p.returncode == 0, p.stderr
    rows = []
    for line in p.stdout.splitlines():
        m = re.match(r"^(\S.*?)\s+(\d+)\s+(0x[0-9a-f]+)", line)
        if m and m.group(1).split("/")[-1] == dsrc.name:
            rows.append((int(m.group(2)), int(m.group(3), 16)))
    assert len(rows) > 10, rows
    assert all(rows[i][1] <= rows[i + 1][1] for i in range(len(rows) - 1))
    sec = run([READELF, "-SW", dbg]).stdout
    m = re.search(r"\]\s+\.text\s+PROGBITS\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)", sec)
    assert m, sec
    lo = int(m.group(1), 16)
    hi = lo + int(m.group(2), 16)
    assert all(lo <= addr < hi for _, addr in rows)
    starts = instruction_starts(dbg)
    assert all(addr in starts for _, addr in rows)
    emitted_lines = {line for line, _ in rows}
    for needle in ("if v > 3", "while i < 8", "v -= i"):
        assert line_of(DWARF_SOURCE, needle) in emitted_lines, needle

    # Empty-if branches are deleted; trap line lookup still reports the next line.
    esrc = write_source(work, "empty_if.swt", EMPTY_IF_SOURCE)
    eexe = work / "empty-if"
    build(compiler, esrc, eexe, ["--release", "--strip", "--no-cache"])
    for arg, want in (("0", "1\n"), ("4", "5\n"), ("6", "7\n"), ("9", "10\n")):
        p = execute(eexe, arg)
        assert p.returncode == 0 and p.stdout == want, (arg, p.stdout, p.stderr)
    check_panic(eexe, ("5",), esrc, line_of(EMPTY_IF_SOURCE, "let y = 100 / (v - 5)"),
                "division by zero")

    # Incremental function cache replays relaxed helpers and exact trap lines.
    cdir = work / "cache"
    cdir.mkdir()
    csrc = cdir / "meta.swt"
    csrc.write_text(META_SOURCE)
    cache = cdir / "cache"
    cflags = ["--release", "--strip", "--incremental", "--cache-dir", cache]
    env = {"SWEAT_CACHE_TRACE": "1"}
    first, second = cdir / "first", cdir / "second"
    p1 = build(compiler, csrc, first, cflags, env=env)
    m1 = re.search(r"fn-cache: hits=(\d+) misses=(\d+) skipped=(\d+)", p1.stderr)
    assert m1 and int(m1.group(1)) == 0 and int(m1.group(2)) > 0, p1.stderr
    edited = META_SOURCE.replace("  o.flush()?\n}\n",
                                 "  o.write_int_line(4242)?\n  o.flush()?\n}\n")
    assert edited != META_SOURCE
    csrc.write_text(edited)
    p2 = build(compiler, csrc, second, cflags, env=env)
    m2 = re.search(r"fn-cache: hits=(\d+) misses=(\d+) skipped=(\d+)", p2.stderr)
    assert m2 and int(m2.group(1)) > 0, p2.stderr
    for case in normal_cases:
        a, b = execute(first, *case), execute(second, *case)
        assert a.returncode == 0 and b.returncode == 0, (case, a.stderr, b.stderr)
        assert b.stdout == a.stdout + "4242\n", (case, a.stdout, b.stdout)
        assert b.stderr == a.stderr
    for case, needle, fragment in trap_cases:
        a, b = execute(first, *case), execute(second, *case)
        assert a.returncode == 101 and b.returncode == 101, (case, a, b)
        norm = lambda s: re.sub(r"0x[0-9a-fA-F]+", "0xADDR", s)
        assert norm(a.stderr) == norm(b.stderr), (case, a.stderr, b.stderr)
        assert f"{csrc}:{line_of(META_SOURCE, needle)}" in b.stderr and fragment in b.stderr

    # Hardened frames and stack probes preserve relaxed control flow and traps.
    hard = work / "meta-hardened"
    build(compiler, src, hard, ["--release", "--strip", "--hardened", "--no-cache"])
    elf_loads(hard)
    assert "_SW_probe" in run([NM, hard]).stdout
    for case in normal_cases:
        a, b = execute(exes["release"], *case), execute(hard, *case)
        assert a.returncode == b.returncode == 0 and a.stdout == b.stdout, (
            case, a.stdout, b.stdout, b.stderr)
    for case, needle, fragment in trap_cases:
        a = check_panic(exes["release"], case, src, line_of(META_SOURCE, needle), fragment)
        b = check_panic(hard, case, src, line_of(META_SOURCE, needle), fragment)
        assert a.returncode == b.returncode


def test_stack_probes(compiler, work):
    # Each local is small. Together they are larger than a page. The outgoing
    # words in caller also cross the threshold, even with a sub-page frame.
    locals_ = "\n".join(f"  var b{i} = [0u8; 400]\n  b{i}[0] = to_u8(n + {i})" for i in range(12))
    terms = " + ".join(f"to_int(b{i}[0])" for i in range(12))
    params = ", ".join(f"p{i}: Int" for i in range(300))
    args = ", ".join(map(str, range(300)))
    src = write_source(work, "probes.swt", f"""module probes
use std.rt (to_int, to_u8)
@inline(never) fn locals_sum(n: Int) -> Int {{
{locals_}
  {terms}
}}
@inline(never) fn callee({params}) -> Int {{ p0 + p299 }}
@inline(never) fn caller(x: Int) -> Int {{
  var pad = [0u8; 2000]
  pad[0] = to_u8(x)
  callee({args}) + to_int(pad[0])
}}
@inline(never) fn ends(v: [U8; 8201]) -> Int {{ to_int(v[0]) + to_int(v[8200]) }}
@inline(never) fn direct(n: Int) -> Int {{
  var a = [0u8; 8201]
  a[0] = to_u8(n)
  a[8200] = to_u8(n + 1)
  ends(a) + n
}}
@inline(never) fn indirect(f: fn([U8; 8201]) -> Int, n: Int) -> Int {{
  var a = [0u8; 8201]
  a[0] = to_u8(n)
  a[8200] = to_u8(n + 1)
  f(a) + n
}}
fn main() fails [U8; 4128] {{
  if false {{ fail [0u8; 4128] }}
  assert locals_sum(1) == 78 && caller(5) == 304
  assert direct(3) == 10 && indirect(ends, 6) == 19
}}
""")
    exe = work / "probes"
    for opts in ([], ["--hardened"], ["--no-opt"]):
        build(compiler, src, exe, ["--release", "--strip", "--no-cache", *opts])
        p = execute(exe)
        assert (p.returncode, p.stderr) == (0, ""), (opts, p)
        for name, minimum in (("_start", 1), ("locals_sum", 1), ("caller", 1),
                              ("direct", 2), ("indirect", 2)):
            ops = x64_instructions(exe, name)
            calls = [i for i in ops if i[0] == "call" and "<_SW_probe>" in i]
            assert len(calls) >= minimum, (opts, name, calls, ops[:15])
            assert not any(i[0] == "sub" and i[1].endswith(",%rsp") and
                           int(i[1].split(",")[0][1:], 0) >= PAGE for i in ops), (opts, name)

    # Normal small arrays should not pull in a helper solely by their type.
    small = write_source(work, "small.swt", """module small
use std.rt (to_int, to_u8)
@inline(never) fn first(n: Int) -> Int {
  var a = [0u8; 600]
  a[0] = to_u8(n)
  to_int(a[0])
}
fn main() { assert first(19) == 19 }
""")
    for opts in ([], ["--hardened"]):
        build(compiler, small, exe, ["--release", "--strip", "--no-cache", *opts])
        assert execute(exe).returncode == 0
        assert ("_SW_probe" in run([NM, exe]).stdout) == bool(opts)
        assert not any("<_SW_probe>" in i for i in x64_instructions(exe, "first"))


def test_backtraces(compiler, work):
    flags = ["--release", "--strip", "--no-cache"]

    # A naked function bypasses the normal epilogue. Its cold edges must
    # still bind within its symbol, even if it is the last function emitted.
    for first in (True, False):
        boom = "@naked\nfn boom() {\n  assert false\n}\n"
        caller = "fn main() { boom() }\n"
        text = "module naked_trap\n" + (boom + caller if first else caller + boom)
        src = write_source(work, "naked_trap.swt", text)
        exe = work / "naked_trap"
        line = line_of(text, "assert false")
        for mode in (flags, ["--no-opt", "--no-cache"], ["-g", "--no-cache"],
                     [*flags, "--target", "aarch64-linux"]):
            build(compiler, src, exe, mode)
            arm = "aarch64-linux" in mode
            if arm and not os.path.exists(QEMU):
                continue
            p = execute(exe, qemu=arm)
            assert p.returncode == 101 and not p.stdout, p
            assert p.stderr.splitlines()[:2] == [
                f"panic: assertion failed at {src}:{line} in boom",
                f"  #0 boom ({src}:{line})",
            ], p

    # Nested inline parent chain (deduplicated inline descriptors).
    nsrc = write_source(work, "nested_inline.swt", NESTED_INLINE_SOURCE)
    nex = work / "nested_inline"
    build(compiler, nsrc, nex, flags)
    leaf = line_of(NESTED_INLINE_SOURCE, "assert x > 0")
    mid = line_of(NESTED_INLINE_SOURCE, "leaf_inline(x)")
    main = line_of(NESTED_INLINE_SOURCE, 'println("{mid_inline(0)}")')
    want = (f"panic: assertion failed at {nsrc}:{leaf} in leaf_inline\n"
            f"  #0 leaf_inline ({nsrc}:{leaf})\n"
            f"  #1 mid_inline ({nsrc}:{mid})\n"
            f"  #2 main ({nsrc}:{main})\n")
    p = execute(nex)
    assert p.returncode == 101 and p.stderr == want, p.stderr

    # Inline parent crossing from a later stdlib line to an earlier user line.
    isrc = write_source(work, "inline_panic.swt", INLINE_PARENT_SOURCE)
    iex = work / "inline_panic"
    build(compiler, isrc, iex, flags)
    p = execute(iex, "x")
    lines = p.stderr.splitlines()
    assert p.returncode == 101 and len(lines) == 3, p.stderr
    m = re.match(r"panic: ArgView\.byte_at out of bounds at <std>/env\.swt:(\d+) in byte_at$",
                 lines[0])
    assert m, lines[0]
    std_line = int(m.group(1))
    user_line = line_of(INLINE_PARENT_SOURCE, "let b = a.byte_at(100usize)")
    assert std_line > user_line, (std_line, user_line)
    assert lines[1] == f"  #0 byte_at (<std>/env.swt:{std_line})", lines[1]
    assert lines[2] == f"  #1 main ({isrc}:{user_line})", lines[2]

    # Large positive line delta round-trips.
    big_lines = ["module bigline", "use std.io (println)", "fn first() -> Int {", "  assert false"]
    while len(big_lines) < 19998:
        big_lines.append("")
    big_lines += ["  0", "}", "fn main() io -> Unit {", '  println("{first()}")', "}"]
    bsrc = write_source(work, "bigline.swt", "\n".join(big_lines) + "\n")
    bex = work / "bigline"
    build(compiler, bsrc, bex, flags)
    want = (f"panic: assertion failed at {bsrc}:4 in first\n"
            f"  #0 first ({bsrc}:4)\n"
            f"  #1 main ({bsrc}:20002)\n")
    p = execute(bex)
    assert p.returncode == 101 and p.stderr == want, p.stderr

    # capture_backtrace uses the same descriptors and prints the caller frame.
    csrc = write_source(work, "capture_test.swt", CAPTURE_SOURCE)
    cex = work / "capture_test"
    build(compiler, csrc, cex, flags)
    p = execute(cex)
    line = line_of(CAPTURE_SOURCE, "let s = capture_backtrace()")
    assert p.returncode == 0 and p.stdout == f"  #0 main ({csrc}:{line})\n\n", p.stdout

    # Long path and long function name offsets reconstruct via the string sentinel.
    deep = work
    for _ in range(4):
        deep = deep / ("x" * 60)
    deep.mkdir(parents=True)
    long_fn = "f" * 280
    lsrc = deep / "long_panic.swt"
    lsrc.write_text(
        "module long_panic\nuse std.io (println)\n"
        f"fn {long_fn}(x: Int) -> Int {{\n  assert x > 0\n  x\n}}\n"
        "fn main() io -> Unit {\n"
        f'  println("{{{long_fn}(0)}}")\n}}\n')
    assert len(str(lsrc)) > 255
    lex = work / "long_panic"
    build(compiler, lsrc, lex, flags)
    want = (f"panic: assertion failed at {lsrc}:4 in {long_fn}\n"
            f"  #0 {long_fn} ({lsrc}:4)\n"
            f"  #1 main ({lsrc}:8)\n")
    p = execute(lex)
    assert p.returncode == 101 and p.stderr == want, p.stderr[:500]


def test_cold_byte_failures(compiler, work):
    # Both fast and ordinary calls to the same method must work in one
    # image. A non-place receiver still needs its callable method entry.
    text = r'''module cold_bytes
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (to_int, to_usize)

const FOLDED: String = "joined" + " message\r\n"

@inline(never)
fn copied(a: ArgView) -> ArgView { a }

@inline(never)
fn read(a: ArgView, ref text: String, mode: Int, pos: Int) -> Int {
  if mode == 0 { return a[pos] }
  if mode == 1 { return to_int(a.byte_at(to_usize(pos))) }
  if mode == 2 { return to_int(text.byte_at(to_usize(pos))) }
  if mode == 3 { return copied(a)[pos] }
  if mode == 4 { panic("\r\n\r") }
  if mode == 5 { panic("mid\0line\r\n") }
  if mode == 6 { panic("SHORT_MESSAGE") }
  if mode == 7 { panic("LONG_MESSAGE") }
  if mode == 9 { panic("") }
  if mode == 10 { panic(FOLDED) }
  panic("bad " + String.from_int(pos) + "\r\n")
}

fn main() io {
  let a = arg_view(1usize) else { return }
  let b = arg_view(2usize) else { return }
  let c = arg_view(3usize) else { return }
  let value = read(a, "xy", b.parse_int().unwrap_or(-1), c.parse_int().unwrap_or(-1))
  println("{value}")
}
'''.replace("SHORT_MESSAGE", "s" * 255).replace("LONG_MESSAGE", "L" * 256)
    src = write_source(work, "cold_bytes.swt", text)
    flags = ["--strip", "--verify-codegen"]
    baseline = work / "scalar"
    build(compiler, src, baseline, [*flags, "--no-opt", "--no-cache"])
    clean = work / "release"
    build(compiler, src, clean, [*flags, "--release", "--no-cache"])
    names = {name for _, name in nm_symbols(clean)}
    for symbol in ("_SW_arg_index_oob", "_SW_arg_byte_oob", "_SW_str_byte_oob"):
        assert symbol in names, (symbol, names)
    # The signed wrapper may inline into read, but its nested byte_at on
    # the temporary still has to be callable on a successful read.
    assert any("3env7byte_at_" in name for name in names), names
    # --verify-codegen disables the function cache. Remove just the
    # whole-program hits so the second build actually replays functions.
    cache = work / "cache"
    for n in range(2):
        exe = work / f"cached-{n}"
        if n:
            for tier in ("raw", "obj"):
                shutil.rmtree(cache / tier, ignore_errors=True)
        result = build(compiler, src, exe, ["--strip", "--release", "--incremental", "--cache-dir", cache],
                       env={"SWEAT_CACHE_TRACE": "1"})
        if n:
            assert re.search(r"fn-cache: hits=[1-9]\d* misses=0 ", result.stderr), result.stderr
        assert exe.read_bytes() == clean.read_bytes(), n
    for mode in range(4):
        for pos in (0, 1, 2, -1, -(2**63), 2**63 - 1):
            a, b = (execute(exe, "ab", mode, pos) for exe in (baseline, clean))
            assert (a.returncode, a.stdout, a.stderr) == (b.returncode, b.stdout, b.stderr), (mode, pos, a, b)
            if pos in (0, 1):
                expected = ord(("xy" if mode == 2 else "ab")[pos])
                assert (b.returncode, b.stdout, b.stderr) == (0, f"{expected}\n", ""), b
            else:
                assert b.returncode == 101 and " in byte_at\n" in b.stderr, b
                frames = re.findall(r"^  #\d+ (\w+) ", b.stderr, re.M)
                want = ["byte_at", "index"] if mode in (0, 3) else ["byte_at"]
                assert frames == [*want, "read", "main"], b.stderr
    for mode, reason in enumerate(("explicit panic", "mid\0line", "s" * 255, "L" * 256,
                                   "bad 9", "explicit panic", "joined message"), 4):
        a, b = (execute(exe, "ab", mode, 9) for exe in (baseline, clean))
        assert a.returncode == b.returncode == 101 and not a.stdout and not b.stdout, (a, b)
        assert a.stderr == b.stderr and b.stderr.startswith(f"panic: {reason} at {src}:"), (a, b)


def test_checked_leaf_frames(compiler, work):
    if platform.machine() != "x86_64":
        return
    # arith has two overflow sites, a division check and a shift check.
    # verify reaches the same overflow entry from an inlined caller.
    source = r'''module leaf_frames
use std.env (arg_view, ArgView)
use std.io (println)

@inline(never)
fn arith(x: Int, y: Int) -> Int {
  let v = x / y
  let w = v + 1
  w << x
}
@inline(never)
fn ensure(x: Int) -> Int {
  requires x >= 0
  ensures result < 6
  x + 2
}
@inline(never)
fn verify(x: Int) -> Int {
  assert x != 0
  x * 2
}
@inline(never)
fn home(x: Int) -> Int {
  var xs = [15; 3]
  xs[0] = x
  xs[x] + 3
}
@inline(never)
fn text(v: ArgView, x: Int) -> Int { v[x] + 1 }
@inline(never)
fn tail_arg(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int) -> Int { a + g }
@inline(always)
fn wrapper(x: Int) -> Int { verify(x) + 1 }
@inline(never)
fn nested(m: Int, x: Int, y: Int, v: ArgView, depth: Int) -> Int {
  if depth != 0 { return nested(m, x, y, v, depth - 1) + 1 }
  match m {
    0 { arith(x, y) }
    1 { ensure(x) }
    2 { wrapper(x) }
    3 { home(x) }
    4 { text(v, x) }
    _ { tail_arg(x, 1, 2, 3, 4, 5, y) }
  }
}
fn main() io {
  let m = arg_view(1usize) else { return }
  let x = arg_view(2usize) else { return }
  let y = arg_view(3usize) else { return }
  let n = nested(m.parse_int().unwrap_or(0), x.parse_int().unwrap_or(0), y.parse_int().unwrap_or(0), x, 3)
  println("{n}")
}
'''
    src = write_source(work, "leaf_frames.swt", source)
    flags = ["--release", "--strip"]
    cold, warm = work / "cold", work / "warm"
    env = {"SWEAT_CACHE_TRACE": "1"}
    cached = [*flags, "--incremental", "--cache-dir", work / "cache"]
    build(compiler, src, cold, cached, env=env)
    src.write_text(source.replace('println("{n}")', 'println("{n + 1}")'))
    trace = build(compiler, src, warm, cached, env=env)
    assert re.search(r"fn-cache: hits=[1-9]", trace.stderr), trace.stderr
    clean = work / "clean"
    build(compiler, src, clean, [*flags, "--no-cache", "--verify-codegen"])
    assert warm.read_bytes() == clean.read_bytes(), trace.stderr
    prologue = [["push", "%rbp"], ["mov", "%rsp,%rbp"]]
    for name, count in (("arith", 4), ("verify", 2)):
        ops = x64_instructions(clean, name)
        assert not any(op[0] in ("push", "pop", "leave") for op in ops), ops
        assert sum(op[0] == "call" and "_SW_panic_bt" in " ".join(op) for op in ops) == count, ops
        # The stack budget includes the saved RBP, even on a delayed edge.
        for size, code in ((16, 0), (15, 1)):
            report = run([compiler, "stack-depth", src, "--release", "--allow-unbounded",
                          f"--budget={name}={size}", "--json"])
            assert report.returncode == code, report
    for name in ("home", "text", "tail_arg", "nested"):
        assert x64_instructions(clean, name)[:2] == prologue, name
    variants = [warm]
    for mode, options in (("unoptimized", ["--no-opt"]), ("dwarf", ["--release", "-g"]),
                          ("guard", [*flags, "--hardened"])):
        exe = work / mode
        build(compiler, src, exe, [*options, "--no-cache"])
        assert x64_instructions(exe, "arith")[:2] == prologue, mode
        variants.append(exe)
    limit = 2**63 - 1
    traps = [
        (0, 2, 0, "division by zero"), (0, -2**63, -1, "integer overflow"),
        (0, limit, 1, "integer overflow"), (0, 64, 2, "shift out of range"),
        (1, -1, 1, "precondition violated"), (1, 4, 1, "postcondition violated"),
        (2, 0, 1, "assertion failed"), (2, limit, 1, "integer overflow"),
        (3, -1, 1, "index out of bounds"), (4, 1, 1, "ArgView.byte_at out of bounds"),
        (5, limit, 1, "integer overflow"),
    ]
    for mode, x, y, reason in traps + [(i, 0 if i == 4 else 1, 1, "") for i in range(6)]:
        results = [execute(exe, mode, x, y) for exe in variants]
        assert len({(r.returncode, r.stdout, r.stderr) for r in results}) == 1, results
        p = results[0]
        if not reason:
            assert p.returncode == 0 and p.stdout.strip() and not p.stderr, p
            continue
        assert p.returncode == 101 and not p.stdout and p.stderr.startswith("panic: " + reason), p
        frames = re.findall(r"^  #\d+ (\w+) ", p.stderr, re.M)
        assert frames[-5:] == ["nested"] * 4 + ["main"], p.stderr
        if mode == 2:
            assert frames[:2] == ["verify", "wrapper"], p.stderr
    # Isolate the leaf as the only reusable function to prove that its
    # reason records survive a cache hit even with no other panic sites.
    src.write_text(source.split("@inline(never)\nfn ensure")[0] +
                   "fn main() { let _ = arith(4, 0) }\n")
    cache = [*flags, "--incremental", "--cache-dir", work / "leaf-cache"]
    build(compiler, src, cold, cache, env=env)
    src.write_text(src.read_text().replace("arith(4, 0)", "arith(5, 0)"))
    trace = build(compiler, src, warm, cache, env=env)
    assert re.search(r"fn-cache: hits=1 ", trace.stderr), trace.stderr
    build(compiler, src, clean, [*flags, "--no-cache"])
    assert warm.read_bytes() == clean.read_bytes()
    check_panic(warm, (), src, line_of(source, "let v = x / y"), "division by zero")


def test_cached_failure_targets(compiler, work):
    # A StringView check calls the real method on failure. Promoting that
    # edge on a hit used to swap index and the writer's decimal fallback.
    text = r'''module cached_failures
use std.core (StringView)
use std.env (arg_view, ArgView)
use std.io (StackBufWriter)
use std.rt (to_int, to_usize)

@inline(never)
fn read_view(ref v: StringView, i: Int) -> Int { v.index(i) }
@inline(never)
fn read_arg(v: ArgView, i: Int) -> Int { v[i] }
@inline(never)
fn read_byte(v: ArgView, i: USize) -> U8 { v.byte_at(i) }
@inline(never)
fn read_string(ref v: String, i: USize) -> U8 { v.byte_at(i) }
@inline(never)
fn fail_if_negative(i: Int) -> Int {
  if i < 0 { panic("negative index\r\n") }
  i
}

fn main() io fails IoError -> Unit {
  let mode = arg_view(1usize) else { return }
  let input = arg_view(2usize) else { return }
  let i = input.parse_int().unwrap_or(0)
  let text = "hello"
  let v = text.view(0usize, 5usize)
  let n = match mode.parse_int().unwrap_or(0) {
    0 { read_view(v, i) }
    1 { read_arg(input, i) }
    2 { to_int(read_byte(input, to_usize(i))) }
    3 { to_int(read_string(text, to_usize(i))) }
    _ { fail_if_negative(i) }
  }
  var out = StackBufWriter.new(1)
  out.write_int_line(n)?
  out.flush()?
}
'''
    src = work / "cached_failures.swt"
    cache = work / "cache"
    flags = ["--release", "--strip", "--forbid-unsafe"]
    clean, cached = work / "clean", work / "cached"
    # Change only the caller, including an ordinary use of the same method.
    # An earlier hot use must not change the kind saved for read_view.
    for i, arm in enumerate(("text.view(0usize, 5usize).index(i)", "read_view(v, i)", "read_view(v, i)")):
        src.write_text(text.replace("0 { read_view(v, i) }", f"0 {{ {arm} }}")
                       .replace("1 { read_arg", "5 { read_view(v, i) }\n    1 { read_arg"))
        if i == 2:
            for tier in ("raw", "obj"):
                shutil.rmtree(cache / tier, ignore_errors=True)
        proc = build(compiler, src, cached, [*flags, "--incremental", "--cache-dir", cache],
                     env={"SWEAT_CACHE_TRACE": "1"})
        if i:
            assert re.search(r"fn-cache: hits=[1-9]", proc.stderr), proc.stderr
        build(compiler, src, clean, [*flags, "--no-cache"])
        assert cached.read_bytes() == clean.read_bytes(), (i, proc.stderr)
        for mode in range(6):
            for pos in (0, -1, 5):
                a, b = (execute(exe, mode, pos) for exe in (cached, clean))
                assert (a.returncode, a.stdout, a.stderr) == (b.returncode, b.stdout, b.stderr), (i, a, b)
                assert a.returncode == (101 if pos < 0 or (mode != 4 and pos == 5) else 0), a


def test_deferred_reachability(compiler, work):
    # Each drop discovers another callee which in turn registers a different
    # vtable and drop helper. Put declarations in reverse order to revisit
    # earlier layout positions; cross two growth boundaries of DeferredLabels.
    count = 19
    source = """module late
use std.io (println)
var visited: Int = 0
var dropped: Int = 0
trait Read { fn value(ref self) -> Int }
@inline(never)
fn visit(x: dyn Read) { visited += x.value() }
"""
    for i in reversed(range(count)):
        next_call = f"    step{i + 1}()\n" if i + 1 < count else ""
        cold = "@cold\n" if i in (2, 12) else ""
        source += f"""struct Item{i} {{ n: Int }}
impl Read for Item{i} {{ fn value(ref self) -> Int {{ self.n + {i} }} }}
impl Drop for Item{i} {{
  fn drop(inout self) {{
    dropped += self.n
{next_call}  }}
}}
{cold}@inline(never)
fn step{i}() {{
  let item = Item{i}(n: {i + 1})
  let reader: dyn Read = ref item
  visit(reader)
}}
"""
    source += """fn main() io {
  step0()
  step0()
  println("{visited} {dropped}")
}
"""
    src = write_source(work, "deferred.swt", source)
    for arch in ("x86_64", "aarch64"):
        native = platform.machine() in (("aarch64", "arm64") if arch == "aarch64" else ("x86_64", "amd64"))
        runner = shutil.which(f"qemu-{arch}-static") or shutil.which(f"qemu-{arch}")
        for mode in (["--no-opt"], ["--release", "--strip"], ["--release", "-g"]):
            exe = work / f"deferred-{arch}"
            build(compiler, src, exe, ["--target", arch + "-linux", "--no-cache", *mode])
            if native or runner:
                p = run([exe] if native else [runner, exe])
                assert (p.returncode, p.stdout, p.stderr) == (
                    0, f"{2 * count**2} {count * (count + 1)}\n", ""
                ), (arch, mode, p)


def test_reachability_and_ordering(compiler, work):
    lsrc = write_source(work, "layout.swt", LAYOUT_SOURCE)
    targets = [("x86_64-linux", False)]
    if platform.machine() == "x86_64" and os.path.exists(QEMU):
        targets.append(("aarch64-linux", True))
    for target, qemu in targets:
        exe = work / f"layout-{target}"
        build(compiler, lsrc, exe, ["--release", "--strip", "--no-cache",
                                    "--target", target])
        p = execute(exe, DATA, "0", qemu=qemu)
        assert p.returncode == 0 and p.stdout == "3851\n", (target, p.stdout, p.stderr)
        p = execute(exe, DATA, "2", qemu=qemu)
        assert p.returncode == 0 and p.stdout == "7701\n", (target, p.stdout, p.stderr)
        rows = nm_symbols(exe)
        main = symbol_addr(rows, "native_order4main")
        branch_a = symbol_addr(rows, "branch_a")
        branch_b = symbol_addr(rows, "branch_b")
        leaf = symbol_addr(rows, "leaf")
        cold = symbol_addr(rows, "cold_path")
        assert main < branch_a < branch_b < leaf < cold, (
            target, hex(main), hex(branch_a), hex(branch_b), hex(leaf), hex(cold))
        assert not any("dead_fn" in name for _, name in rows), (target, "dead_fn kept")

    if platform.machine() != "x86_64":
        return
    gsrc = write_source(work, "guided.swt", GUIDED_SOURCE)
    base = work / "guided-base"
    build(compiler, gsrc, base, ["--release", "--strip", "--no-cache"])
    b0, b3 = execute(base, DATA, "0"), execute(base, DATA, "3")
    assert b0.returncode == 0 and b3.returncode == 0, (b0.stderr, b3.stderr)
    pgo, prof = work / "guided.pgo", work / "guided.json"
    p = run([compiler, "profile", gsrc, "--save-pgo", pgo, "-o", prof,
             "--", DATA, "0"])
    assert p.returncode == 0, (p.stdout, p.stderr)
    guided = work / "guided-pgo"
    build(compiler, gsrc, guided, ["--release", "--strip", "--no-cache", "--pgo", pgo])
    g0, g3 = execute(guided, DATA, "0"), execute(guided, DATA, "3")
    assert g0.returncode == 0 and g3.returncode == 0, (g0.stderr, g3.stderr)
    assert g0.stdout == b0.stdout and g3.stdout == b3.stdout
    rows = nm_symbols(guided)
    hot = symbol_addr(rows, "hot_fn")
    warm = symbol_addr(rows, "warm_fn")
    unobserved = symbol_addr(rows, "unobserved_fn")
    cold = symbol_addr(rows, "cold_fn")
    assert hot < warm < unobserved < cold, (
        "guided order", hex(hot), hex(warm), hex(unobserved), hex(cold))


def test_compact_single_load_layout(compiler, work):
    if platform.machine() != "x86_64":
        return
    # Compact zero-BSS binaries whose headers + .text fit in <= 2 pages and
    # .rodata <= 1 page fold .rodata into a single RX PT_LOAD (+ NX PT_GNU_STACK)
    # and apply global loop-alignment reordering across the dispatch wave.
    count = 24
    functions = [
        '@inline(never)\nfn work0(n: Int) -> Int { n * 7 + 3 }'
    ]
    for i in range(1, count):
        more = "".join(f"  v += n * {j + 2}\n" for j in range(i * 5 % 7))
        functions.append(f'''@inline(never)
fn work{i}(n: Int) -> Int {{
  var v = n + {i + 1}
  if n == -1 {{ assert n > 0 }}
{more}  for j in 0..n {{ v += j * {i + 2} }}
  v
}}''')
    arms = "\n".join(f"    {i} {{ work{i}(n) }}" for i in range(count))
    program = """module compact_single
use std.env (arg_view)
use std.io (StackBufWriter)
""" + "\n".join(functions) + """
@inline(never)
fn route(k: Int, n: Int) -> Int {
  match k {
""" + arms + """
    _ { -100 }
  }
}
fn main() io fails IoError -> Unit {
  let key = arg_view(1usize) else { return }
  let arg = arg_view(2usize) else { return }
  let k = key.parse_int().unwrap_or(0)
  let n = arg.parse_int().unwrap_or(0)
  let value = route(k, n)
  var output = StackBufWriter.new(1)
  output.write_int_line(value)?
  output.flush()?
}
"""
    src, clean, noopt = work / "compact.swt", work / "clean", work / "noopt"
    flags = ["--release", "--strip"]
    cache = ["--incremental", "--cache-dir", work / "cache"]
    for edit, text in enumerate((program, program.replace("_ { -100 }", "_ { -100 + n * 5 }"))):
        src.write_text(text)
        exe = work / f"compact-{edit}"
        proc = build(compiler, src, exe, flags + cache, env={"SWEAT_CACHE_TRACE": "1"})
        if edit:
            hits = re.search(r"fn-cache: hits=(\d+) misses=[1-9]", proc.stderr)
            assert hits and int(hits[1]) >= count, proc.stderr
        build(compiler, src, clean, flags + ["--no-cache", "--verify-codegen"])
        assert exe.read_bytes() == clean.read_bytes(), proc.stderr
        build(compiler, src, noopt, ["--no-opt", "--no-cache"])
        _, _, loads, _ = elf_loads(exe)
        assert len(loads) == 1 and loads[0][1] == (PF_R | PF_X), loads
        _, _, headers, _ = parse_elf64(exe)
        assert len(headers) == 2, headers
        works = {int(m[1]): row for name, row in elf_functions(exe).items()
                 if (m := re.search(r"work(\d+)_", name))}
        assert set(works) == set(range(count)), works
        assert works[0][1] < PAGE, works[0]
        addresses = [addr for _, addr, _ in works.values()]
        assert addresses != sorted(addresses), addresses
        p = execute(exe, count, 5)
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{-100 + 25 * edit}\n", ""), p
        main_line = line_of(text, "let value = route")
        for i in (0, 1, 7, 15, count - 1):
            a, b = execute(exe, i, 5), execute(noopt, i, 5)
            assert (a.returncode, a.stdout, a.stderr) == (0, b.stdout, ""), (i, a, b)
            if i == 0:
                continue
            route_line = line_of(text, f"    {i} {{ work{i}(n) }}")
            assert_line = line_of(text, f"fn work{i}(") + 2
            p = execute(exe, i, -1)
            want = (f"panic: assertion failed at {src}:{assert_line} in work{i}\n"
                    f"  #0 work{i} ({src}:{assert_line})\n"
                    f"  #1 route ({src}:{route_line})\n"
                    f"  #2 main ({src}:{main_line})\n")
            assert (p.returncode, p.stdout, p.stderr) == (101, "", want), (i, p, want)


def test_compact_multi_island_folded_rodata(compiler, work):
    if platform.machine() != "x86_64":
        return
    # Compact 3..4-page zero-BSS dispatch binaries partition hot leaves into
    # 4 KiB RX PT_LOAD islands separated by 1-page virtual guard gaps, fold
    # .rodata into the final RX PT_LOAD (zero separate PF_R VMA), strip dead
    # pre-link pads, pack max-cardinality small bodies onto Page 0, and apply
    # per-island MRV loop alignment.
    count = 64
    functions = [
        '@inline(never)\nfn leaf0(n: Int) -> Int { n * 5 + 1 }'
    ]
    for i in range(1, count):
        extra = "".join(f"  v = (v * {j + 3} + n) ^ {i + j + 1}\n" for j in range(1 + (i * 5) % 8))
        functions.append(f'''@inline(never)
fn leaf{i}(n: Int) -> Int {{
  var v = n + {i + 1}
  if n == -1 {{ assert n > 0 }}
{extra}  for j in 0..n {{ v += j * {(i % 7) + 2} }}
  v
}}''')
    arms = "\n".join(f"    {i} {{ leaf{i}(n) }}" for i in range(count))
    program = """module compact_islands
use std.env (arg_view)
use std.io (StackBufWriter)
""" + "\n".join(functions) + """
@inline(never)
fn route(k: Int, n: Int) -> Int {
  match k {
""" + arms + """
    _ { -200 }
  }
}
fn main() io fails IoError -> Unit {
  let key = arg_view(1usize) else { return }
  let arg = arg_view(2usize) else { return }
  let k = key.parse_int().unwrap_or(0)
  let n = arg.parse_int().unwrap_or(0)
  let value = route(k, n)
  var output = StackBufWriter.new(1)
  output.write_int_line(value)?
  output.flush()?
}
"""
    src, clean, noopt = work / "islands.swt", work / "clean", work / "noopt"
    flags = ["--release", "--strip"]
    cache = ["--incremental", "--cache-dir", work / "cache"]
    for edit, text in enumerate((program, program.replace("_ { -200 }", "_ { -200 + n * 3 }"))):
        src.write_text(text)
        exe = work / f"islands-{edit}"
        proc = build(compiler, src, exe, flags + cache, env={"SWEAT_CACHE_TRACE": "1"})
        if edit:
            hits = re.search(r"fn-cache: hits=(\d+) misses=[1-9]", proc.stderr)
            assert hits and int(hits[1]) >= count, proc.stderr
        build(compiler, src, clean, flags + ["--no-cache", "--verify-codegen"])
        assert exe.read_bytes() == clean.read_bytes(), proc.stderr
        build(compiler, src, noopt, ["--no-opt", "--no-cache"])
        _, _, loads, _ = elf_loads(exe)
        rx = [h for h in loads if h[1] == (PF_R | PF_X)]
        ro = [h for h in loads if h[1] == PF_R]
        assert 3 <= len(rx) <= 4 and len(ro) == 0 and len(loads) == len(rx), loads
        assert rx[0][4] <= PAGE, rx[0]
        # Verify 1-page virtual guard gaps between every adjacent RX island.
        for prev, nxt in zip(rx, rx[1:]):
            prev_end = (prev[3] + prev[5] + PAGE - 1) & -PAGE
            assert nxt[3] >= prev_end + PAGE, (prev, nxt)
        # .rodata must reside inside the final RX PT_LOAD.
        sections = elf_sections(exe)
        _, _, ro_va, ro_off, ro_sz, _, _ = sections[".rodata"]
        last = rx[-1]
        assert last[3] <= ro_va and ro_va + ro_sz <= last[3] + last[4], (sections[".rodata"], last)
        assert ro_off - last[2] == ro_va - last[3], (sections[".rodata"], last)
        leaves = {int(m[1]): row for name, row in elf_functions(exe).items()
                  if (m := re.search(r"leaf(\d+)_", name))}
        assert set(leaves) == set(range(count)), leaves
        assert leaves[0][1] < PAGE, leaves[0]
        by_seg = {}
        for i, (_, addr, size) in leaves.items():
            seg = next(s for s, h in enumerate(rx) if h[3] <= addr and addr + size <= h[3] + h[4])
            by_seg.setdefault(seg, []).append(i)
        assert len(by_seg) == len(rx) and len(by_seg[0]) >= 10, {k: len(v) for k, v in by_seg.items()}
        p = execute(exe, count, 5)
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{-200 + 15 * edit}\n", ""), p
        main_line = line_of(text, "let value = route")
        # Exercise normal execution and relocated SWLN panics on every RX island.
        for seg, members in sorted(by_seg.items()):
            for i in (members[0], members[-1]):
                a, b = execute(exe, i, 5), execute(noopt, i, 5)
                assert (a.returncode, a.stdout, a.stderr) == (0, b.stdout, ""), (seg, i, a, b)
                if i == 0:
                    continue
                route_line = line_of(text, f"    {i} {{ leaf{i}(n) }}")
                assert_line = line_of(text, f"fn leaf{i}(") + 2
                p = execute(exe, i, -1)
                want = (f"panic: assertion failed at {src}:{assert_line} in leaf{i}\n"
                        f"  #0 leaf{i} ({src}:{assert_line})\n"
                        f"  #1 route ({src}:{route_line})\n"
                        f"  #2 main ({src}:{main_line})\n")
                assert (p.returncode, p.stdout, p.stderr) == (101, "", want), (seg, i, p, want)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = parser.parse_args()
    compiler = str(Path(args.compiler).resolve())
    if not os.path.exists(compiler):
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 2
    tests = [
        ("elf_adaptive_layout", test_elf_adaptive_layout),
        ("section_validation", test_section_validation),
        ("section_symbols", test_section_symbols),
        ("section_backtraces", test_section_backtraces),
        ("loop_placement", test_loop_placement),
        ("island_placement", test_island_placement),
        ("compact_single_load_layout", test_compact_single_load_layout),
        ("compact_multi_island_folded_rodata", test_compact_multi_island_folded_rodata),
        ("branch_relaxation_boundaries", test_branch_relaxation_boundaries),
        ("jump_table_object", test_jump_table_object),
        ("dense_dispatch", test_dense_dispatch),
        ("tail_table_layout", test_tail_table_layout),
        ("relaxation_metadata_cache_hardened", test_relaxation_metadata_cache_hardened),
        ("stack_probes", test_stack_probes),
        ("backtraces", test_backtraces),
        ("cold_byte_failures", test_cold_byte_failures),
        ("checked_leaf_frames", test_checked_leaf_frames),
        ("cached_failure_targets", test_cached_failure_targets),
        ("deferred_reachability", test_deferred_reachability),
        ("reachability_and_ordering", test_reachability_and_ordering),
    ]
    failed = 0
    with tempfile.TemporaryDirectory(prefix="sweat-native-layout-") as td:
        root = Path(td)
        for name, fn in tests:
            work = root / name
            work.mkdir()
            try:
                fn(compiler, work)
                print(f"  [PASS] {name}")
            except Exception as exc:
                failed += 1
                print(f"  [FAIL] {name}: {exc}")
    print(f"\nSUMMARY: {len(tests) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
