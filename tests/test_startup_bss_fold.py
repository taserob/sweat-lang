#!/usr/bin/env python3
"""Regression tests for startup BSS folding and first-page slab layout.

Covers both native x86-64 and AArch64 static PIE output:
  - zero module globals: allocator's first slab stays in BSS page 0 (no mmap)
  - private pure NOBITS globals: folded after page 0, no overlap with the
    first slab, fixups/symbols remapped, no startup mmap, and intact across
    allocator refill
  - public/exported globals and @section globals: not folded, keep their
    external/custom placement and runtime behavior
  - page-aligned private globals still fold at the 4096-byte boundary
  - zero-libc ELF invariants and hello size pins (840 B / 792 B)

Usage:
  python3 tests/test_startup_bss_fold.py --compiler ./build/sweat-stage2
"""
import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import EM_AARCH64, EM_X86_64, assert_zero_libc_pie, parse_elf64

ROOT = Path(__file__).resolve().parents[1]
NM = shutil.which("nm") or "/usr/bin/nm"
STRACE = shutil.which("strace")
QEMU_A64 = (
    shutil.which("qemu-aarch64-static")
    or shutil.which("qemu-aarch64")
    or "/usr/bin/qemu-aarch64"
)
SHT_NOBITS = 8
FIRST_PAGE_END = 4096
GLOBAL_BYTES = 64 * 8
EXPECTED_VALUES = "1234605616436508552 16045690984503111693"


def run(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def build(compiler, src, out, target, extra=()):
    cmd = [
        str(compiler),
        "build",
        str(src),
        "--release",
        "--no-cache",
        "--target",
        target,
        "-o",
        str(out),
        *extra,
    ]
    p = run(cmd)
    assert p.returncode == 0, f"build failed ({target}, {src}):\n{p.stdout}\n{p.stderr}"
    return out


def elf_sections(path):
    data = Path(path).read_bytes()
    e_shoff, = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    assert e_shentsize >= 64 and e_shnum > 0 and e_shstrndx < e_shnum, path
    shstr = e_shoff + e_shstrndx * e_shentsize
    shstr_off, shstr_size = struct.unpack_from("<QQ", data, shstr + 24)
    names = data[shstr_off : shstr_off + shstr_size]
    sections = {}
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, _, _, sh_align, _ = struct.unpack_from(
            "<IIQQQQIIQQ", data, base
        )
        end = names.find(b"\0", name_off)
        name = names[name_off:end].decode("ascii", "replace")
        sections[name] = {
            "type": sh_type,
            "flags": sh_flags,
            "addr": sh_addr,
            "offset": sh_offset,
            "size": sh_size,
            "align": sh_align,
        }
    return sections


def nm_symbols(path):
    p = run([NM, "-n", str(path)])
    assert p.returncode == 0, f"nm failed on {path}:\n{p.stderr}"
    rows = []
    for line in p.stdout.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3:
            rows.append({"addr": int(parts[0], 16), "type": parts[1], "name": parts[2]})
    return rows


def table_symbol(path):
    matches = [s for s in nm_symbols(path) if "table" in s["name"]]
    assert len(matches) == 1, f"{path}: expected one table symbol, got {matches}"
    return matches[0]


def mmap_count(arch, exe, args=()):
    """Count guest/native mmap syscalls, or return None if no tracer is available."""
    if arch == "x86_64-linux":
        if not STRACE:
            return None
        p = run([STRACE, "-e", "trace=mmap", str(exe), *args])
        assert p.returncode == 0, f"strace run failed for {exe}: {p.stderr}"
        trace = p.stderr
    else:
        if not os.path.exists(QEMU_A64):
            return None
        p = run([QEMU_A64, "-strace", str(exe), *args])
        assert p.returncode == 0, f"qemu -strace failed for {exe}: {p.stderr}"
        trace = p.stderr
    return sum(1 for line in trace.splitlines() if "mmap(" in line)


def write_project(root, name, body):
    pkg = root / name
    src = pkg / "src"
    src.mkdir(parents=True)
    (pkg / "sweat.json").write_text(
        f'{{"name":"{name}","version":"0.1.0","src":"src",'
        '"lints":{"unsafe":"forbid","unused_must_use":"deny"}}\n'
    )
    (src / "main.swt").write_text(body)
    return pkg


def globals_source(decl, stress=False):
    if stress:
        stress_block = """  var extra = 0
  if arg_count() > 1usize {
    var k1 = zeroed_bytes(1500)
    var k2 = zeroed_bytes(1500)
    var k3 = zeroed_bytes(1500)
    k1[0] = 11u8
    k2[0] = 22u8
    k3[0] = 33u8
    extra = to_int(k1[0]) + to_int(k2[0]) + to_int(k3[0])
  }
"""
        extra_field = " {extra}"
        expected = f"{EXPECTED_VALUES} 0 128 9 0\n"
        stress_expected = f"{EXPECTED_VALUES} 0 128 9 66\n"
    else:
        stress_block = "  let extra = 0\n"
        extra_field = ""
        expected = f"{EXPECTED_VALUES} 0 128 9\n"
        stress_expected = None
    source = f"""use std.env (arg_count)
use std.io (println)
use std.rt (to_int, zeroed_bytes)

{decl}

fn main() io {{
  table[0] = 0x1122334455667788u64
  table[63] = 0xdeadbeefcafef00du64
  var b = zeroed_bytes(128)
  b[7] = 9u8
{stress_block}  println("{{table[0]}} {{table[63]}} {{b[0]}} {{b.len()}} {{b[7]}}{extra_field}")
}}
"""
    return source, expected, stress_expected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.exists(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-startup-bss-") as td:
        work = Path(td)
        # Focused programs for each BSS/global condition.
        zero_pkg = write_project(
            work,
            "zero_globals",
            """use std.io (println)
use std.rt (zeroed_bytes)

fn main() io {
  var b = zeroed_bytes(128)
  b[7] = 9u8
  println("{b[0]} {b.len()} {b[7]}")
}
""",
        )
        private_src, private_expected, private_stress_expected = globals_source(
            "var table: [U64; 64]", stress=True
        )
        private_pkg = write_project(work, "private_globals", private_src)
        public_src, public_expected, _ = globals_source("pub var table: [U64; 64]")
        public_pkg = write_project(work, "public_globals", public_src)
        section_src, section_expected, _ = globals_source('@section(".bss")\nvar table: [U64; 64]')
        section_pkg = write_project(work, "section_globals", section_src)
        aligned_src, aligned_expected, _ = globals_source("@align(4096)\nvar table: [U64; 64]")
        aligned_pkg = write_project(work, "aligned_globals", aligned_src)

        cases = [
            ("zero_globals", zero_pkg, "zero"),
            ("private_globals", private_pkg, "private"),
            ("public_globals", public_pkg, "public"),
            ("section_globals", section_pkg, "section"),
            ("aligned_globals", aligned_pkg, "aligned"),
        ]
        arches = [
            ("x86_64-linux", EM_X86_64, []),
            ("aarch64-linux", EM_AARCH64, [QEMU_A64] if os.path.exists(QEMU_A64) else []),
        ]

        for target, machine, runner in arches:
            for name, pkg, kind in cases:
                exe = work / f"{name}-{target}"
                build(compiler, pkg, exe, target)
                ok, err = assert_zero_libc_pie(exe, machine)
                assert ok, f"{exe}: {err}"

                sections = elf_sections(exe)
                bss = sections.get(".bss")
                assert bss is not None, f"{exe}: missing .bss"
                assert bss["type"] == SHT_NOBITS, f"{exe}: .bss is not NOBITS"
                sym = table_symbol(exe) if kind != "zero" else None

                if kind == "zero":
                    # No module globals: first slab owns page 0.
                    assert bss["size"] == FIRST_PAGE_END, (
                        f"{exe}: zero-global BSS size {bss['size']:#x}, want {FIRST_PAGE_END:#x}"
                    )
                elif kind in ("private", "aligned"):
                    assert sym["type"] == "b", f"{exe}: private global symbol not local: {sym}"
                    assert sym["name"] != "table", f"{exe}: private global was exported: {sym}"
                    off = sym["addr"] - bss["addr"]
                    assert off >= FIRST_PAGE_END, (
                        f"{exe}: folded private global at offset {off:#x}, want >= {FIRST_PAGE_END:#x}"
                    )
                    assert off + GLOBAL_BYTES <= bss["size"], (
                        f"{exe}: private global [{off:#x}, {off + GLOBAL_BYTES:#x}) "
                        f"outside BSS size {bss['size']:#x}"
                    )
                    assert bss["size"] >= FIRST_PAGE_END + GLOBAL_BYTES, (
                        f"{exe}: BSS size {bss['size']:#x} too small for folded globals"
                    )
                    if kind == "aligned":
                        assert off % FIRST_PAGE_END == 0, (
                            f"{exe}: 4096-aligned global offset {off:#x} is not page-aligned"
                        )
                else:
                    # Public/exported and @section globals must stay on the
                    # general writer path, not folded past page 0.
                    off = sym["addr"] - bss["addr"]
                    assert off < FIRST_PAGE_END, (
                        f"{exe}: non-private global was folded at offset {off:#x}"
                    )
                    if kind == "public":
                        assert sym["type"] == "B" and sym["name"] == "table", (
                            f"{exe}: public global lost external linkage: {sym}"
                        )
                    else:
                        assert sym["name"] != "table", (
                            f"{exe}: @section global unexpectedly exported: {sym}"
                        )

                # Runtime parity and static-data integrity.
                expected = (
                    "0 128 9\n"
                    if kind == "zero"
                    else {
                        "private_globals": private_expected,
                        "public_globals": public_expected,
                        "section_globals": section_expected,
                        "aligned_globals": aligned_expected,
                    }[name]
                )
                p = run([*runner, str(exe)])
                assert p.returncode == 0 and p.stdout == expected and p.stderr == "", (
                    f"{exe}: unexpected run result rc={p.returncode} out={p.stdout!r} err={p.stderr!r}"
                )

                # Startup syscall checks: folded/zero programs must not mmap
                # for their first heap allocation; public/@section fall back.
                count = mmap_count(target, exe)
                if count is not None:
                    if kind in ("zero", "private", "aligned"):
                        assert count == 0, f"{exe}: startup unexpectedly issued {count} mmap calls"
                    else:
                        assert count >= 1, f"{exe}: expected allocator fallback mmap, got {count}"

                if name == "private_globals":
                    # Force the page-0 slab to refill and verify folded globals
                    # are still intact after allocator growth.
                    p_stress = run([*runner, str(exe), "stress"])
                    assert p_stress.returncode == 0 and p_stress.stdout == private_stress_expected and p_stress.stderr == "", (
                        f"{exe}: stress run rc={p_stress.returncode} out={p_stress.stdout!r} "
                        f"err={p_stress.stderr!r}"
                    )
                    stress_count = mmap_count(target, exe, ("stress",))
                    if stress_count is not None:
                        assert stress_count >= 1, (
                            f"{exe}: stress allocations did not trigger slab refill mmap"
                        )

            # Keep the exact hello size pins and zero-libc invariants on both arches.
            hello_out = work / f"hello-{target}"
            build(compiler, ROOT / "examples" / "hello", hello_out, target, ("--strip",))
            want_size = 840 if target == "x86_64-linux" else 792
            assert hello_out.stat().st_size == want_size, (
                f"{hello_out}: size {hello_out.stat().st_size}, want {want_size}"
            )
            ok, err = assert_zero_libc_pie(hello_out, machine)
            assert ok, f"{hello_out}: {err}"

    print("Startup BSS fold tests passed (x86-64 + AArch64: zero/private/public/section/aligned globals, syscalls, hello sizes)")


if __name__ == "__main__":
    main()
