#!/usr/bin/env python3
"""Build sweatc-playground.wasm directly from Sweat's real compiler modules.

Stages a gitignored directory (tools/playground/.stage/) containing:
  - symlinks to the unmodified real compiler modules under compiler/src/
  - symlinks to tools/playground/src/{main,sys,ws_ai}.swt
  - a minimally patched mem.swt with only the 12 unused host-OS syscall/envp
    lines (temp-file, getenv, output-staging helpers) stubbed for wasm32.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
COMPILER_SRC = REPO_ROOT / "compiler" / "src"
STAGE_DIR = HERE / ".stage"

# Unmodified real compiler modules (zero copies committed, symlinked at build time).
COMPILER_MODULES = (
    "a64",
    "ast",
    "baremetal",
    "codegen_wasm",
    "diag",
    "dwarf",
    "effects_meta",
    "elf",
    "elf_obj",
    "host",
    "lang_ext",
    "lexer",
    "opt",
    "parser",
    "realtime",
    "sema",
    "sys_eff",
    "type_ext",
    "types",
    "version",
    "wasm",
    "x64",
    # Pure embedded stdlib string modules (unreachable functions are DCE'd).
    "stdlib_src",
    "stdlib_text",
    "stdlib_extra",
    "stdlib_collections",
    "stdlib_strings",
    "stdlib_crypto2",
    "stdlib_linux",
    "stdlib_pqc_sig",
    "stdlib_rt_sched",
    "stdlib_server",
    "stdlib_tls",
)

SHIM_MODULES = ("main", "sys", "ws_ai")

# Exact replacements for the 12 wasm32-unsupported syscall/envp lines in compiler/src/mem.swt.
MEM_PATCHES = (
    (
        "    let r = syscall(SYS_GETRANDOM, ptr_add(bytes, got), 16usize - got, 0)",
        "    let r = -1",
    ),
    (
        "    let ep = envp(i)",
        "    let ep = null_ptr()",
    ),
    (
        "    let fd = syscall(SYS_OPENAT, AT_FDCWD, p.ptr, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 384)",
        "    let fd = -1",
    ),
    (
        "      let _ = syscall(SYS_CLOSE, fd)",
        "      close_fd(fd)",
    ),
    (
        "    let r = syscall(SYS_MKDIRAT, AT_FDCWD, p.ptr, 448)",
        "    let r = -1",
    ),
    (
        "  let fd = syscall(SYS_OPENAT, AT_FDCWD, dir.ptr, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0)",
        "  let fd = -1",
    ),
    (
        "  let uid = to_u32(syscall(SYS_GETEUID))",
        "  let uid = 0u32",
    ),
    (
        "  let ours = (syscall(SYS_FSTAT, fd, st) == 0 && load_u32(st, STAT_UID_OFFSET) == uid &&",
        "  let ours = (false && load_u32(st, STAT_UID_OFFSET) == uid &&",
    ),
    (
        "  bbuf_u64_dec(inout a, inout address, to_u64(syscall(SYS_GETPID)))",
        "  bbuf_u64_dec(inout a, inout address, 0u64)",
    ),
    (
        "  let image = syscall(SYS_OPENAT, fd, name.ptr, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 420)",
        "  let image = -1",
    ),
    (
        "  let _ = syscall(SYS_UNLINKAT, stage.dir_fd, name.ptr, 0)",
        "  let _ = unlink_at(name.ptr, 0)",
    ),
    (
        "  let name = str_lit(\"artifact\")\n  let ready = (stat == -2 || regular) && syscall(SYS_RENAMEAT, stage.dir_fd, name.ptr, AT_FDCWD, target.ptr) == 0",
        "  let _name = str_lit(\"artifact\")\n  let ready = (stat == -2 || regular) && false",
    ),
)


def find_compiler(explicit: str | None) -> str:
    candidates = []
    if explicit:
        candidates.append(explicit)
    env_c = os.environ.get("SWEAT")
    if env_c:
        candidates.append(env_c)
    candidates.extend([
        str(REPO_ROOT / "build" / "sweat-stage2"),
        str(REPO_ROOT / "sweat"),
    ])
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    raise SystemExit("could not find executable sweat-stage2 compiler; pass --compiler or set SWEAT")


def write_patched_mem(dst: Path) -> None:
    text = (COMPILER_SRC / "mem.swt").read_text(encoding="utf-8")
    for old, new in MEM_PATCHES:
        count = text.count(old)
        if count != 1:
            raise SystemExit(
                f"expected exactly 1 match for mem.swt patch target, found {count}: {old!r}"
            )
        text = text.replace(old, new, 1)
    # Remove the now-unused syscall/envp imports from mem.swt so strict lints stay clean.
    text = text.replace("buf_alloc, syscall, envp, load_u8", "buf_alloc, load_u8", 1)
    dst.write_text(text, encoding="utf-8")


def stage_sources() -> None:
    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    stage_src = STAGE_DIR / "src"
    stage_src.mkdir(parents=True)
    shutil.copy2(HERE / "sweat.json", STAGE_DIR / "sweat.json")

    for mod in COMPILER_MODULES:
        src = COMPILER_SRC / f"{mod}.swt"
        if not src.is_file():
            raise SystemExit(f"missing compiler module: {src}")
        os.symlink(src, stage_src / f"{mod}.swt")

    for mod in SHIM_MODULES:
        src = HERE / "src" / f"{mod}.swt"
        if not src.is_file():
            raise SystemExit(f"missing playground shim: {src}")
        os.symlink(src, stage_src / f"{mod}.swt")

    write_patched_mem(stage_src / "mem.swt")


def _read_uleb(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7


def _read_sleb(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            if b & 0x40:
                val -= 1 << shift
            return val, pos


def _write_uleb(val: int) -> bytes:
    assert val >= 0
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _write_sleb(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        done = (val == 0 and (b & 0x40) == 0) or (val == -1 and (b & 0x40) != 0)
        if done:
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def expand_wasm_shadow_stack(wasm_path: Path, min_stack_bytes: int) -> tuple[int, int]:
    """Raise the Wasm32 shadow stack size above codegen_wasm's default 512 KiB.

    Deeply recursive compiler passes (e.g., sema checking std.math or std.base64)
    allocate multi-tens-of-KiB shadow frames. Only Wasm sections 5 (memory) and
    6 (globals WG_SP, WG_HEAP_CUR, WG_HEAP_END) depend on the initial stack top.
    """
    data = wasm_path.read_bytes()
    if data[:8] != b"\x00asm\x01\x00\x00\x00":
        raise SystemExit(f"invalid wasm header in {wasm_path}")

    sections: list[tuple[int, bytes]] = []
    pos = 8
    while pos < len(data):
        sid = data[pos]
        sec_len, pos = _read_uleb(data, pos + 1)
        sections.append((sid, data[pos : pos + sec_len]))
        pos += sec_len

    mem_idx = next((i for i, (sid, _) in enumerate(sections) if sid == 5), -1)
    glob_idx = next((i for i, (sid, _) in enumerate(sections) if sid == 6), -1)
    if mem_idx < 0 or glob_idx < 0:
        raise SystemExit("expected memory and global sections in sweatc-playground.wasm")

    # Parse memory section (expect 1 memory with flags=0 or 1).
    mp = sections[mem_idx][1]
    mcnt, p = _read_uleb(mp, 0)
    if mcnt != 1:
        raise SystemExit(f"expected 1 memory entry, got {mcnt}")
    mflags, p = _read_uleb(mp, p)
    old_pages, p = _read_uleb(mp, p)
    mrest = mp[p:]

    # Parse global section: WG_SP=0, WG_HEAP_CUR=1, WG_HEAP_END=2, ..., WG_STACK_FLOOR=6.
    gp = sections[glob_idx][1]
    gcnt, p = _read_uleb(gp, 0)
    if gcnt < 7:
        raise SystemExit(f"expected >= 7 globals, got {gcnt}")
    globals_info: list[tuple[int, int, int, int]] = []
    for _ in range(gcnt):
        vt, mut, op = gp[p], gp[p + 1], gp[p + 2]
        init, p = _read_sleb(gp, p + 3)
        if gp[p] != 0x0B:
            raise SystemExit("unexpected global init expr terminator")
        p += 1
        globals_info.append((vt, mut, op, init))

    wg_sp = globals_info[0][3]
    wg_heap_cur = globals_info[1][3]
    wg_heap_end = globals_info[2][3]
    wg_stack_floor = globals_info[6][3]
    if wg_sp != wg_heap_cur or wg_sp <= wg_stack_floor or wg_heap_end != old_pages * 65536:
        raise SystemExit(
            f"unexpected wasm global layout: sp={wg_sp} heap_cur={wg_heap_cur} "
            f"heap_end={wg_heap_end} floor={wg_stack_floor} pages={old_pages}"
        )

    old_stack = wg_sp - wg_stack_floor
    if old_stack >= min_stack_bytes:
        return old_stack, old_stack

    new_sp = (wg_stack_floor + min_stack_bytes + 15) & ~15
    new_pages = max(old_pages, (new_sp + 65536 + 65535) >> 16)
    new_heap_end = new_pages * 65536
    globals_info[0] = (globals_info[0][0], globals_info[0][1], globals_info[0][2], new_sp)
    globals_info[1] = (globals_info[1][0], globals_info[1][1], globals_info[1][2], new_sp)
    globals_info[2] = (globals_info[2][0], globals_info[2][1], globals_info[2][2], new_heap_end)

    new_mem = bytearray()
    new_mem.extend(_write_uleb(1))
    new_mem.extend(_write_uleb(mflags))
    new_mem.extend(_write_uleb(new_pages))
    new_mem.extend(mrest)
    sections[mem_idx] = (5, bytes(new_mem))

    new_glob = bytearray()
    new_glob.extend(_write_uleb(gcnt))
    for vt, mut, op, init in globals_info:
        new_glob.append(vt)
        new_glob.append(mut)
        new_glob.append(op)
        new_glob.extend(_write_sleb(init))
        new_glob.append(0x0B)
    sections[glob_idx] = (6, bytes(new_glob))

    out = bytearray(data[:8])
    for sid, payload in sections:
        out.append(sid)
        out.extend(_write_uleb(len(payload)))
        out.extend(payload)
    wasm_path.write_bytes(bytes(out))
    return old_stack, new_sp - wg_stack_floor


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=None, help="Path to sweat-stage2 compiler")
    ap.add_argument(
        "-o",
        "--output",
        default=str(HERE / "sweatc-playground.wasm"),
        help="Output .wasm path",
    )
    ap.add_argument("--no-opt", action="store_true", help="Disable optimizations for faster builds")
    ap.add_argument(
        "--stack-bytes",
        type=int,
        default=8 * 1024 * 1024,
        help="Minimum Wasm32 shadow stack size for the playground compiler (default: 8 MiB)",
    )
    args = ap.parse_args()

    compiler = find_compiler(args.compiler)
    stage_sources()

    out_path = Path(args.output).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [compiler, "build", str(STAGE_DIR), "--target", "wasm32"]
    cmd.append("--no-opt" if args.no_opt else "--release")
    cmd.extend(["-o", str(out_path)])
    print("+", " ".join(cmd), file=sys.stderr)
    res = subprocess.run(cmd, text=True)
    if res.returncode != 0:
        return res.returncode
    old_stack, new_stack = expand_wasm_shadow_stack(out_path, args.stack_bytes)
    size = out_path.stat().st_size
    print(
        f"built {out_path} ({size:,} bytes; shadow stack {old_stack:,} -> {new_stack:,} bytes)",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
