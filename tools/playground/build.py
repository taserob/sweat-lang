#!/usr/bin/env python3
"""Build sweatc-playground.wasm directly from Sweat's real compiler modules.

Stages a private temporary package containing byte-for-byte copies of the
compiler modules and the three playground shims. No source symlinks are needed.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
COMPILER_SRC = REPO_ROOT / "compiler" / "src"

# Unmodified compiler modules included in the playground.
COMPILER_MODULES = (
    "a64",
    "ast",
    "baremetal",
    "cabi_header",
    "codegen_plan",
    "codegen_wasm",
    "diag",
    "dwarf",
    "effects_meta",
    "elf",
    "elf_obj",
    "guarded_index",
    "host",
    "lang_ext",
    "lexer",
    "loop_indep",
    "mem",
    "opt",
    "parser",
    "realtime",
    "rt_layout",
    "sema",
    "syntax_key",
    "sys_eff",
    "trace_emit",
    "type_ext",
    "types",
    "typo",
    "valgrind",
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


def stage_sources(stage: Path) -> None:
    stage_src = stage / "src"
    stage_src.mkdir()
    shutil.copyfile(HERE / "sweat.json", stage / "sweat.json")

    for base, modules in ((COMPILER_SRC, COMPILER_MODULES), (HERE / "src", SHIM_MODULES)):
        for mod in modules:
            src = base / f"{mod}.swt"
            if src.is_symlink() or not src.is_file():
                raise SystemExit(f"expected a regular module: {src}")
            shutil.copyfile(src, stage_src / src.name)


def _read_uleb(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise SystemExit("truncated wasm: unexpected end of file in LEB128 field")
        if shift >= 64:
            raise SystemExit("invalid wasm: LEB128 field exceeds 64 bits")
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
        if pos >= len(buf):
            raise SystemExit("truncated wasm: unexpected end of file in LEB128 field")
        if shift >= 64:
            raise SystemExit("invalid wasm: LEB128 field exceeds 64 bits")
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
        if pos + sec_len > len(data):
            raise SystemExit(f"truncated wasm: section {sid} extends past end of file")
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
        if p + 2 >= len(gp):
            raise SystemExit("truncated wasm: global entry extends past end of section")
        vt, mut, op = gp[p], gp[p + 1], gp[p + 2]
        init, p = _read_sleb(gp, p + 3)
        if p >= len(gp) or gp[p] != 0x0B:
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
    out_path = Path(args.output).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-playground-") as tmp:
        stage = Path(tmp).resolve()
        stage_sources(stage)
        cmd = [compiler, "build", str(stage), "--target", "wasm32"]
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
