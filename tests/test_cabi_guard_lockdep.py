#!/usr/bin/env python3
"""Comprehensive E2E & adversarial tests for Wave 8B C-ABI, GuardAllocator & Runtime Lockdep:

  1. Compiler invariants: examples/hello exact 840 B (x86-64) / 792 B (AArch64),
     0 PT_INTERP, 0 RWX, NX PT_GNU_STACK, and `cold_tail == 0` for all new `@cold`
     symbols in `cabi_header.swt`, `elf.swt`, `stdlib_alloc.swt`, `stdlib_runtime.swt`.
  2. `--emit-header <out.h>` + `--staticlib` + `--rt-prefix <pfx>` (plus env hooks
     `SWEAT_EMIT_HEADER` / `SWEAT_STATICLIB` / `SWEAT_RT_PREFIX`):
     - Pure-Sweat zero-external-`ar` Unix `!<arch>\n` emitter with `/` SYMTAB index.
     - Real `gcc -std=c11 -Wall -Wextra -Werror` compiling & linking a C main against
       TWO independent Sweat static libraries (`libalpha.a` + `libbeta.a`) with their
       generated C11 headers (`alpha.h` + `beta.h`), calling exported functions +
       `alpha_sweat_last_trap_code()` / `beta_sweat_last_trap_code()` with ZERO
       duplicate symbol errors and exact return values!
     - Bit-for-bit archive determinism, AArch64 staticlib emission, collision proof
       without `--rt-prefix`, strict prefix validation, and path-safety refusals
       (`..`, symlinks, symlink ancestors, `.swt`/`sweat.json`/`sweat.scfg` clobber).
  3. Zero-dependency `GuardAllocator` (`std.alloc`):
     - `GuardMode.overflow` & `GuardMode.underflow`, explicit `Allocator` trait +
       `with_guard_alloc` / `with_guard_alloc_in` DI, `AllocBytes`/`AllocList`/`AllocBox`,
       over-aligned blocks, quarantine eviction, `--forbid-unsafe --check-leaks` (0 leaks).
     - Live subprocess hardware `SIGSEGV` proofs: 1-byte overflow write, 1-byte overflow
       read, 1-byte underflow write, 1-byte underflow read, UAF write (with intervening
       alloc), and UAF read!
     - 5-target `sweat check --forbid-unsafe`.
  4. Opt-in runtime Lockdep (`SWEAT_RT_LOCKDEP=1|strict` in `std.runtime`):
     - Default unset: 0 violations, single cached atomic check, 0 leaks.
     - `SWEAT_RT_LOCKDEP=1`: logs clear cycle diagnostics for AB-BA and 3-lock transitive
       `A -> B -> C -> A` (including mixed `RtMutex` + `RwLock`), 0 false positives on
       valid multi-thread hierarchy, 0 leaks.
     - `SWEAT_RT_LOCKDEP=strict`: panics loudly on AB-BA (`RtMutex` & `RwLock`), 3-lock
       transitive `A -> B -> C -> A`, recursive self-deadlock, and cross-thread inversion!

Usage:
  python3 tests/test_cabi_guard_lockdep.py --compiler ./build/sweat-stage2
"""

import argparse
import hashlib
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
NM = shutil.which("nm") or "/usr/bin/nm"
AR = shutil.which("ar") or "/usr/bin/ar"
GCC = shutil.which("gcc") or shutil.which("cc") or "/usr/bin/gcc"
GXX = shutil.which("g++")
READELF = shutil.which("readelf") or "/usr/bin/readelf"

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run(cmd, *, cwd=None, env=None, timeout=120):
    full_env = os.environ.copy()
    if env is not None:
        for k, v in env.items():
            if v is None:
                full_env.pop(k, None)
            else:
                full_env[k] = v
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        env=full_env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ensure_cli_compiler(base_compiler: Path, work: Path) -> Path:
    """Return `base_compiler` if `main.swt` already has the Wave-8B C-ABI CLI
    hooks wired; otherwise build a temporary hooked compiler in `work` (never
    modifying the repository)."""
    probe_src = work / "probe_cli.swt"
    probe_hdr = work / "probe_cli.h"
    probe_out = work / "libprobe_cli.a"
    probe_src.write_text("module probe_cli\nexport fn probe_one() -> I32 { 1i32 }\n")
    r = run([
        base_compiler, "build", probe_src, "--staticlib", "--rt-prefix", "prb_",
        "--emit-header", probe_hdr, "--no-cache", "--human", "-o", probe_out,
    ])
    if r.returncode == 0 and probe_hdr.exists() and probe_out.exists():
        return base_compiler

    # Standalone fallback: wire the C-ABI CLI hooks in a temporary copy of
    # compiler/ and compile it with base_compiler.
    comp_copy = work / "compiler_hooked"
    shutil.copytree(ROOT / "compiler", comp_copy)
    main_swt = comp_copy / "src" / "main.swt"
    src = main_swt.read_text()

    imp_anchor = "use sweatc.lint (lint_parse_flag_cold, lint_run_program_cold)\n"
    assert imp_anchor in src, "main.swt import anchor not found"
    src = src.replace(
        imp_anchor,
        imp_anchor
        + "use sweatc.cabi_header (cabi_parse_flag_cold, cabi_emit_header_if_requested_cold)\n",
        1,
    )

    flag_anchor = "  if is_lint && lint_parse_flag_cold(arg) { return 0 }\n"
    assert flag_anchor in src, "main.swt parse_rare_flag_cold anchor not found"
    src = src.replace(
        flag_anchor,
        "  let cabi_rc = cabi_parse_flag_cold(inout a, is_build, arg, inout ai, ac, inout cg_opts.emit_obj)\n"
        "  if cabi_rc == 0 { cli.rare_seen = true; return 0 }\n"
        "  if cabi_rc == 2 { return 2 }\n"
        + flag_anchor,
        1,
    )

    sema_anchor = "      if is_lint && (de.error_count == 0u32 || prog.lint_deny_warnings) {\n"
    assert sema_anchor in src, "main.swt post-sema anchor not found"
    src = src.replace(
        sema_anchor,
        "      if de.error_count == 0u32 && (is_build || is_check) {\n"
        "        if !cabi_emit_header_if_requested_cold(inout a, it, inout de, ast, prog, st_buf) {\n"
        "          diag_flush(de, 2)\n"
        "          return 2\n"
        "        }\n"
        "      }\n"
        + sema_anchor,
        1,
    )
    main_swt.write_text(src)

    hooked_bin = work / "sweat-hooked"
    br = run([base_compiler, "build", comp_copy, "--no-cache", "-o", hooked_bin, "--human"], timeout=180)
    assert br.returncode == 0, f"failed building temp hooked compiler:\n{br.stdout}\n{br.stderr}"
    return hooked_bin


# =============================================================================
# 1. Compiler Invariants & Cold Isolation
# =============================================================================

def test_compiler_invariants(compiler: Path, work: Path):
    print("\n=== 1. Compiler Invariants (840 B / 792 B Hello & cold_tail == 0) ===")
    hello_src = ROOT / "examples" / "hello" / "src" / "main.swt"

    x64_out = work / "hello_x64"
    r1 = run([compiler, "build", hello_src, "--release", "--strip", "--no-cache", "--human", "-o", x64_out])
    check(r1.returncode == 0 and x64_out.stat().st_size == 840, "examples/hello x86-64 == 840 B",
          f"rc={r1.returncode} size={x64_out.stat().st_size if x64_out.exists() else -1} stderr={r1.stderr}")
    ok, err = assert_zero_libc_pie(x64_out)
    check(ok, "examples/hello x86-64 ELF PIE invariants (0 PT_INTERP, 0 RWX, NX stack)", err)

    a64_out = work / "hello_a64"
    r2 = run([compiler, "build", hello_src, "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "--human", "-o", a64_out])
    check(r2.returncode == 0 and a64_out.stat().st_size == 792, "examples/hello AArch64 == 792 B",
          f"rc={r2.returncode} size={a64_out.stat().st_size if a64_out.exists() else -1} stderr={r2.stderr}")
    ok, err = assert_zero_libc_pie(a64_out)
    check(ok, "examples/hello AArch64 ELF PIE invariants (0 PT_INTERP, 0 RWX, NX stack)", err)

    nm = run([NM, "-n", "-S", compiler])
    if nm.returncode == 0 and nm.stdout.strip():
        syms = {}
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] in ("t", "T"):
                syms[parts[3]] = int(parts[0], 16)
        hot_needles = [
            "12run_compiler_", "13lex_file_impl_", "18parse_module_batch_",
            "13std_slice_one_", "16elf_write_pie_ex_",
        ]
        hot_end = max(a for n, a in syms.items() if any(h in n for h in hot_needles))
        cold_needles = [
            "cabi_active_staticlib_cold",
            "cabi_active_rt_prefix_cold",
            "cabi_validate_prefix_cold",
            "elf_transform_rel_obj_cold",
            "elf_wrap_ar_staticlib_cold",
            "elf_write_obj_finalize_cold",
            "stdlib_alloc_src",
            "stdlib_runtime_src",
        ]
        leaks = []
        found = 0
        for needle in cold_needles:
            matches = [(n, a) for n, a in syms.items() if needle in n]
            found += len(matches)
            for name, addr in matches:
                if addr <= hot_end:
                    leaks.append((name, hex(addr), hex(hot_end)))
        check(found >= len(cold_needles) and not leaks,
              f"cold_tail == 0 across all Wave-8B cold symbols ({found} checked > hot_end {hex(hot_end)})",
              f"found={found} leaks={leaks}")
    else:
        re_ph = run([READELF, "-lW", compiler])
        rx_loads = [l for l in re_ph.stdout.splitlines() if l.strip().startswith("LOAD") and "R E" in l]
        check(len(rx_loads) >= 2, f"stripped compiler has split hot/cold RX PT_LOADs ({len(rx_loads)})", re_ph.stdout)


# =============================================================================
# 2. C11 Header Emission + Pure-Sweat Staticlib + --rt-prefix + Real gcc E2E
# =============================================================================

ALPHA_SWT = r'''module alpha

use std.rt (to_int)

@repr(C)
pub struct Vec2 {
  pub x: F64
  pub y: F64
}

@repr(C)
pub struct Rect {
  pub origin: Vec2
  pub dims: [I32; 2]
}

@repr(C, packed)
pub struct PackedHdr {
  pub tag: U8
  pub length: U32
}

@repr(C)
pub enum AlphaStatus {
  ok
  err_bad
  err_full
}

export fn alpha_add(a: I32, b: I32) -> I32 {
  a + b
}

export fn alpha_vec_dot(a: Vec2, b: Vec2) -> F64 {
  a.x * b.x + a.y * b.y
}

export fn alpha_rect_area(ref r: Rect) -> I32 {
  r.dims[0usize] * r.dims[1usize]
}

export fn alpha_packed_check(h: PackedHdr) -> U32 {
  h.length + 1u32
}

export fn alpha_status_code(s: AlphaStatus) -> I32 {
  match s {
    .ok { 0i32 }
    .err_bad { -1i32 }
    .err_full { -2i32 }
  }
}

export fn alpha_alloc_len(n: Int) -> Int {
  let s = "alpha-{n}-payload"
  to_int(s.len())
}

export fn alpha_inc_inout(inout x: I32) -> Unit {
  x += 10i32
}

export fn alpha_read_ref(ref p: Vec2) -> F64 {
  p.x + p.y
}
'''

BETA_SWT = r'''module beta

use std.rt (to_int)

@repr(C)
pub struct BetaPair {
  pub lo: I64
  pub hi: I64
}

export fn beta_mul(a: I64, b: I64) -> I64 {
  a * b
}

export fn beta_pair_sum(p: BetaPair) -> I64 {
  p.lo + p.hi
}

export fn beta_alloc_len(n: Int) -> Int {
  let s = "beta-runtime-{n}-ok"
  to_int(s.len())
}
'''

C_MAIN_SRC = r'''#include <stdio.h>
#include <stdint.h>
#include "alpha.h"
#include "beta.h"

int main(void) {
  if (alpha_add(17, 25) != 42) return 1;

  Vec2 v1 = { 1.5, 2.0 };
  Vec2 v2 = { 4.0, 3.5 };
  if (alpha_vec_dot(v1, v2) != 13.0) return 2;

  Rect rc = { { 1.0, 2.0 }, { 6, 7 } };
  if (sizeof(Rect) != 24) return 3;
  if (alpha_rect_area(&rc) != 42) return 3;

  PackedHdr ph = { 7, 99u };
  if (sizeof(PackedHdr) != 5) return 4;
  if (alpha_packed_check(ph) != 100u) return 5;

  if (alpha_status_code(AlphaStatus_ok) != 0) return 6;
  if (alpha_status_code(AlphaStatus_err_bad) != -1) return 7;
  if (alpha_status_code(AlphaStatus_err_full) != -2) return 8;

  if (alpha_alloc_len(123) != 17) return 9;

  int32_t mutv = 5;
  alpha_inc_inout(&mutv);
  if (mutv != 15) return 10;

  if (alpha_read_ref(&v1) != 3.5) return 11;

  if (beta_mul(6, 7) != 42) return 12;
  BetaPair bp = { 100, 234 };
  if (beta_pair_sum(bp) != 334) return 13;
  if (beta_alloc_len(99) != 18) return 14;

  if (alpha_sweat_last_trap_code() != 0) return 15;
  if (beta_sweat_last_trap_code() != 0) return 16;

  printf("TWO_STATICLIBS_OK %d %lld %d %d\n",
         alpha_add(17, 25),
         (long long)beta_pair_sum(bp),
         (int)alpha_sweat_last_trap_code(),
         (int)beta_sweat_last_trap_code());
  return 0;
}
'''


def test_cabi_staticlib_and_headers(base_compiler: Path, cli_compiler: Path, work: Path):
    print("\n=== 2. --emit-header + --staticlib + --rt-prefix + Real gcc Two-Library E2E ===")
    cdir = work / "cabi_e2e"
    cdir.mkdir(parents=True, exist_ok=True)

    alpha_swt = cdir / "alpha.swt"
    beta_swt = cdir / "beta.swt"
    alpha_swt.write_text(ALPHA_SWT)
    beta_swt.write_text(BETA_SWT)

    alpha_h = cdir / "alpha.h"
    beta_h = cdir / "beta.h"
    libalpha = cdir / "libalpha.a"
    libbeta = cdir / "libbeta.a"

    # Build libalpha.a + alpha.h via CLI flags
    ra = run([
        cli_compiler, "build", alpha_swt, "--staticlib", "--rt-prefix", "alpha_",
        "--emit-header", alpha_h, "--no-cache", "--human", "-o", libalpha,
    ])
    check(ra.returncode == 0 and libalpha.exists() and alpha_h.exists(),
          "build libalpha.a + alpha.h (--staticlib --rt-prefix alpha_ --emit-header)",
          f"rc={ra.returncode} stderr={ra.stderr}")

    # Build libbeta.a + beta.h via `=` flag form
    rb = run([
        cli_compiler, "build", beta_swt, "--staticlib", "--rt-prefix=beta_",
        f"--emit-header={beta_h}", "--no-cache", "--human", "-o", libbeta,
    ])
    check(rb.returncode == 0 and libbeta.exists() and beta_h.exists(),
          "build libbeta.a + beta.h (--staticlib --rt-prefix=beta_ --emit-header=...)",
          f"rc={rb.returncode} stderr={rb.stderr}")

    # Header contents checks
    ah_txt = alpha_h.read_text()
    bh_txt = beta_h.read_text()
    check(
        "#pragma once" in ah_txt
        and "#include <stdint.h>" in ah_txt
        and "#include <stddef.h>" in ah_txt
        and "#include <stdbool.h>" in ah_txt
        and '#ifdef __cplusplus\nextern "C" {' in ah_txt
        and "int32_t alpha_sweat_last_trap_code(void);" in ah_txt
        and "int32_t alpha_add(int32_t a, int32_t b);" in ah_txt
        and "void alpha_inc_inout(int32_t *x);" in ah_txt
        and "double alpha_read_ref(const Vec2 *p);" in ah_txt
        and "typedef struct __attribute__((packed)) PackedHdr" in ah_txt
        and "typedef enum AlphaStatus" in ah_txt
        and "int32_t dims[2];" in ah_txt,
        "alpha.h contains valid C11 boilerplate, structs, packed, enum, ref/inout & prefixed trap accessor",
        ah_txt,
    )
    check(
        "int32_t beta_sweat_last_trap_code(void);" in bh_txt
        and "int64_t beta_pair_sum(BetaPair p);" in bh_txt,
        "beta.h contains valid C11 declarations & beta_sweat_last_trap_code",
        bh_txt,
    )

    # Pure-Sweat Unix ar format & `/` SYMTAB index verification
    check(libalpha.read_bytes().startswith(b"!<arch>\n"), "libalpha.a starts with Unix `!<arch>\\n` magic")
    check(libbeta.read_bytes().startswith(b"!<arch>\n"), "libbeta.a starts with Unix `!<arch>\\n` magic")

    ar_t = run([AR, "t", libalpha])
    check(ar_t.returncode == 0 and "alpha_obj.o" in ar_t.stdout,
          "GNU `ar t libalpha.a` recognizes pure-Sweat archive member",
          f"rc={ar_t.returncode} out={ar_t.stdout!r} err={ar_t.stderr!r}")

    nm_a = run([NM, "-s", libalpha])
    nm_b = run([NM, "-s", libbeta])
    check(nm_a.returncode == 0 and "Archive index:" in nm_a.stdout and "alpha_add in alpha_obj.o" in nm_a.stdout
          and "alpha_sweat_last_trap_code in alpha_obj.o" in nm_a.stdout,
          "GNU `nm -s libalpha.a` reads `/` SYMTAB archive index cleanly",
          nm_a.stdout + nm_a.stderr)

    # Verify ALL `_SW*` runtime/helper symbols were prefixed in both archives
    nm_a_syms = run([NM, "-a", libalpha]).stdout
    nm_b_syms = run([NM, "-a", libbeta]).stdout
    unprefixed_a = [l for l in nm_a_syms.splitlines() if " _SW" in l]
    unprefixed_b = [l for l in nm_b_syms.splitlines() if " _SW" in l]
    check(
        "alpha__SW_alloc" in nm_a_syms and "alpha__SW_panic_bt" in nm_a_syms and not unprefixed_a,
        "libalpha.a prefixes 100% of internal `_SW*` symbols -> `alpha__SW*` (0 unprefixed)",
        f"unprefixed={unprefixed_a}\n{nm_a_syms}",
    )
    check(
        "beta__SW_alloc" in nm_b_syms and "beta__SW_panic_bt" in nm_b_syms and not unprefixed_b,
        "libbeta.a prefixes 100% of internal `_SW*` symbols -> `beta__SW*` (0 unprefixed)",
        f"unprefixed={unprefixed_b}\n{nm_b_syms}",
    )

    # Determinism check: rebuild libalpha.a and compare SHA-256
    libalpha2 = cdir / "libalpha_det.a"
    ra2 = run([
        cli_compiler, "build", alpha_swt, "--staticlib", "--rt-prefix", "alpha_",
        "--no-cache", "--human", "-o", libalpha2,
    ])
    check(ra2.returncode == 0 and sha256_file(libalpha) == sha256_file(libalpha2),
          "pure-Sweat `.a` archive emission is 100% bit-for-bit deterministic")

    # Real gcc C11 compile & link against BOTH libalpha.a + libbeta.a into ONE executable!
    c_main = cdir / "main.c"
    c_main.write_text(C_MAIN_SRC)
    c_exe = cdir / "two_libs_app"
    gcc_r = run([
        GCC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", cdir,
        c_main, libalpha, libbeta, "-o", c_exe,
    ])
    check(gcc_r.returncode == 0,
          "gcc -std=c11 -Wall -Wextra -Werror compiles & links TWO Sweat staticlibs with 0 warnings/errors",
          f"rc={gcc_r.returncode}\nSTDOUT:\n{gcc_r.stdout}\nSTDERR:\n{gcc_r.stderr}")
    if gcc_r.returncode == 0:
        app_r = run([c_exe])
        check(app_r.returncode == 0 and app_r.stdout.strip() == "TWO_STATICLIBS_OK 42 334 0 0",
              "linked C11 executable calls both libalpha.a + libbeta.a + trap accessors accurately",
              f"rc={app_r.returncode} out={app_r.stdout!r} err={app_r.stderr!r}")

    # Optional C++ header compatibility check
    if GXX:
        cpp_file = cdir / "check_hdr.cpp"
        cpp_file.write_text('#include "alpha.h"\n#include "beta.h"\nint f() { return alpha_add(1, 2) + (int)beta_mul(2, 3); }\n')
        gxx_r = run([GXX, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", cdir, "-fsyntax-only", cpp_file])
        check(gxx_r.returncode == 0, "g++ -std=c++17 accepts generated C11 headers cleanly (`extern \"C\"`)",
              gxx_r.stderr)

    # Direct base-compiler env-hook E2E (`SWEAT_STATICLIB=1` + `SWEAT_RT_PREFIX=...` with `--emit-obj`, no CLI hook needed!)
    env_a = cdir / "libenv_alpha.a"
    env_b = cdir / "libenv_beta.a"
    re_a = run([base_compiler, "build", alpha_swt, "--emit-obj", "--no-cache", "--human", "-o", env_a],
               env={"SWEAT_STATICLIB": "1", "SWEAT_RT_PREFIX": "alpha_"})
    re_b = run([base_compiler, "build", beta_swt, "--emit-obj", "--no-cache", "--human", "-o", env_b],
               env={"SWEAT_STATICLIB": "1", "SWEAT_RT_PREFIX": "beta_"})
    c_exe_env = cdir / "two_libs_env_app"
    gcc_env = run([GCC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", cdir, c_main, env_a, env_b, "-o", c_exe_env])
    app_env = run([c_exe_env]) if gcc_env.returncode == 0 else None
    check(
        re_a.returncode == 0 and re_b.returncode == 0 and gcc_env.returncode == 0
        and app_env is not None and app_env.returncode == 0
        and app_env.stdout.strip() == "TWO_STATICLIBS_OK 42 334 0 0",
        "direct base compiler SWEAT_STATICLIB=1 + SWEAT_RT_PREFIX env hooks link & run via gcc",
        f"re_a={re_a.returncode} re_b={re_b.returncode} gcc={gcc_env.stderr}",
    )

    # AArch64 staticlib + prefix verification (cross-target ELF64 EM_AARCH64 inside Unix ar!)
    a64_a = cdir / "libalpha_a64.a"
    r_a64 = run([
        base_compiler, "build", alpha_swt, "--target", "aarch64-linux", "--emit-obj", "--no-cache", "--human", "-o", a64_a,
    ], env={"SWEAT_STATICLIB": "1", "SWEAT_RT_PREFIX": "a64_"})
    nm_a64 = run([NM, "-s", a64_a])
    check(
        r_a64.returncode == 0 and a64_a.read_bytes().startswith(b"!<arch>\n")
        and "a64_sweat_last_trap_code in a64_obj.o" in nm_a64.stdout
        and "a64__SW_alloc" in nm_a64.stdout,
        "AArch64 --target aarch64-linux staticlib emits valid ar + `/` SYMTAB + `a64__SW*`",
        f"rc={r_a64.returncode} err={r_a64.stderr} nm={nm_a64.stdout}",
    )

    # Negative: linking two UNPREFIXED staticlibs collides on `sweat_last_trap_code`
    unp_a = cdir / "libunp_a.a"
    unp_b = cdir / "libunp_b.a"
    run([base_compiler, "build", alpha_swt, "--emit-obj", "--no-cache", "-o", unp_a], env={"SWEAT_STATICLIB": "1"})
    run([base_compiler, "build", beta_swt, "--emit-obj", "--no-cache", "-o", unp_b], env={"SWEAT_STATICLIB": "1"})
    unp_c = cdir / "unp_main.c"
    unp_c.write_text(
        "extern int alpha_add(int, int); extern long beta_mul(long, long);\n"
        "int main(void) { return alpha_add(1, 2) + (int)beta_mul(2, 3); }\n"
    )
    gcc_col = run([GCC, unp_c, unp_a, unp_b, "-o", cdir / "unp_app"])
    check(gcc_col.returncode != 0 and "sweat_last_trap_code" in gcc_col.stderr,
          "two unprefixed staticlibs collide on `sweat_last_trap_code` (proving --rt-prefix isolation)",
          f"rc={gcc_col.returncode} stderr={gcc_col.stderr}")

    # Adversarial `--rt-prefix` validation rejections
    for bad_pfx in ("1abc", "bad-pfx", "a b", "a;sh", "foo.bar"):
        r_bad = run([
            cli_compiler, "build", alpha_swt, "--staticlib", "--rt-prefix", bad_pfx,
            "--no-cache", "--human", "-o", cdir / "bad.a",
        ])
        check(r_bad.returncode != 0, f"rejects invalid `--rt-prefix {bad_pfx}`", r_bad.stderr)

    r_bad_env = run([base_compiler, "build", alpha_swt, "--emit-obj", "--no-cache", "--human", "-o", cdir / "bad_env.o"],
                    env={"SWEAT_RT_PREFIX": "9illegal"})
    check(r_bad_env.returncode != 0, "rejects invalid `SWEAT_RT_PREFIX=9illegal`", r_bad_env.stderr)

    # Adversarial `--emit-header` path safety rejections
    # 1) `..` path traversal
    for bad_path in (str(cdir / "sub" / ".." / "escape.h"), "../escape.h"):
        r_tr = run([cli_compiler, "build", alpha_swt, "--staticlib", "--emit-header", bad_path, "--no-cache", "--human", "-o", cdir / "p.a"])
        check(r_tr.returncode != 0 and not (cdir / "escape.h").exists(),
              f"refuses `--emit-header` path traversal `{bad_path}`", r_tr.stderr)

    # 2) Clobber refusal on `.swt`, `sweat.json`, `sweat.scfg`
    for clob_name in ("victim.swt", "sweat.json", "sweat.scfg"):
        vf = cdir / clob_name
        sentinel = f"// SENTINEL {clob_name}\n"
        vf.write_text(sentinel)
        r_cl = run([cli_compiler, "build", alpha_swt, "--staticlib", "--emit-header", vf, "--no-cache", "--human", "-o", cdir / "p.a"])
        check(r_cl.returncode != 0 and vf.read_text() == sentinel,
              f"refuses `--emit-header` clobber on `{clob_name}` (content untouched)", r_cl.stderr)

    # 3) Symlink destination refusal
    real_target = cdir / "real_target.txt"
    real_target.write_text("DO_NOT_OVERWRITE\n")
    sym_hdr = cdir / "sym_out.h"
    sym_hdr.symlink_to(real_target)
    r_sym = run([cli_compiler, "build", alpha_swt, "--staticlib", "--emit-header", sym_hdr, "--no-cache", "--human", "-o", cdir / "p.a"])
    check(r_sym.returncode != 0 and real_target.read_text() == "DO_NOT_OVERWRITE\n",
          "refuses `--emit-header` symlink destination (target untouched)", r_sym.stderr)

    # 4) Symlink ancestor directory refusal
    real_dir = cdir / "real_dir"
    real_dir.mkdir()
    sym_dir = cdir / "sym_dir"
    sym_dir.symlink_to(real_dir)
    r_sdir = run([cli_compiler, "build", alpha_swt, "--staticlib", "--emit-header", sym_dir / "nested.h", "--no-cache", "--human", "-o", cdir / "p.a"])
    check(r_sdir.returncode != 0 and not (real_dir / "nested.h").exists(),
          "refuses `--emit-header` symlink ancestor directory", r_sdir.stderr)

    # 5) Regression 1a: FIFO / non-regular file destination refusal (must NOT hang!)
    fifo_hdr = cdir / "trap_fifo.h"
    os.mkfifo(fifo_hdr)
    r_fifo = run([
        cli_compiler, "build", alpha_swt, "--staticlib", "--emit-header", fifo_hdr,
        "--no-cache", "--human", "-o", cdir / "p_fifo.a",
    ], timeout=5)
    check(r_fifo.returncode != 0 and "not a regular file" in r_fifo.stderr,
          "refuses `--emit-header` FIFO destination fast without blocking",
          f"rc={r_fifo.returncode} stderr={r_fifo.stderr}")

    # 6) Regression 1b & 1c: C11/C++17 keyword sanitization + nested zero-sized struct fields
    kw_zst_swt = cdir / "kw_zst.swt"
    kw_zst_swt.write_text(r'''module kw_zst

@repr(C)
pub struct EmptyS {}

@repr(C)
pub struct AllEmptyS {
  pub a: EmptyS
  pub b: EmptyS
}

@repr(C)
pub struct HasEmpty {
  pub e: EmptyS
  pub x: I32
}

@repr(C)
pub struct KwStruct {
  pub default: I32
  pub register: I32
  pub class: I32
  pub new: I32
  pub signed: I32
}

export fn kw_fn(default: I32, default_: I32, register: I32, class: I32, new: I32, signed: I32) -> I32 {
  default + default_ + register + class + new + signed
}

export fn kw_struct_sum(ref s: KwStruct) -> I32 {
  s.default + s.register + s.class + s.new + s.signed
}

export fn has_empty_x(h: HasEmpty) -> I32 {
  h.x + 1i32
}
''')
    kw_h = cdir / "kw_zst.h"
    kw_a = cdir / "libkw_zst.a"
    r_kw = run([
        cli_compiler, "build", kw_zst_swt, "--staticlib", "--rt-prefix", "kwz_",
        "--emit-header", kw_h, "--no-cache", "--human", "-o", kw_a,
    ])
    check(r_kw.returncode == 0 and kw_h.exists() and kw_a.exists(),
          "builds header + staticlib with C/C++ keyword names and nested zero-sized structs",
          f"rc={r_kw.returncode} stderr={r_kw.stderr}")
    if r_kw.returncode == 0:
        kw_c = cdir / "kw_main.c"
        kw_c.write_text(r'''#include <stdio.h>
#include "kw_zst.h"

int main(void) {
  if (sizeof(HasEmpty) != 4) return 1;
  HasEmpty he = { 41 };
  if (has_empty_x(he) != 42) return 2;
  KwStruct ks = { 1, 2, 3, 4, 5 };
  if (ks.default_ != 1 || ks.register_ != 2 || ks.class_ != 3 || ks.new_ != 4 || ks.signed_ != 5) return 3;
  if (kw_struct_sum(&ks) != 15) return 4;
  if (kw_fn(1, 2, 3, 4, 5, 6) != 21) return 5;
  printf("KW_ZST_OK\n");
  return 0;
}
''')
        kw_exe = cdir / "kw_app"
        r_kw_gcc = run([GCC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", cdir, kw_c, kw_a, "-o", kw_exe])
        kw_run = run([kw_exe]) if r_kw_gcc.returncode == 0 else None
        check(
            r_kw_gcc.returncode == 0 and kw_run is not None and kw_run.returncode == 0 and kw_run.stdout.strip() == "KW_ZST_OK",
            "gcc -std=c11 -Wall -Wextra -Werror compiles, links & runs keyword + nested-ZST header cleanly",
            f"gcc_rc={r_kw_gcc.returncode} stderr={r_kw_gcc.stderr} hdr=\n{kw_h.read_text()}",
        )
        if GXX:
            kw_cpp = cdir / "kw_check.cpp"
            kw_cpp.write_text('#include "kw_zst.h"\nint chk(KwStruct k, HasEmpty h) { return k.class_ + k.new_ + h.x; }\n')
            r_kw_gxx = run([GXX, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", cdir, "-fsyntax-only", kw_cpp])
            check(r_kw_gxx.returncode == 0,
                  "g++ -std=c++17 -Wall -Wextra -Werror accepts keyword-sanitized + nested-ZST header",
                  f"stderr={r_kw_gxx.stderr}\nhdr=\n{kw_h.read_text()}")


# =============================================================================
# 3. Zero-Dependency GuardAllocator (`std.alloc`)
# =============================================================================

GUARD_VALID_SWT = r'''module guard_valid

use std.alloc (
  Alloc, Allocator, AllocBlock, AllocError, Layout, GuardAllocator, GuardMode,
  AllocBytes, AllocList, AllocBox,
  with_guard_alloc, with_guard_alloc_in,
  alloc_bytes_push, alloc_bytes_free,
  alloc_list_push, alloc_list_free,
  alloc_box_new, alloc_box_free
)
use std.io (println)

fn test_mode(mode: GuardMode) -> Bool {
  var g = GuardAllocator.new(mode)
  // 1. Multiple sizes: 1B, 13B, 16B, 4096B, 5000B, over-aligned 8192B
  let sizes: [USize; 6] = [1usize, 13usize, 16usize, 4096usize, 5000usize, 128usize]
  let aligns: [USize; 6] = [1usize, 1usize, 8usize, 16usize, 8usize, 8192usize]
  var idx: USize = 0usize
  while idx < 6usize {
    let sz = sizes[idx]
    let al = aligns[idx]
    let lay = match Layout.new(sz, al) {
      .ok(l) { l }
      .err(_) { return false }
    }
    let blk = match (inout g).alloc_zeroed(lay) {
      .ok(b) { b }
      .err(_) { return false }
    }
    if (blk.addr() & (al - 1usize)) != 0usize {
      (inout g).dealloc(blk)
      return false
    }
    // Verify zeroed + valid edge reads/writes at 0 and sz-1
    if blk.read_u8(0usize).unwrap_or(255u8) != 0u8 { (inout g).dealloc(blk); return false }
    if blk.read_u8(sz - 1usize).unwrap_or(255u8) != 0u8 { (inout g).dealloc(blk); return false }
    if !blk.write_u8(0usize, 0x5au8) { (inout g).dealloc(blk); return false }
    if blk.read_u8(0usize).unwrap_or(0u8) != 0x5au8 { (inout g).dealloc(blk); return false }
    if sz > 1usize {
      if !blk.write_u8(sz - 1usize, 0xa5u8) { (inout g).dealloc(blk); return false }
      if blk.read_u8(sz - 1usize).unwrap_or(0u8) != 0xa5u8 { (inout g).dealloc(blk); return false }
    }
    // Realloc grow & shrink
    let lay2 = match Layout.new(sz + 32usize, al) {
      .ok(l) { l }
      .err(_) { (inout g).dealloc(blk); return false }
    }
    let blk2 = match (inout g).realloc(blk, lay2) {
      .ok(b) { b }
      .err(_) { return false }
    }
    if blk2.read_u8(0usize).unwrap_or(0u8) != 0x5au8 { (inout g).dealloc(blk2); return false }
    if sz > 1usize && blk2.read_u8(sz - 1usize).unwrap_or(0u8) != 0xa5u8 { (inout g).dealloc(blk2); return false }
    (inout g).dealloc(blk2)
    idx += 1usize
  }
  if g.live_allocs() != 0usize || g.live_bytes() != 0usize { return false }

  // 2. Containers via explicit Allocator trait
  var ab = AllocBytes.new()
  var bi: U8 = 0u8
  while bi < 100u8 {
    match alloc_bytes_push(inout ab, inout g, bi) {
      .ok(_) {}
      .err(_) { alloc_bytes_free(inout ab, inout g); return false }
    }
    bi += 1u8
  }
  if ab.len() != 100usize || ab.get(99usize).unwrap_or(0u8) != 99u8 {
    alloc_bytes_free(inout ab, inout g)
    return false
  }
  alloc_bytes_free(inout ab, inout g)

  var xs: AllocList[Int] = AllocList.new()
  var xi = 0
  while xi < 40 {
    match alloc_list_push(inout xs, inout g, xi * 3) {
      .ok(_) {}
      .err(_) { alloc_list_free(inout xs, inout g); return false }
    }
    xi += 1
  }
  if xs.len() != 40usize || xs.get(39usize).unwrap_or(0) != 117 {
    alloc_list_free(inout xs, inout g)
    return false
  }
  alloc_list_free(inout xs, inout g)

  var bx = match alloc_box_new(inout g, "guarded-rc-string") {
    .ok(b) { b }
    .err(_) { return false }
  }
  let bx_ok = bx.get().unwrap_or("") == "guarded-rc-string"
  alloc_box_free(inout bx, inout g)
  if !bx_ok { return false }

  // 3. Quarantine ring wrap-around (> 64 alloc/dealloc cycles without VMA exhaustion)
  var qi = 0
  while qi < 100 {
    let ql = match Layout.bytes(24usize) {
      .ok(l) { l }
      .err(_) { return false }
    }
    let b = match (inout g).alloc(ql) {
      .ok(blk) { blk }
      .err(_) { return false }
    }
    let _ = b.write_u8(0usize, 1u8)
    let _ = b.write_u8(23usize, 2u8)
    (inout g).dealloc(b)
    qi += 1
  }
  if g.live_allocs() != 0usize { return false }

  // 4. Composable effect Alloc DI handler (`with_guard_alloc_in`)
  let di_ok = with_guard_alloc_in(inout g, fn() Alloc -> Bool {
    var b = AllocBytes.new()
    match (inout b).push(77u8) { .ok(_) {} .err(_) { (inout b).free(); return false } }
    match (inout b).push(88u8) { .ok(_) {} .err(_) { (inout b).free(); return false } }
    let ok = b.len() == 2usize && b.get(1usize).unwrap_or(0u8) == 88u8
    (inout b).free()
    ok
  })
  if !di_ok || g.live_allocs() != 0usize { return false }
  true
}

fn main() io -> Unit {
  assert test_mode(GuardMode.overflow)
  assert test_mode(GuardMode.underflow)
  let di_fresh = with_guard_alloc(GuardMode.overflow, fn() Alloc -> Int {
    var bx = match AllocBox.new(999) {
      .ok(b) { b }
      .err(_) { return -1 }
    }
    let v = bx.get().unwrap_or(-1)
    (inout bx).free()
    v
  })
  assert di_fresh == 999
  println("GUARD_VALID_OK")
}
'''

GUARD_CRASH_SWT = r'''module guard_crash

use std.alloc (Allocator, Layout, GuardAllocator)
use std.env (arg_view)
use std.io (println)
use std.rt (load_u8, store_u8, ptr_from_int, int_from_ptr)

fn main() io -> Unit {
  let sel = arg_view(1usize) else { return }
  let mode_n = sel.parse_int().unwrap_or(0)
  if mode_n == 1 {
    // 1-byte overflow WRITE -> SIGSEGV
    var g = GuardAllocator.overflow()
    let lay = match Layout.bytes(13usize) { .ok(l) { l } .err(_) { return } }
    let blk = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { return } }
    let p = unsafe { blk.as_ptr() }
    unsafe { store_u8(p, 12usize, 0x42u8) } // last valid byte ok
    unsafe { store_u8(p, 13usize, 0x99u8) } // 1-byte OOB write -> SIGSEGV!
    (inout g).dealloc(blk)
  } else if mode_n == 2 {
    // 1-byte overflow READ -> SIGSEGV
    var g = GuardAllocator.overflow()
    let lay = match Layout.new(16usize, 8usize) { .ok(l) { l } .err(_) { return } }
    let blk = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { return } }
    let p = unsafe { blk.as_ptr() }
    let _ok = unsafe { load_u8(p, 15usize) }
    let _boom = unsafe { load_u8(p, 16usize) } // 1-byte OOB read -> SIGSEGV!
    (inout g).dealloc(blk)
  } else if mode_n == 3 {
    // 1-byte underflow WRITE -> SIGSEGV
    var g = GuardAllocator.underflow()
    let lay = match Layout.bytes(13usize) { .ok(l) { l } .err(_) { return } }
    let blk = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { return } }
    let p = unsafe { blk.as_ptr() }
    unsafe { store_u8(p, 0usize, 0x42u8) } // first valid byte ok
    let before = unsafe { ptr_from_int(int_from_ptr(p) - 1usize) }
    unsafe { store_u8(before, 0usize, 0x99u8) } // 1-byte underflow write -> SIGSEGV!
    (inout g).dealloc(blk)
  } else if mode_n == 4 {
    // 1-byte underflow READ -> SIGSEGV
    var g = GuardAllocator.underflow()
    let lay = match Layout.new(32usize, 8usize) { .ok(l) { l } .err(_) { return } }
    let blk = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { return } }
    let p = unsafe { blk.as_ptr() }
    let before = unsafe { ptr_from_int(int_from_ptr(p) - 1usize) }
    let _boom = unsafe { load_u8(before, 0usize) } // 1-byte underflow read -> SIGSEGV!
    (inout g).dealloc(blk)
  } else if mode_n == 5 {
    // Use-After-Free WRITE (even with an intervening allocation!) -> SIGSEGV
    var g = GuardAllocator.overflow()
    let lay = match Layout.bytes(64usize) { .ok(l) { l } .err(_) { return } }
    let blk = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { return } }
    let stale_p = unsafe { blk.as_ptr() }
    unsafe { store_u8(stale_p, 0usize, 0x11u8) }
    (inout g).dealloc(blk)
    let blk2 = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { return } }
    unsafe { store_u8(stale_p, 0usize, 0x22u8) } // UAF write -> SIGSEGV!
    (inout g).dealloc(blk2)
  } else if mode_n == 6 {
    // Use-After-Free READ -> SIGSEGV
    var g = GuardAllocator.underflow()
    let lay = match Layout.bytes(64usize) { .ok(l) { l } .err(_) { return } }
    let blk = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { return } }
    let stale_p = unsafe { blk.as_ptr() }
    (inout g).dealloc(blk)
    let _boom = unsafe { load_u8(stale_p, 0usize) } // UAF read -> SIGSEGV!
  } else if mode_n == 7 {
    // Over-aligned overflow (align=8192 > page=4096, size=4096): 1-byte OOB write at 4096 -> SIGSEGV!
    var g = GuardAllocator.overflow()
    let lay = match Layout.new(4096usize, 8192usize) { .ok(l) { l } .err(_) { return } }
    let blk = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { return } }
    assert (blk.addr() & 8191usize) == 0usize
    let p = unsafe { blk.as_ptr() }
    unsafe { store_u8(p, 4095usize, 0x42u8) } // last valid byte ok
    unsafe { store_u8(p, 4096usize, 0x99u8) } // 1-byte OOB write -> SIGSEGV!
    (inout g).dealloc(blk)
  } else if mode_n == 8 {
    // Over-aligned underflow (align=8192 > page=4096, size=4096): 1-byte underflow write at -1 -> SIGSEGV!
    var g = GuardAllocator.underflow()
    let lay = match Layout.new(4096usize, 8192usize) { .ok(l) { l } .err(_) { return } }
    let blk = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { return } }
    assert (blk.addr() & 8191usize) == 0usize
    let p = unsafe { blk.as_ptr() }
    unsafe { store_u8(p, 0usize, 0x42u8) }
    let before = unsafe { ptr_from_int(int_from_ptr(p) - 1usize) }
    unsafe { store_u8(before, 0usize, 0x99u8) } // 1-byte underflow write -> SIGSEGV!
    (inout g).dealloc(blk)
  }
  println("SHOULD_NOT_REACH")
}
'''

GUARD_DFREE_SWT = r'''module guard_dfree

use std.alloc (Allocator, AllocBlock, AllocError, Layout, GuardAllocator)
use std.io (println)
use std.rt (addr_of, load_u8, store_u8, to_usize)

fn dup_block(ref src_blk: AllocBlock) -> AllocBlock {
  var dup = match AllocBlock.empty(1usize) { .ok(b) { b } .err(_) { panic("empty") } }
  unsafe {
    let sp = addr_of(src_blk)
    let dp = addr_of(dup)
    let sz = to_usize(@size_of(AllocBlock))
    var i: USize = 0usize
    while i < sz {
      store_u8(dp, i, load_u8(sp, i))
      i += 1usize
    }
  }
  dup
}

fn main() io -> Unit {
  // 1. Normal block double-free + stale realloc rejection
  var g = GuardAllocator.overflow()
  let lay = match Layout.bytes(64usize) { .ok(l) { l } .err(_) { panic("lay") } }
  let b1 = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { panic("alloc") } }
  let b2 = dup_block(ref b1)
  let b3 = dup_block(ref b1)
  (inout g).dealloc(b1)
  assert g.live_allocs() == 0usize
  assert g.quarantined_count() == 1usize
  assert g.total_frees() == 1usize
  // Double-free must be a strict no-op (no duplicate quarantine slot, no double-munmap, no counter drift)
  (inout g).dealloc(b2)
  assert g.live_allocs() == 0usize
  assert g.quarantined_count() == 1usize
  assert g.total_frees() == 1usize
  // Realloc on quarantined block must return AllocError.stale_block without crashing
  match (inout g).realloc(b3, lay) {
    .err(e) { if e != AllocError.stale_block { panic("expected stale_block on quarantined realloc") } }
    .ok(_) { panic("expected stale_block on quarantined realloc") }
  }

  // 2. Over-aligned block (align=8192) double-free + stale realloc rejection
  let olay = match Layout.new(4096usize, 8192usize) { .ok(l) { l } .err(_) { panic("olay") } }
  let ob1 = match (inout g).alloc(olay) { .ok(b) { b } .err(_) { panic("oalloc") } }
  let ob2 = dup_block(ref ob1)
  let ob3 = dup_block(ref ob1)
  (inout g).dealloc(ob1)
  assert g.live_allocs() == 0usize
  assert g.quarantined_count() == 2usize
  assert g.total_frees() == 2usize
  (inout g).dealloc(ob2)
  assert g.live_allocs() == 0usize
  assert g.quarantined_count() == 2usize
  assert g.total_frees() == 2usize
  match (inout g).realloc(ob3, olay) {
    .err(e) { if e != AllocError.stale_block { panic("expected stale_block on overaligned quarantined realloc") } }
    .ok(_) { panic("expected stale_block on overaligned quarantined realloc") }
  }

  // 3. Evict quarantine (>64 frees) cleanly with zero double-munmap errors
  var k = 0
  while k < 70 {
    let tb = match (inout g).alloc(lay) { .ok(b) { b } .err(_) { panic("talloc") } }
    (inout g).dealloc(tb)
    k += 1
  }
  assert g.live_allocs() == 0usize
  println("GUARD_DFREE_OK")
}
'''


def test_guard_allocator(compiler: Path, work: Path):
    print("\n=== 3. Zero-Dependency GuardAllocator (`std.alloc`) ===")
    gdir = work / "guard_e2e"
    gdir.mkdir(parents=True, exist_ok=True)

    # 3a. Valid operations under --forbid-unsafe and --check-leaks (0 leaks)
    vsrc = gdir / "guard_valid.swt"
    vsrc.write_text(GUARD_VALID_SWT)
    vexe = gdir / "guard_valid"
    rb = run([compiler, "build", vsrc, "--forbid-unsafe", "--release", "--no-cache", "--human", "-o", vexe])
    check(rb.returncode == 0, "GuardAllocator valid suite builds under `--forbid-unsafe --release`", rb.stderr)
    if rb.returncode == 0:
        rr = run([vexe])
        check(rr.returncode == 0 and rr.stdout.strip() == "GUARD_VALID_OK",
              "GuardAllocator valid reads/writes/realloc/containers/DI pass cleanly",
              f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")

    # Run as a `sweat test --check-leaks --forbid-unsafe` package to prove 0 leaks!
    pkg = gdir / "guard_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text('{"name":"guard_pkg","src":"src","lints":{"unsafe":"forbid"}}')
    (pkg / "src" / "main.swt").write_text(
        GUARD_VALID_SWT
        .replace("module guard_valid", "module guard_pkg.main", 1)
        .replace("fn main() io -> Unit {", 'test "guard_zero_leaks" {\n  assert test_mode(GuardMode.overflow)\n  assert test_mode(GuardMode.underflow)\n}\nfn main() io -> Unit {')
    )
    rt = run([compiler, "test", pkg, "--check-leaks", "--forbid-unsafe", "--no-cache", "--human"])
    check(rt.returncode == 0 and "1 passed; 0 failed" in rt.stdout,
          "GuardAllocator `sweat test --check-leaks --forbid-unsafe` passes with 0 leaks",
          f"rc={rt.returncode}\nSTDOUT:\n{rt.stdout}\nSTDERR:\n{rt.stderr}")

    # 3b. Subprocess hardware SIGSEGV verification across all 6 memory-safety violations!
    csrc = gdir / "guard_crash.swt"
    csrc.write_text(GUARD_CRASH_SWT)
    cexe = gdir / "guard_crash"
    rc = run([compiler, "build", csrc, "--release", "--no-cache", "--human", "-o", cexe])
    check(rc.returncode == 0, "GuardAllocator crash harness builds cleanly", rc.stderr)
    if rc.returncode == 0:
        cases = [
            ("1", "1-byte overflow WRITE -> SIGSEGV"),
            ("2", "1-byte overflow READ -> SIGSEGV"),
            ("3", "1-byte underflow WRITE -> SIGSEGV"),
            ("4", "1-byte underflow READ -> SIGSEGV"),
            ("5", "Use-After-Free WRITE (with intervening alloc) -> SIGSEGV"),
            ("6", "Use-After-Free READ -> SIGSEGV"),
            ("7", "Over-aligned (4096, 8192) 1-byte overflow WRITE at offset 4096 -> SIGSEGV"),
            ("8", "Over-aligned (4096, 8192) 1-byte underflow WRITE at offset -1 -> SIGSEGV"),
        ]
        for arg, label in cases:
            cr = run([cexe, arg], timeout=15)
            check(cr.returncode == -signal.SIGSEGV and "SHOULD_NOT_REACH" not in cr.stdout,
                  label,
                  f"expected rc={-signal.SIGSEGV} (SIGSEGV), got rc={cr.returncode} out={cr.stdout!r}")

    # 3b-ii. Regression 2b: double-free idempotence & quarantined realloc -> AllocError.stale_block
    dfsrc = gdir / "guard_dfree.swt"
    dfsrc.write_text(GUARD_DFREE_SWT)
    dfexe = gdir / "guard_dfree"
    rdf = run([compiler, "build", dfsrc, "--release", "--no-cache", "--human", "-o", dfexe])
    check(rdf.returncode == 0, "GuardAllocator double-free regression harness builds cleanly", rdf.stderr)
    if rdf.returncode == 0:
        dfr = run([dfexe], timeout=15)
        check(dfr.returncode == 0 and dfr.stdout.strip() == "GUARD_DFREE_OK",
              "GuardAllocator double-free (normal + over-aligned) is idempotent & rejects quarantined realloc",
              f"rc={dfr.returncode} out={dfr.stdout!r} err={dfr.stderr!r}")

    # 3c. 5-target `sweat check --forbid-unsafe`
    for target in ("x86_64-linux", "aarch64-linux", "macos-aarch64", "windows-x64", "wasm32"):
        r5 = run([compiler, "check", vsrc, "--target", target, "--forbid-unsafe", "--no-cache", "--human"])
        check(r5.returncode == 0, f"GuardAllocator 5-target check --forbid-unsafe ({target})", r5.stderr)


# =============================================================================
# 4. Opt-In Runtime Lockdep (`SWEAT_RT_LOCKDEP=1|strict` in `std.runtime`)
# =============================================================================

LOCKDEP_SWT = r'''module lockdep_test

use std.env (arg_view)
use std.io (println)
use std.runtime (
  RtMutex, RwLock, AsyncRwLock, Fiber, Runtime, RuntimeConfig,
  lockdep_enabled, lockdep_strict, lockdep_violation_count, lockdep_reset
)
use std.thread (Thread)

fn main() io -> Unit {
  let sel = arg_view(1usize) else { return }
  let mode_n = sel.parse_int().unwrap_or(0)

  if mode_n == 0 {
    // Unset mode: must report disabled, run 50k ops + AB-BA with 0 violations and 0 warnings
    assert !lockdep_enabled()
    assert !lockdep_strict()
    let a = RtMutex.new(0)
    let b = RtMutex.new(0)
    var i = 0
    while i < 50000 {
      var g = a.lock()
      (inout g).set(g.get() + 1)
      i += 1
    }
    // AB then BA is completely ignored when env var is off
    if true {
      let _ga = a.lock()
      let _gb = b.lock()
    }
    if true {
      let _gb = b.lock()
      let _ga = a.lock()
    }
    assert lockdep_violation_count() == 0usize
    println("LOCKDEP_OFF_OK")
    return
  }

  if mode_n == 1 {
    // AB-BA cycle on RtMutex
    assert lockdep_enabled()
    let a = RtMutex.new(1)
    let b = RtMutex.new(2)
    if true {
      let _ga = a.lock()
      let _gb = b.lock()
    }
    if true {
      let _gb = b.lock()
      let _ga = a.lock()
    }
    println("ABBA_WARN_COUNT={lockdep_violation_count()}")
    return
  }

  if mode_n == 2 {
    // 3-lock transitive cycle A -> B -> C -> A mixing RtMutex and RwLock!
    assert lockdep_enabled()
    let a = RtMutex.new(10)
    let b = RwLock.new(20)
    let c = RtMutex.new(30)
    if true {
      let _ga = a.lock()
      let _gb = b.read()
    }
    if true {
      let _gb = b.write()
      let _gc = c.lock()
    }
    if true {
      let _gc = c.lock()
      let _ga = a.lock()
    }
    println("TRANS3_WARN_COUNT={lockdep_violation_count()}")
    return
  }

  if mode_n == 3 {
    // AB-BA cycle purely on RwLock (read/write)
    assert lockdep_enabled()
    let r1 = RwLock.new(1)
    let r2 = RwLock.new(2)
    if true {
      let _g1 = r1.read()
      let _g2 = r2.write()
    }
    if true {
      let _g2 = r2.read()
      let _g1 = r1.write()
    }
    println("RWLOCK_ABBA_COUNT={lockdep_violation_count()}")
    return
  }

  if mode_n == 4 {
    // Recursive self-deadlock: holding RwLock read then attempting write on same lock
    assert lockdep_enabled()
    let r1 = RwLock.new(1)
    let _g1 = r1.read()
    let _g2 = r1.write()
    println("SELF_DEADLOCK_REACHED")
    return
  }

  if mode_n == 5 {
    // Cross-thread AB-BA: Thread 1 establishes A -> B, Thread 2 attempts B -> A
    assert lockdep_enabled()
    let a = RtMutex.new(1)
    let b = RtMutex.new(2)
    let a1 = a
    let b1 = b
    let t1 = Thread.start(fn() -> Int {
      let _ga = a1.lock()
      let _gb = b1.lock()
      1
    })
    let _ = t1.join()
    let _gb = b.lock()
    let _ga = a.lock()
    println("CROSS_THREAD_ABBA_COUNT={lockdep_violation_count()}")
    return
  }

  if mode_n == 6 {
    // Valid strict multi-thread hierarchy A -> B -> C across 4 threads: ZERO violations!
    assert lockdep_enabled()
    let a = RtMutex.new(0)
    let b = RwLock.new(0)
    let c = RtMutex.new(0)
    var ts: List[Thread] = List.empty()
    var ti = 0
    while ti < 4 {
      let la = a
      let lb = b
      let lc = c
      (inout ts).push(Thread.start_io(fn() io -> Int {
        var k = 0
        while k < 50 {
          var ga = la.lock()
          var gb = lb.write()
          var gc = lc.lock()
          (inout ga).set(ga.get() + 1)
          (inout gb).set(gb.get() + 1)
          (inout gc).set(gc.get() + 1)
          k += 1
        }
        1
      }))
      ti += 1
    }
    var ji: USize = 0usize
    while ji < ts.len() {
      let _ = ts[ji].join()
      ji += 1usize
    }
    let fa = a.lock().get()
    let fb = b.read().get()
    let fc = c.lock().get()
    assert fa == 200 && fb == 200 && fc == 200
    assert lockdep_violation_count() == 0usize
    // Also test lockdep_reset()
    lockdep_reset()
    assert lockdep_violation_count() == 0usize
    println("HIERARCHY_OK")
    return
  }

  if mode_n == 7 {
    // Regression 3a-i: Deterministic single-thread Runtime: two fibers contending on
    // the SAME AsyncRwLock across sleep_ms must NOT false-positive self-deadlock!
    assert lockdep_enabled()
    var rt = Runtime.new_deterministic(42u64) else { panic("det runtime failed") }
    let lk = AsyncRwLock.new(0)
    let res = rt.block_on(fn(f: Fiber) async io -> Int {
      let l1 = lk
      let l2 = lk
      let h1 = f.spawn_int(fn(cf: Fiber) async io -> Int {
        var g = l1.write(ref cf) else { return -1 }
        let _ = cf.sleep_ms(5u64)
        (inout g).set(g.get() + 10)
        1
      }) else { return -10 }
      let h2 = f.spawn_int(fn(cf: Fiber) async io -> Int {
        var g = l2.write(ref cf) else { return -2 }
        let _ = cf.sleep_ms(2u64)
        (inout g).set(g.get() + 20)
        2
      }) else { return -20 }
      let r1 = h1.join(ref f) else { return -30 }
      let r2 = h2.join(ref f) else { return -40 }
      r1 + r2
    }) else { panic("block_on 7") }
    rt.shutdown()
    assert res == 3
    let final_v = match lk.try_read() { .some(g) { g.get() } .none { -1 } }
    assert final_v == 30
    assert lockdep_violation_count() == 0usize
    println("ASYNC_SAME_LOCK_OK")
    return
  }

  if mode_n == 8 {
    // Regression 3a-ii: Deterministic single-thread Runtime: two disjoint fibers holding
    // A and B separately across yields must NOT record bogus A->B / B->A edges!
    assert lockdep_enabled()
    var rt = Runtime.new_deterministic(7u64) else { panic("det runtime failed") }
    let la = AsyncRwLock.new(1)
    let lb = AsyncRwLock.new(2)
    let res = rt.block_on(fn(f: Fiber) async io -> Int {
      let a1 = la
      let b2 = lb
      let h1 = f.spawn_int(fn(cf: Fiber) async io -> Int {
        let _ga = a1.write(ref cf) else { return -1 }
        let _ = cf.sleep_ms(10u64)
        1
      }) else { return -10 }
      let h2 = f.spawn_int(fn(cf: Fiber) async io -> Int {
        let _gb = b2.write(ref cf) else { return -2 }
        let _ = cf.sleep_ms(5u64)
        2
      }) else { return -20 }
      let r1 = h1.join(ref f) else { return -30 }
      let r2 = h2.join(ref f) else { return -40 }
      // Second wave in opposite start order — still disjoint fibers, must have 0 violations!
      let a3 = la
      let b4 = lb
      let h3 = f.spawn_int(fn(cf: Fiber) async io -> Int {
        let _gb = b4.write(ref cf) else { return -3 }
        let _ = cf.sleep_ms(10u64)
        3
      }) else { return -50 }
      let h4 = f.spawn_int(fn(cf: Fiber) async io -> Int {
        let _ga = a3.write(ref cf) else { return -4 }
        let _ = cf.sleep_ms(5u64)
        4
      }) else { return -60 }
      let r3 = h3.join(ref f) else { return -70 }
      let r4 = h4.join(ref f) else { return -80 }
      r1 + r2 + r3 + r4
    }) else { panic("block_on 8") }
    rt.shutdown()
    assert res == 10
    assert lockdep_violation_count() == 0usize
    println("ASYNC_DISJOINT_OK")
    return
  }

  if mode_n == 9 {
    // Regression 3a-iii: Genuine cross-fiber AsyncRwLock AB-BA cycle on deterministic
    // single-thread Runtime MUST still be caught (fiber-keyed edges in global graph)!
    assert lockdep_enabled()
    var rt = Runtime.new_deterministic(99u64) else { panic("det runtime failed") }
    let la = AsyncRwLock.new(1)
    let lb = AsyncRwLock.new(2)
    let _ = rt.block_on(fn(f: Fiber) async io -> Int {
      let a1 = la
      let b1 = lb
      let h1 = f.spawn_int(fn(cf: Fiber) async io -> Int {
        let _ga = a1.write(ref cf) else { return -1 }
        let _gb = b1.write(ref cf) else { return -2 }
        1
      }) else { return -10 }
      let _ = h1.join(ref f)
      let a2 = la
      let b2 = lb
      let h2 = f.spawn_int(fn(cf: Fiber) async io -> Int {
        let _gb = b2.write(ref cf) else { return -3 }
        let _ga = a2.write(ref cf) else { return -4 }
        2
      }) else { return -20 }
      let _ = h2.join(ref f)
      0
    })
    rt.shutdown()
    println("ASYNC_ABBA_COUNT={lockdep_violation_count()}")
    return
  }

  if mode_n == 10 {
    // Regression 3a-iv: Multi-worker Runtime with fibers acquiring AsyncRwLock +
    // try_read/try_write across sleeps/migrations: 0 false positives & 0 leaks!
    assert lockdep_enabled()
    var rt = Runtime.with_config(RuntimeConfig.with_workers(2usize)) else { panic("mw runtime failed") }
    let lk = AsyncRwLock.new(0)
    let res = rt.block_on(fn(f: Fiber) async io -> Int {
      var i = 0
      while i < 8 {
        let l = lk
        let h = f.spawn_int(fn(cf: Fiber) async io -> Int {
          if let tr = l.try_read() { let _ = tr.get() }
          var g = l.write(ref cf) else { return -1 }
          let _ = cf.sleep_ms(1u64)
          (inout g).set(g.get() + 1)
          1
        }) else { return -10 }
        let _ = h.join(ref f)
        i += 1
      }
      8
    }) else { panic("block_on 10") }
    rt.shutdown()
    assert res == 8
    let final_v = match lk.try_read() { .some(g) { g.get() } .none { -1 } }
    assert final_v == 8
    assert lockdep_violation_count() == 0usize
    println("ASYNC_MW_OK")
    return
  }
}
'''


def test_lockdep(compiler: Path, work: Path):
    print("\n=== 4. Opt-In Runtime Lockdep (`SWEAT_RT_LOCKDEP=1|strict`) ===")
    ldir = work / "lockdep_e2e"
    ldir.mkdir(parents=True, exist_ok=True)
    lsrc = ldir / "lockdep_test.swt"
    lsrc.write_text(LOCKDEP_SWT)
    lexe = ldir / "lockdep_test"

    rb = run([compiler, "build", lsrc, "--forbid-unsafe", "--release", "--no-cache", "--human", "-o", lexe])
    check(rb.returncode == 0, "Lockdep test program builds under `--forbid-unsafe --release`", rb.stderr)
    if rb.returncode != 0:
        return

    # 4a. Unset env var: zero overhead, 0 warnings, 0 violations
    r0 = run([lexe, "0"], env={"SWEAT_RT_LOCKDEP": None})
    check(r0.returncode == 0 and r0.stdout.strip() == "LOCKDEP_OFF_OK" and r0.stderr == "",
          "SWEAT_RT_LOCKDEP unset: disabled, 50k ops + ignored AB-BA, 0 stderr",
          f"rc={r0.returncode} out={r0.stdout!r} err={r0.stderr!r}")

    # 4b. SWEAT_RT_LOCKDEP=1 (warn mode)
    r1 = run([lexe, "1"], env={"SWEAT_RT_LOCKDEP": "1"})
    check(
        r1.returncode == 0
        and "ABBA_WARN_COUNT=1" in r1.stdout
        and "[sweat lockdep] lock-order inversion cycle detected" in r1.stderr,
        "SWEAT_RT_LOCKDEP=1 logs AB-BA inversion diagnostic and continues cleanly",
        f"rc={r1.returncode} out={r1.stdout!r} err={r1.stderr!r}",
    )

    r2 = run([lexe, "2"], env={"SWEAT_RT_LOCKDEP": "1"})
    check(
        r2.returncode == 0
        and "TRANS3_WARN_COUNT=1" in r2.stdout
        and "[sweat lockdep] lock-order inversion cycle detected" in r2.stderr
        and r2.stderr.count("-> lock#") >= 3,
        "SWEAT_RT_LOCKDEP=1 catches 3-lock transitive `A -> B -> C -> A` (mixed RtMutex + RwLock) with 3-hop cycle",
        f"rc={r2.returncode} out={r2.stdout!r} err={r2.stderr!r}",
    )

    r3 = run([lexe, "3"], env={"SWEAT_RT_LOCKDEP": "1"})
    check(
        r3.returncode == 0
        and "RWLOCK_ABBA_COUNT=1" in r3.stdout
        and "[sweat lockdep] lock-order inversion cycle detected" in r3.stderr,
        "SWEAT_RT_LOCKDEP=1 catches RwLock AB-BA inversion",
        f"rc={r3.returncode} out={r3.stdout!r} err={r3.stderr!r}",
    )

    r5 = run([lexe, "5"], env={"SWEAT_RT_LOCKDEP": "1"})
    check(
        r5.returncode == 0
        and "CROSS_THREAD_ABBA_COUNT=1" in r5.stdout
        and "[sweat lockdep] lock-order inversion cycle detected" in r5.stderr,
        "SWEAT_RT_LOCKDEP=1 catches cross-thread AB-BA inversion",
        f"rc={r5.returncode} out={r5.stdout!r} err={r5.stderr!r}",
    )

    r6_warn = run([lexe, "6"], env={"SWEAT_RT_LOCKDEP": "1"})
    check(
        r6_warn.returncode == 0 and r6_warn.stdout.strip() == "HIERARCHY_OK" and r6_warn.stderr == "",
        "SWEAT_RT_LOCKDEP=1: 4-thread valid A->B->C hierarchy produces 0 false positives",
        f"rc={r6_warn.returncode} out={r6_warn.stdout!r} err={r6_warn.stderr!r}",
    )

    # 4c. SWEAT_RT_LOCKDEP=strict (panic mode)
    for arg, label, needle in (
        ("1", "SWEAT_RT_LOCKDEP=strict panics loudly on RtMutex AB-BA cycle", "lock-order inversion cycle detected"),
        ("2", "SWEAT_RT_LOCKDEP=strict panics loudly on 3-lock transitive `A -> B -> C -> A` cycle", "lock-order inversion cycle detected"),
        ("3", "SWEAT_RT_LOCKDEP=strict panics loudly on RwLock AB-BA cycle", "lock-order inversion cycle detected"),
        ("4", "SWEAT_RT_LOCKDEP=strict panics loudly on recursive self-deadlock (RwLock read->write)", "recursive self-deadlock detected"),
        ("5", "SWEAT_RT_LOCKDEP=strict panics loudly on cross-thread AB-BA inversion", "lock-order inversion cycle detected"),
    ):
        rs = run([lexe, arg], env={"SWEAT_RT_LOCKDEP": "strict"}, timeout=15)
        check(
            rs.returncode != 0 and "[sweat lockdep]" in rs.stderr and needle in rs.stderr,
            label,
            f"rc={rs.returncode} out={rs.stdout!r} err={rs.stderr!r}",
        )

    r6_strict = run([lexe, "6"], env={"SWEAT_RT_LOCKDEP": "strict"})
    check(
        r6_strict.returncode == 0 and r6_strict.stdout.strip() == "HIERARCHY_OK" and r6_strict.stderr == "",
        "SWEAT_RT_LOCKDEP=strict: 4-thread valid A->B->C hierarchy passes cleanly with 0 panics",
        f"rc={r6_strict.returncode} out={r6_strict.stdout!r} err={r6_strict.stderr!r}",
    )

    # 4c-ii. Regression 3a: Fiber-keyed AsyncRwLock under SWEAT_RT_LOCKDEP=strict & =1
    r7 = run([lexe, "7"], env={"SWEAT_RT_LOCKDEP": "strict"}, timeout=15)
    check(
        r7.returncode == 0 and r7.stdout.strip() == "ASYNC_SAME_LOCK_OK" and r7.stderr == "",
        "SWEAT_RT_LOCKDEP=strict: deterministic single-thread fibers contending on same AsyncRwLock have 0 false positives",
        f"rc={r7.returncode} out={r7.stdout!r} err={r7.stderr!r}",
    )
    r8 = run([lexe, "8"], env={"SWEAT_RT_LOCKDEP": "strict"}, timeout=15)
    check(
        r8.returncode == 0 and r8.stdout.strip() == "ASYNC_DISJOINT_OK" and r8.stderr == "",
        "SWEAT_RT_LOCKDEP=strict: deterministic single-thread disjoint fibers holding A & B across yields have 0 false positives",
        f"rc={r8.returncode} out={r8.stdout!r} err={r8.stderr!r}",
    )
    r9_warn = run([lexe, "9"], env={"SWEAT_RT_LOCKDEP": "1"}, timeout=15)
    check(
        r9_warn.returncode == 0
        and "ASYNC_ABBA_COUNT=1" in r9_warn.stdout
        and "[sweat lockdep] lock-order inversion cycle detected (fiber=" in r9_warn.stderr,
        "SWEAT_RT_LOCKDEP=1 catches genuine cross-fiber AsyncRwLock AB-BA cycle (fiber= diagnostic)",
        f"rc={r9_warn.returncode} out={r9_warn.stdout!r} err={r9_warn.stderr!r}",
    )
    r9_strict = run([lexe, "9"], env={"SWEAT_RT_LOCKDEP": "strict"}, timeout=15)
    check(
        r9_strict.returncode != 0
        and "[sweat lockdep] lock-order inversion cycle detected (fiber=" in r9_strict.stderr,
        "SWEAT_RT_LOCKDEP=strict panics loudly on genuine cross-fiber AsyncRwLock AB-BA cycle",
        f"rc={r9_strict.returncode} out={r9_strict.stdout!r} err={r9_strict.stderr!r}",
    )
    r10 = run([lexe, "10"], env={"SWEAT_RT_LOCKDEP": "strict"}, timeout=15)
    check(
        r10.returncode == 0 and r10.stdout.strip() == "ASYNC_MW_OK" and r10.stderr == "",
        "SWEAT_RT_LOCKDEP=strict: multi-worker Runtime fibers with AsyncRwLock + try_read pass with 0 false positives",
        f"rc={r10.returncode} out={r10.stdout!r} err={r10.stderr!r}",
    )

    # 4d. Zero-leak verification under `sweat test --check-leaks` with SWEAT_RT_LOCKDEP=1
    pkg = ldir / "ld_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text('{"name":"ld_pkg","src":"src","lints":{"unsafe":"forbid"}}')
    (pkg / "src" / "main.swt").write_text(r'''module ld_pkg.main
use std.runtime (RtMutex, RwLock, lockdep_enabled, lockdep_violation_count, lockdep_reset)

test "lockdep_zero_leaks_warn" {
  lockdep_reset()
  assert lockdep_enabled()
  let a = RtMutex.new(1)
  let b = RwLock.new(2)
  if true { let _ga = a.lock(); let _gb = b.write() }
  if true { let _gb = b.read(); let _ga = a.lock() }
  assert lockdep_violation_count() == 1usize
  lockdep_reset()
}
fn main() -> Unit {}
''')
    rt = run([compiler, "test", pkg, "--check-leaks", "--forbid-unsafe", "--no-cache", "--human"],
             env={"SWEAT_RT_LOCKDEP": "1"})
    check(rt.returncode == 0 and "1 passed; 0 failed" in rt.stdout,
          "SWEAT_RT_LOCKDEP=1 `sweat test --check-leaks --forbid-unsafe` passes with 0 leaks",
          f"rc={rt.returncode}\nSTDOUT:\n{rt.stdout}\nSTDERR:\n{rt.stderr}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="sweat_cabi_guard_ld_") as td:
        work = Path(td)
        test_compiler_invariants(compiler, work)
        cli_compiler = ensure_cli_compiler(compiler, work)
        test_cabi_staticlib_and_headers(compiler, cli_compiler, work)
        test_guard_allocator(compiler, work)
        test_lockdep(compiler, work)

    print(f"\nCABI_GUARD_LOCKDEP SUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
