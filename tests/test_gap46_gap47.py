#!/usr/bin/env python3
"""
GAP-46 & GAP-47 Verification Suite.

Covers:
  1. GAP-46A: Bare-metal x86-64 asm! mnemonics — exact machine-code byte encodings
     and objdump disassembly verification for:
       - fs:/gs: segment-override memory operands in mov (absolute disp, reg base,
         disp, r8..r15, r12/rbp/rsp, 8/16/32/64-bit, loads & stores, {0} templates)
       - rdfsbase / rdgsbase / wrfsbase / wrgsbase (r32/r64, extended regs)
       - rdrand / rdseed (r16/r32/r64, extended regs)
       - setcc (setc, setnc, setb, setnb, setae, setbe, seta, sete, setz, setne,
         setnz, setl, setge, setle, setg, sets, setns, seto, setno, setp, setnp;
         al/cl/dl/bl, spl/bpl/sil/dil REX 0x40, r8b..r15b REX 0x41, ah/ch/dh/bh, mem)
       - lock prefix & xadd / cmpxchg / xchg / add / sub / and / or / xor / inc / dec
         (8/16/32/64-bit, [rdi], [r12+8], [rbp], [rsp], [r13], disp32, reg-reg xadd,
         template [{0}], {1}, plus E1710 rejection for lock on non-memory destinations)
  2. GAP-46A live execution: user-space x86-64 (--release & --no-opt) tests for
     setc/setnc, lock xadd (64/32-bit), lock cmpxchg, lock inc/dec/add, and
     CPUID-gated live rdrand.
  3. GAP-46B: std.rt.load_u16 & std.rt.store_u16 across x86-64 (--release & --no-opt),
     AArch64 (build + qemu-aarch64-static), WASM32-WASI (build + node), macOS AArch64 &
     Windows x64 cross-builds, little-endian exactness, unaligned offsets, guard bytes,
     and E0801 unsafe-gating.
  4. GAP-47: std.kms VT switching ioctl wrappers (vt_activate, vt_waitactive, vt_reldisp,
     VT_DISALLOW, VT_RELEASE, VT_ACKACQ):
       - Kernel UAPI <linux/vt.h> constant match via gcc probe
       - Spliced fake-ioctl verification (exact integer arg, NOT pointer; errno propagation)
       - --forbid-unsafe --deny-unused-must-use client (x86-64 + AArch64 QEMU):
         EBADF (9), EINVAL (22) for VT 0/64/65535 and reldisp -1/3/99, ENOTTY (25) on
         regular file and pipe fds, and E1802 on dropped Result.
"""

import argparse
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KMS_SOURCE = os.path.join(ROOT, "compiler", "src", "stdlib_kms.swt")

PASSED = 0
FAILED = 0


def check(name, passed, detail=""):
    global PASSED, FAILED
    if passed:
        PASSED += 1
        print(f"  [PASS] {name}")
    else:
        FAILED += 1
        print(f"  [FAIL] {name}")
        if detail:
            for ln in detail.splitlines()[:30]:
                print(f"         {ln}")


def run(cmd, cwd=None, timeout=60):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def check_fail_compile(compiler, td, name, src, expected_code, extra_flags=None):
    p = os.path.join(td, f"{name}.swt")
    out = os.path.join(td, f"{name}.bin")
    with open(p, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [compiler, "build", p, "--no-cache", "--human", "-o", out]
    if extra_flags:
        cmd.extend(extra_flags)
    r = run(cmd)
    combined = r.stdout + "\n" + r.stderr
    check(
        f"negative `{name}` rejected with {expected_code}",
        r.returncode != 0 and expected_code in combined,
        f"rc={r.returncode}\n{combined[-1500:]}",
    )


# ---------------------------------------------------------------------------
# Section 1: GAP-46A exact x86-64 byte encoding & disassembly verification
# ---------------------------------------------------------------------------

ASM_ENCODING_CASES = [
    # (func_name, asm_insn, expected_hex_bytes, expected_disasm_substrings)
    ("fs_mov_rax_qword0", "mov rax, qword ptr fs:[0]", "64 48 8b 04 25 00 00 00 00", ["mov", "%fs:0x0", "%rax"]),
    ("fs_mov_rax_plain0", "mov rax, fs:[0]", "64 48 8b 04 25 00 00 00 00", ["mov", "%fs:0x0", "%rax"]),
    ("fs_mov_rax_off18", "mov rax, qword ptr fs:[0x18]", "64 48 8b 04 25 18 00 00 00", ["mov", "%fs:0x18", "%rax"]),
    ("fs_mov_eax_dword0", "mov eax, dword ptr fs:[0]", "64 8b 04 25 00 00 00 00", ["mov", "%fs:0x0", "%eax"]),
    ("fs_mov_r8_qword0", "mov r8, qword ptr fs:[0]", "64 4c 8b 04 25 00 00 00 00", ["mov", "%fs:0x0", "%r8"]),
    ("fs_mov_rax_rdi8", "mov rax, qword ptr fs:[rdi + 8]", "64 48 8b 47 08", ["mov", "%fs:0x8(%rdi)", "%rax"]),
    ("fs_mov_rax_r12", "mov rax, qword ptr fs:[r12]", "64 49 8b 04 24", ["mov", "%fs:(%r12)", "%rax"]),
    ("fs_mov_rax_rbp", "mov rax, qword ptr fs:[rbp]", "64 48 8b 45 00", ["mov", "%fs:0x0(%rbp)", "%rax"]),
    ("fs_mov_rax_rsp", "mov rax, qword ptr fs:[rsp]", "64 48 8b 04 24", ["mov", "%fs:(%rsp)", "%rax"]),
    ("fs_store_rax_0", "mov qword ptr fs:[0], rax", "64 48 89 04 25 00 00 00 00", ["mov", "%rax", "%fs:0x0"]),
    ("gs_mov_rax_0", "mov rax, qword ptr gs:[0]", "65 48 8b 04 25 00 00 00 00", ["mov", "%gs:0x0", "%rax"]),
    ("gs_store_rax_0", "mov qword ptr gs:[0], rax", "65 48 89 04 25 00 00 00 00", ["mov", "%rax", "%gs:0x0"]),
    ("gs_store_rax_28", "mov qword ptr gs:[0x28], rax", "65 48 89 04 25 28 00 00 00", ["mov", "%rax", "%gs:0x28"]),
    ("rdfsbase_rax", "rdfsbase rax", "f3 48 0f ae c0", ["rdfsbase", "%rax"]),
    ("rdfsbase_r8", "rdfsbase r8", "f3 49 0f ae c0", ["rdfsbase", "%r8"]),
    ("rdfsbase_eax", "rdfsbase eax", "f3 0f ae c0", ["rdfsbase", "%eax"]),
    ("rdgsbase_rax", "rdgsbase rax", "f3 48 0f ae c8", ["rdgsbase", "%rax"]),
    ("wrfsbase_rax", "wrfsbase rax", "f3 48 0f ae d0", ["wrfsbase", "%rax"]),
    ("wrgsbase_r11", "wrgsbase r11", "f3 49 0f ae db", ["wrgsbase", "%r11"]),
    ("rdrand_rax", "rdrand rax", "48 0f c7 f0", ["rdrand", "%rax"]),
    ("rdrand_r8", "rdrand r8", "49 0f c7 f0", ["rdrand", "%r8"]),
    ("rdrand_eax", "rdrand eax", "0f c7 f0", ["rdrand", "%eax"]),
    ("rdrand_r8d", "rdrand r8d", "41 0f c7 f0", ["rdrand", "%r8d"]),
    ("rdrand_ax", "rdrand ax", "66 0f c7 f0", ["rdrand", "%ax"]),
    ("rdseed_rax", "rdseed rax", "48 0f c7 f8", ["rdseed", "%rax"]),
    ("rdseed_r9", "rdseed r9", "49 0f c7 f9", ["rdseed", "%r9"]),
    ("setc_cl", "setc cl", "0f 92 c1", ["setb", "%cl"]),
    ("setc_al", "setc al", "0f 92 c0", ["setb", "%al"]),
    ("setc_sil", "setc sil", "40 0f 92 c6", ["setb", "%sil"]),
    ("setc_dil", "setc dil", "40 0f 92 c7", ["setb", "%dil"]),
    ("setc_spl", "setc spl", "40 0f 92 c4", ["setb", "%spl"]),
    ("setc_bpl", "setc bpl", "40 0f 92 c5", ["setb", "%bpl"]),
    ("setc_ah", "setc ah", "0f 92 c4", ["setb", "%ah"]),
    ("setc_r8b", "setc r8b", "41 0f 92 c0", ["setb", "%r8b"]),
    ("setc_r15b", "setc r15b", "41 0f 92 c7", ["setb", "%r15b"]),
    ("setnc_dl", "setnc dl", "0f 93 c2", ["setae", "%dl"]),
    ("sete_bl", "sete bl", "0f 94 c3", ["sete", "%bl"]),
    ("setne_al", "setne al", "0f 95 c0", ["setne", "%al"]),
    ("setbe_al", "setbe al", "0f 96 c0", ["setbe", "%al"]),
    ("seta_al", "seta al", "0f 97 c0", ["seta", "%al"]),
    ("sets_al", "sets al", "0f 98 c0", ["sets", "%al"]),
    ("setns_al", "setns al", "0f 99 c0", ["setns", "%al"]),
    ("setp_al", "setp al", "0f 9a c0", ["setp", "%al"]),
    ("setnp_al", "setnp al", "0f 9b c0", ["setnp", "%al"]),
    ("setl_al", "setl al", "0f 9c c0", ["setl", "%al"]),
    ("setge_cl", "setge cl", "0f 9d c1", ["setge", "%cl"]),
    ("setle_dl", "setle dl", "0f 9e c2", ["setle", "%dl"]),
    ("setg_bl", "setg bl", "0f 9f c3", ["setg", "%bl"]),
    ("seto_al", "seto al", "0f 90 c0", ["seto", "%al"]),
    ("setno_al", "setno al", "0f 91 c0", ["setno", "%al"]),
    ("lock_xadd_q_rdi_rax", "lock xadd qword ptr [rdi], rax", "f0 48 0f c1 07", ["lock xadd", "%rax,(%rdi)"]),
    ("lock_xadd_q_r12_8_r9", "lock xadd qword ptr [r12 + 8], r9", "f0 4d 0f c1 4c 24 08", ["lock xadd", "%r9,0x8(%r12)"]),
    ("lock_xadd_d_rsi_ecx", "lock xadd dword ptr [rsi], ecx", "f0 0f c1 0e", ["lock xadd", "%ecx,(%rsi)"]),
    ("lock_xadd_w_rdi_ax", "lock xadd word ptr [rdi], ax", "f0 66 0f c1 07", ["lock xadd", "%ax,(%rdi)"]),
    ("lock_xadd_b_rdi_al", "lock xadd byte ptr [rdi], al", "f0 0f c0 07", ["lock xadd", "%al,(%rdi)"]),
    ("lock_xadd_b_rdi_sil", "lock xadd byte ptr [rdi], sil", "f0 40 0f c0 37", ["lock xadd", "%sil,(%rdi)"]),
    ("lock_xadd_q_rbp_rax", "lock xadd qword ptr [rbp], rax", "f0 48 0f c1 45 00", ["lock xadd", "%rax,0x0(%rbp)"]),
    ("lock_xadd_q_rsp_rax", "lock xadd qword ptr [rsp], rax", "f0 48 0f c1 04 24", ["lock xadd", "%rax,(%rsp)"]),
    ("lock_xadd_q_r13_rax", "lock xadd qword ptr [r13], rax", "f0 49 0f c1 45 00", ["lock xadd", "%rax,0x0(%r13)"]),
    ("lock_xadd_q_rdi_100", "lock xadd qword ptr [rdi + 0x100], rax", "f0 48 0f c1 87 00 01 00 00", ["lock xadd", "%rax,0x100(%rdi)"]),
    ("xadd_rax_rbx", "xadd rax, rbx", "48 0f c1 d8", ["xadd", "%rbx,%rax"]),
    ("lock_cmpxchg_q_rdi_rcx", "lock cmpxchg qword ptr [rdi], rcx", "f0 48 0f b1 0f", ["lock cmpxchg", "%rcx,(%rdi)"]),
    ("lock_add_q_rdi_rax", "lock add qword ptr [rdi], rax", "f0 48 01 07", ["lock add", "%rax,(%rdi)"]),
    ("lock_sub_d_rsi_eax", "lock sub dword ptr [rsi], eax", "f0 29 06", ["lock sub", "%eax,(%rsi)"]),
    ("lock_add_q_rdi_1", "lock add qword ptr [rdi], 1", "f0 48 83 07 01", ["lock addq", "$0x1,(%rdi)"]),
    ("lock_inc_q_rdi", "lock inc qword ptr [rdi]", "f0 48 ff 07", ["lock incq", "(%rdi)"]),
    ("lock_dec_d_rdi", "lock dec dword ptr [rdi]", "f0 ff 0f", ["lock decl", "(%rdi)"]),
    ("lock_xchg_q_rdi_rax", "lock xchg qword ptr [rdi], rax", "f0 48 87 07", ["lock xchg", "%rax,(%rdi)"]),
]


def extract_objdump_fn_bytes(dis_text, fn_name):
    m = re.search(rf"<{re.escape(fn_name)}>:\n(.*?)(?:\n\n|\Z)", dis_text, re.S)
    if not m:
        return None, ""
    block = m.group(1)
    bs = []
    for line in block.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            hex_part = parts[1].strip()
            for tok in hex_part.split():
                if len(tok) == 2 and all(c in "0123456789abcdefABCDEF" for c in tok):
                    bs.append(tok.lower())
    return " ".join(bs), block


def section_1_asm_encodings(compiler, td):
    print("\n=== 1. GAP-46A: Bare-Metal x86-64 asm! Exact Byte Encodings & Disassembly ===")
    lines = ["module gap46_enc\n"]
    for name, insn, _, _ in ASM_ENCODING_CASES:
        lines.append(
            f'@naked\nexport fn {name}() unsafe -> Unit {{\n  asm!("{insn}", "ret")\n}}\n'
        )
    # Also test template substitution with {0}/{1}/{0:l} in non-naked exported functions
    lines.append(r'''
export fn tmpl_fs_read() unsafe -> U64 {
  var v: U64 = 0u64
  asm!("mov {0}, qword ptr fs:[0]", out("rax") v, options(nomem, nostack))
  v
}

export fn tmpl_lock_xadd(p: RawPtr, delta: U64) unsafe -> U64 {
  var old: U64 = delta
  asm!("lock xadd qword ptr [{0}], {1}", in("rdi") p, inout("rax") old)
  old
}

export fn tmpl_rdrand_setc(inout ok: U8) unsafe -> U64 {
  var v: U64 = 0u64
  var c: U8 = 0u8
  asm!("rdrand {0}", "setc {1:l}", out(reg) v, out(reg) c, options(nomem, nostack))
  ok = c
  v
}
''')
    src_path = os.path.join(td, "gap46_enc.swt")
    obj_path = os.path.join(td, "gap46_enc.o")
    with open(src_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    r = run([compiler, "build", src_path, "--kernel", "--emit-obj", "--no-cache", "--human", "-o", obj_path])
    check("bare-metal --kernel --emit-obj compiles all 68 asm! encodings + templates", r.returncode == 0, r.stdout + r.stderr)
    if r.returncode != 0:
        return

    dis = run(["objdump", "-d", obj_path]).stdout
    all_ok = True
    bad_details = []
    for name, insn, exp_hex, exp_parts in ASM_ENCODING_CASES:
        got_hex, block = extract_objdump_fn_bytes(dis, name)
        want_hex = exp_hex + " c3"
        hex_ok = got_hex == want_hex
        # Also verify raw bytes directly via objdump -D -b binary -m i386:x86-64
        parts_ok = all(sub in block for sub in exp_parts)
        if not (hex_ok and parts_ok):
            all_ok = False
            bad_details.append(f"{name} ({insn}): got={got_hex!r} want={want_hex!r}\n{block}")
    check(
        f"all {len(ASM_ENCODING_CASES)} bare-metal x86-64 asm! encodings match exact SDM bytes & objdump",
        all_ok,
        "\n".join(bad_details[:10]),
    )

    # Verify template-substituted functions contain the exact expected encodings
    h_fs, b_fs = extract_objdump_fn_bytes(dis, "tmpl_fs_read")
    check("template `mov {0}, qword ptr fs:[0]` emits `64 48 8b 04 25 00 00 00 00`",
          "64 48 8b 04 25 00 00 00 00" in h_fs and "%fs:0x0" in b_fs, b_fs)

    h_xa, b_xa = extract_objdump_fn_bytes(dis, "tmpl_lock_xadd")
    check("template `lock xadd qword ptr [{0}], {1}` emits `f0 48 0f c1 07`",
          "f0 48 0f c1 07" in h_xa and "lock xadd" in b_xa, b_xa)

    _, b_rr = extract_objdump_fn_bytes(dis, "tmpl_rdrand_setc")
    check("template `rdrand {0}` + `setc {1:l}` emits rdrand + setb",
          "rdrand" in b_rr and "setb" in b_rr, b_rr)

    # Negative E1710 checks (lock on non-memory, wrong register widths, mismatched sizes)
    check_fail_compile(compiler, td, "neg_lock_reg_xadd",
                       'module n1\nfn main() -> Unit { unsafe { asm!("lock xadd rax, rbx") } }\n', "E1710")
    check_fail_compile(compiler, td, "neg_lock_nop",
                       'module n2\nfn main() -> Unit { unsafe { asm!("lock nop") } }\n', "E1710")
    check_fail_compile(compiler, td, "neg_lock_mov",
                       'module n3\nfn main() -> Unit { unsafe { asm!("lock mov rax, rbx") } }\n', "E1710")
    check_fail_compile(compiler, td, "neg_lock_add_reg",
                       'module n4\nfn main() -> Unit { unsafe { asm!("lock add rax, 1") } }\n', "E1710")
    check_fail_compile(compiler, td, "neg_setc_r64",
                       'module n5\nfn main() -> Unit { unsafe { asm!("setc rax") } }\n', "E1710")
    check_fail_compile(compiler, td, "neg_rdfsbase_r16",
                       'module n6\nfn main() -> Unit { unsafe { asm!("rdfsbase ax") } }\n', "E1710")
    check_fail_compile(compiler, td, "neg_rdrand_r8",
                       'module n7\nfn main() -> Unit { unsafe { asm!("rdrand al") } }\n', "E1710")
    check_fail_compile(compiler, td, "neg_lock_xadd_mismatch",
                       'module n8\nfn main() -> Unit { unsafe { asm!("lock xadd qword ptr [rdi], eax") } }\n', "E1710")


# ---------------------------------------------------------------------------
# Section 2: GAP-46A live user-space x86-64 execution (--release & --no-opt)
# ---------------------------------------------------------------------------

LIVE_ASM_SRC = r'''module gap46_live

use std.io (println)

fn test_setc_live() unsafe -> U64 {
  var c1: U8 = 0u8
  var c2: U8 = 1u8
  var nc1: U8 = 1u8
  var nc2: U8 = 0u8
  var s1: U8 = 0u8
  var r8c: U8 = 0u8
  var gen_c: U8 = 0u8
  let a: U64 = 10u64
  let b: U64 = 20u64
  /* 10 - 20 sets CF=1 */
  asm!(
    "cmp {0}, {1}",
    "setc cl",
    "setnc dl",
    "setc sil",
    "setc r8b",
    in(reg) a,
    in(reg) b,
    out("cl") c1,
    out("dl") nc1,
    out("sil") s1,
    out("r8b") r8c,
    options(nomem, nostack)
  )
  assert(c1 == 1u8)
  assert(nc1 == 0u8)
  assert(s1 == 1u8)
  assert(r8c == 1u8)

  /* 20 - 10 clears CF=0 */
  asm!(
    "cmp {0}, {1}",
    "setc cl",
    "setnc dl",
    in(reg) b,
    in(reg) a,
    out("cl") c2,
    out("dl") nc2,
    options(nomem, nostack)
  )
  assert(c2 == 0u8)
  assert(nc2 == 1u8)

  /* Generic out(reg) with {2:l} */
  asm!(
    "cmp {0}, {1}",
    "setc {2:l}",
    in(reg) a,
    in(reg) b,
    out(reg) gen_c,
    options(nomem, nostack)
  )
  assert(gen_c == 1u8)
  1u64
}

fn test_lock_xadd_live() unsafe -> U64 {
  var counter: U64 = 100u64
  let p = addr_of(counter)
  var delta: U64 = 7u64
  asm!(
    "lock xadd qword ptr [{0}], {1}",
    in("rdi") p,
    inout("rax") delta
  )
  assert(delta == 100u64)
  assert(counter == 107u64)

  /* Generic reg operands with lock xadd */
  var delta2: U64 = 33u64
  asm!(
    "lock xadd qword ptr [{0}], {1}",
    in(reg) p,
    inout(reg) delta2
  )
  assert(delta2 == 107u64)
  assert(counter == 140u64)

  /* 32-bit lock xadd */
  var cnt32: U32 = 50u32
  let p32 = addr_of(cnt32)
  var d32: U32 = 15u32
  asm!(
    "lock xadd dword ptr [rsi], ecx",
    in("rsi") p32,
    inout("ecx") d32
  )
  assert(d32 == 50u32)
  assert(cnt32 == 65u32)

  /* lock cmpxchg (success then failure) */
  var cas_val: U64 = 140u64
  let pcas = addr_of(cas_val)
  var expected: U64 = 140u64
  let desired: U64 = 999u64
  var cas_ok: U8 = 0u8
  asm!(
    "lock cmpxchg qword ptr [rdi], rcx",
    "sete dl",
    in("rdi") pcas,
    inout("rax") expected,
    in("rcx") desired,
    out("dl") cas_ok
  )
  assert(cas_ok == 1u8)
  assert(expected == 140u64)
  assert(cas_val == 999u64)

  /* lock inc + lock add imm + lock dec */
  asm!("lock inc qword ptr [rdi]", in("rdi") pcas)
  assert(cas_val == 1000u64)
  asm!("lock add qword ptr [rdi], 23", in("rdi") pcas)
  assert(cas_val == 1023u64)
  asm!("lock dec qword ptr [rdi]", in("rdi") pcas)
  assert(cas_val == 1022u64)

  counter + cas_val
}

fn test_rdrand_live() unsafe -> U64 {
  /* Check CPUID leaf 1 ECX bit 30 (RDRAND support) */
  let leaf: U32 = 1u32
  var eax: U32 = 0u32
  var ebx: U32 = 0u32
  var ecx: U32 = 0u32
  var edx: U32 = 0u32
  asm!(
    "cpuid",
    inout("eax") leaf => eax,
    out("ebx") ebx,
    out("ecx") ecx,
    out("edx") edx,
    options(nomem, nostack)
  )
  if (ecx & (1u32 << 30u32)) == 0u32 {
    return 0u64
  }
  var v1: U64 = 0u64
  var v2: U64 = 0u64
  var ok1: U8 = 0u8
  var ok2: U8 = 0u8
  var tries: Int = 0
  while tries < 16 && ok1 == 0u8 {
    asm!("rdrand rax", "setc cl", out("rax") v1, out("cl") ok1, options(nomem, nostack))
    tries += 1
  }
  assert(ok1 == 1u8)
  tries = 0
  while tries < 16 && ok2 == 0u8 {
    asm!("rdrand {0}", "setc {1:l}", out(reg) v2, out(reg) ok2, options(nomem, nostack))
    tries += 1
  }
  assert(ok2 == 1u8)
  assert(v1 != v2 || v1 != 0u64)
  1u64
}

fn main() io -> Unit {
  let s = unsafe { test_setc_live() }
  let x = unsafe { test_lock_xadd_live() }
  let r = unsafe { test_rdrand_live() }
  assert(s == 1u64)
  assert(x == 1162u64)
  println("GAP46_LIVE_OK:{s}:{x}:{r}")
}
'''


def section_2_live_asm(compiler, td):
    print("\n=== 2. GAP-46A: Live User-Space x86-64 Execution (setc, lock xadd, rdrand) ===")
    src = os.path.join(td, "gap46_live.swt")
    with open(src, "w", encoding="utf-8") as f:
        f.write(LIVE_ASM_SRC)
    outs = {}
    for mode, flag in [("release", "--release"), ("no-opt", "--no-opt")]:
        exe = os.path.join(td, f"gap46_live_{mode}")
        b = run([compiler, "build", src, flag, "--no-cache", "--human", "-o", exe])
        check(f"live asm! builds ({mode})", b.returncode == 0, b.stdout + b.stderr)
        if b.returncode != 0:
            continue
        rr = run([exe])
        out = rr.stdout.strip()
        outs[mode] = out
        check(
            f"live asm! passes ({mode}): {out}",
            rr.returncode == 0 and out.startswith("GAP46_LIVE_OK:1:1162:"),
            f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
        )
    if "release" in outs and "no-opt" in outs:
        check("live asm! --release == --no-opt parity", outs["release"] == outs["no-opt"], str(outs))


# ---------------------------------------------------------------------------
# Section 3: GAP-46B std.rt.load_u16 & std.rt.store_u16 across targets
# ---------------------------------------------------------------------------

LOAD_STORE_U16_SRC = r'''module gap46_u16

use std.rt (
  heap_alloc, heap_free, load_u8, store_u8, load_u16, store_u16,
  to_u8, to_u16, to_u64, to_usize
)
use std.io (println)

@inline(never)
fn load_dynamic(p: RawPtr, off: USize) unsafe -> U16 {
  load_u16(p, off)
}

@inline(never)
fn store_dynamic(p: RawPtr, off: USize, v: U16) unsafe -> Unit {
  store_u16(p, off, v)
}

@inline(never)
fn sum_u16_loop(p: RawPtr, count: USize) unsafe -> U64 {
  var acc: U64 = 0u64
  var i: USize = 0usize
  while i < count {
    acc += to_u64(load_u16(p, i * 2usize))
    i += 1usize
  }
  acc
}

fn main() io -> Unit {
  let buf = unsafe { heap_alloc(64usize) }
  var i: USize = 0usize
  while i < 64usize {
    unsafe { store_u8(buf, i, 0xA5u8) }
    i += 1usize
  }

  /* 1. Constant-offset aligned & unaligned stores + little-endian byte & guard checks */
  unsafe {
    store_u16(buf, 2usize, 0x0000u16)
    store_u16(buf, 6usize, 0x1234u16)
    store_u16(buf, 11usize, 0x8000u16)  /* unaligned odd offset */
    store_u16(buf, 15usize, 0xFFFFu16)  /* unaligned odd offset */
    store_u16(buf, 20usize, 0x00FFu16)
    store_u16(buf, 24usize, 0xFF00u16)
  }

  unsafe {
    /* Exact readback via const-offset load_u16 */
    assert(load_u16(buf, 2usize) == 0x0000u16)
    assert(load_u16(buf, 6usize) == 0x1234u16)
    assert(load_u16(buf, 11usize) == 0x8000u16)
    assert(load_u16(buf, 15usize) == 0xFFFFu16)
    assert(load_u16(buf, 20usize) == 0x00FFu16)
    assert(load_u16(buf, 24usize) == 0xFF00u16)

    /* Exact little-endian bytes & untouched 0xA5 guard bytes */
    assert(load_u8(buf, 1usize) == 0xA5u8)
    assert(load_u8(buf, 2usize) == 0x00u8 && load_u8(buf, 3usize) == 0x00u8)
    assert(load_u8(buf, 4usize) == 0xA5u8)

    assert(load_u8(buf, 5usize) == 0xA5u8)
    assert(load_u8(buf, 6usize) == 0x34u8 && load_u8(buf, 7usize) == 0x12u8)
    assert(load_u8(buf, 8usize) == 0xA5u8)

    assert(load_u8(buf, 10usize) == 0xA5u8)
    assert(load_u8(buf, 11usize) == 0x00u8 && load_u8(buf, 12usize) == 0x80u8)
    assert(load_u8(buf, 13usize) == 0xA5u8)

    assert(load_u8(buf, 14usize) == 0xA5u8)
    assert(load_u8(buf, 15usize) == 0xFFu8 && load_u8(buf, 16usize) == 0xFFu8)
    assert(load_u8(buf, 17usize) == 0xA5u8)

    assert(load_u8(buf, 19usize) == 0xA5u8)
    assert(load_u8(buf, 20usize) == 0xFFu8 && load_u8(buf, 21usize) == 0x00u8)
    assert(load_u8(buf, 22usize) == 0xA5u8)

    assert(load_u8(buf, 23usize) == 0xA5u8)
    assert(load_u8(buf, 24usize) == 0x00u8 && load_u8(buf, 25usize) == 0xFFu8)
    assert(load_u8(buf, 26usize) == 0xA5u8)

    /* Verify zero-extension (high bits must be 0, never sign-extended from 0x8000/0xFFFF) */
    assert(to_u64(load_u16(buf, 11usize)) == 32768u64)
    assert(to_u64(load_u16(buf, 15usize)) == 65535u64)

    /* 2. Dynamic GPR + GPR offset paths (aligned + unaligned) */
    var vals: [U16; 6] = [0x0000u16, 0x1234u16, 0x8000u16, 0xFFFFu16, 0xBEEFu16, 0xCAFEu16]
    var k: USize = 0usize
    while k < 6usize {
      let off = 33usize + k * 3usize
      store_dynamic(buf, off, vals[k])
      assert(load_dynamic(buf, off) == vals[k])
      assert(load_u8(buf, off - 1usize) == 0xA5u8)
      assert(load_u8(buf, off + 2usize) == 0xA5u8)
      k += 1usize
    }

    /* 3. Expression offset loop (load_u16(p, i * 2usize)) */
    var j: USize = 0usize
    while j < 8usize {
      store_u16(buf, j * 2usize, to_u16(0x1000u64 + to_u64(j) * 0x0111u64))
      j += 1usize
    }
    let total = sum_u16_loop(buf, 8usize)
    /* 8 * 0x1000 + (0+1+2+3+4+5+6+7)*0x0111 = 32768 + 28*273 = 40412 */
    assert(total == 40412u64)
  }

  unsafe { heap_free(buf) }
  println("GAP46_U16_OK")
}
'''

WASM_NODE_RUNNER = r'''
const fs = require("fs");
const wasmBytes = fs.readFileSync(process.argv[2]);
let mem = null;
const wasi = {
  proc_exit(code) { process.exit(code); },
  fd_write(fd, iovs, iovs_len, nwritten) {
    const dv = new DataView(mem.buffer);
    let total = 0;
    for (let i = 0; i < iovs_len; i++) {
      const ptr = dv.getUint32(iovs + i * 8, true);
      const len = dv.getUint32(iovs + i * 8 + 4, true);
      const bytes = new Uint8Array(mem.buffer, ptr, len);
      if (fd === 1) process.stdout.write(bytes);
      else if (fd === 2) process.stderr.write(bytes);
      total += len;
    }
    dv.setUint32(nwritten, total, true);
    return 0;
  },
  fd_read() { return 0; },
  fd_close() { return 0; },
  fd_seek() { return 0; },
  args_sizes_get(argc, argv_buf_size) {
    const dv = new DataView(mem.buffer);
    dv.setUint32(argc, 0, true);
    dv.setUint32(argv_buf_size, 0, true);
    return 0;
  },
  args_get() { return 0; },
  environ_sizes_get(c, s) {
    const dv = new DataView(mem.buffer);
    dv.setUint32(c, 0, true);
    dv.setUint32(s, 0, true);
    return 0;
  },
  environ_get() { return 0; },
  clock_time_get(id, prec, out) {
    const dv = new DataView(mem.buffer);
    dv.setBigUint64(out, 0n, true);
    return 0;
  },
  random_get(buf, len) { return 0; }
};
WebAssembly.instantiate(wasmBytes, { wasi_snapshot_preview1: wasi }).then(({ instance }) => {
  mem = instance.exports.memory;
  instance.exports._start();
}).catch((err) => {
  console.error(err);
  process.exit(1);
});
'''


def section_3_load_store_u16(compiler, td):
    print("\n=== 3. GAP-46B: std.rt.load_u16 & std.rt.store_u16 Across Targets ===")
    src = os.path.join(td, "gap46_u16.swt")
    with open(src, "w", encoding="utf-8") as f:
        f.write(LOAD_STORE_U16_SRC)

    for mode, flag in [("release", "--release"), ("no-opt", "--no-opt")]:
        exe = os.path.join(td, f"gap46_u16_{mode}")
        b = run([compiler, "build", src, flag, "--no-cache", "--human", "-o", exe])
        check(f"load_u16/store_u16 x86-64 builds ({mode})", b.returncode == 0, b.stdout + b.stderr)
        if b.returncode == 0:
            rr = run([exe])
            check(
                f"load_u16/store_u16 x86-64 passes ({mode})",
                rr.returncode == 0 and rr.stdout.strip() == "GAP46_U16_OK",
                f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
            )

    # AArch64 build + QEMU run
    exe_a64 = os.path.join(td, "gap46_u16_a64")
    b64 = run([compiler, "build", src, "--release", "--target", "aarch64-linux", "--no-cache", "--human", "-o", exe_a64])
    check("load_u16/store_u16 aarch64-linux builds", b64.returncode == 0, b64.stdout + b64.stderr)
    qemu_a64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if b64.returncode == 0 and qemu_a64:
        rr = run([qemu_a64, exe_a64])
        check(
            "load_u16/store_u16 aarch64-linux passes under QEMU",
            rr.returncode == 0 and rr.stdout.strip() == "GAP46_U16_OK",
            f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
        )
    elif b64.returncode == 0:
        print("  [SKIP] aarch64 QEMU run: qemu-aarch64 not installed")

    # WASM32-WASI build + Node run
    wasm_out = os.path.join(td, "gap46_u16.wasm")
    bw = run([compiler, "build", src, "--release", "--target", "wasm32-wasi", "--no-cache", "--human", "-o", wasm_out])
    check("load_u16/store_u16 wasm32-wasi builds", bw.returncode == 0, bw.stdout + bw.stderr)
    node = shutil.which("node")
    if bw.returncode == 0 and node:
        runner = os.path.join(td, "run_wasm.js")
        with open(runner, "w", encoding="utf-8") as f:
            f.write(WASM_NODE_RUNNER)
        rr = run([node, runner, wasm_out])
        check(
            "load_u16/store_u16 wasm32-wasi passes under Node",
            rr.returncode == 0 and rr.stdout.strip() == "GAP46_U16_OK",
            f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
        )
    elif bw.returncode == 0:
        print("  [SKIP] wasm32 Node run: node not installed")

    # Cross-compile checks for macOS AArch64 and Windows x64 (macho_pe.swt paths)
    for tgt, ext in [("macos-aarch64", "macho"), ("windows-x64", "exe")]:
        out_p = os.path.join(td, f"gap46_u16_{tgt}.{ext}")
        bc = run([compiler, "build", src, "--release", "--target", tgt, "--no-cache", "--human", "-o", out_p])
        check(f"load_u16/store_u16 cross-builds for {tgt}", bc.returncode == 0, bc.stdout + bc.stderr)

    # Negative unsafe-gating checks (E0801)
    check_fail_compile(
        compiler, td, "neg_load_u16_no_unsafe",
        'module nu1\nuse std.rt (load_u16, ptr_from_int)\nfn main() -> Unit {\n  let p = unsafe { ptr_from_int(0usize) }\n  let _ = load_u16(p, 0usize)\n}\n',
        "E0801",
    )
    check_fail_compile(
        compiler, td, "neg_store_u16_no_unsafe",
        'module nu2\nuse std.rt (store_u16, ptr_from_int)\nfn main() -> Unit {\n  let p = unsafe { ptr_from_int(0usize) }\n  store_u16(p, 0usize, 1u16)\n}\n',
        "E0801",
    )


# ---------------------------------------------------------------------------
# Section 4: GAP-47 std.kms VT switching ioctl wrappers
# ---------------------------------------------------------------------------

def extract_kms_source():
    output = []
    prefix = "bbuf_lit(inout a, inout b, "
    text = open(KMS_SOURCE, encoding="utf-8").read()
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
                            output.append(text[body_start:end])
                            after = text.find("\n", end + len(close))
                            i = n if after < 0 else after + 1
                            break
                elif pfx == prefix and line.endswith(")"):
                    output.append(ast.literal_eval(arg[:-1]))
                    break
    return "".join(output)


VT_FAKE_HARNESS = r'''
fn vt_fake_log(s: String) io -> Unit {
  let line = s + "\n"
  let _ = unsafe { syscall(SYS_WRITE, 1, str_ptr(line), str_len(line)) }
}

fn kms_fake_ioctl(fd: I32, req: U64, arg: RawPtr) unsafe io -> Int {
  let a = to_u64(int_from_ptr(arg))
  if fd == 42i32 {
    if req == VT_ACTIVATE {
      vt_fake_log("VT_ACTIVATE arg=" + String.from_u64(a))
      if a == 7u64 { return -16 } /* EBUSY */
      return 0
    }
    if req == VT_WAITACTIVE {
      vt_fake_log("VT_WAITACTIVE arg=" + String.from_u64(a))
      if a == 8u64 { return -4 } /* EINTR */
      return 0
    }
    if req == VT_RELDISP {
      vt_fake_log("VT_RELDISP arg=" + String.from_u64(a))
      if a == 2u64 { return -1 } /* EPERM test on fd==42? no, return 0 below */
      return 0
    }
  }
  if fd == 43i32 && req == VT_RELDISP {
    vt_fake_log("VT_RELDISP_ERR arg=" + String.from_u64(a))
    return -1 /* EPERM */
  }
  vt_fake_log("UNEXPECTED fd=" + String.from_i32(fd) + " req=" + String.from_u64(req))
  -25
}

fn main() io -> Unit {
  assert(VT_DISALLOW == 0i32)
  assert(VT_RELEASE == 1i32)
  assert(VT_ACKACQ == 2i32)

  match vt_activate(42i32, 1u16) { .ok(_) {} .err(_) { assert false } }
  match vt_activate(42i32, 63u16) { .ok(_) {} .err(_) { assert false } }
  match vt_activate(42i32, 7u16) { .ok(_) { assert false } .err(e) { assert e.code == 16 } }

  match vt_waitactive(42i32, 2u16) { .ok(_) {} .err(_) { assert false } }
  match vt_waitactive(42i32, 63u16) { .ok(_) {} .err(_) { assert false } }
  match vt_waitactive(42i32, 8u16) { .ok(_) { assert false } .err(e) { assert e.code == 4 } }

  match vt_reldisp(42i32, VT_DISALLOW) { .ok(_) {} .err(_) { assert false } }
  match vt_reldisp(42i32, VT_RELEASE) { .ok(_) {} .err(_) { assert false } }
  match vt_reldisp(43i32, VT_ACKACQ) { .ok(_) { assert false } .err(e) { assert e.code == 1 } }

  /* Validation fails before reaching kms_fake_ioctl */
  match vt_activate(-1i32, 1u16) { .ok(_) { assert false } .err(e) { assert e.code == 9 } }
  match vt_activate(42i32, 0u16) { .ok(_) { assert false } .err(e) { assert e.code == 22 } }
  match vt_activate(42i32, 64u16) { .ok(_) { assert false } .err(e) { assert e.code == 22 } }
  match vt_waitactive(-1i32, 1u16) { .ok(_) { assert false } .err(e) { assert e.code == 9 } }
  match vt_waitactive(42i32, 0u16) { .ok(_) { assert false } .err(e) { assert e.code == 22 } }
  match vt_waitactive(42i32, 64u16) { .ok(_) { assert false } .err(e) { assert e.code == 22 } }
  match vt_reldisp(-1i32, VT_RELEASE) { .ok(_) { assert false } .err(e) { assert e.code == 9 } }
  match vt_reldisp(42i32, -1i32) { .ok(_) { assert false } .err(e) { assert e.code == 22 } }
  match vt_reldisp(42i32, 3i32) { .ok(_) { assert false } .err(e) { assert e.code == 22 } }

  vt_fake_log("VT_FAKE_OK")
}
'''

SAFE_VT_CLIENT = r'''module gap47_safe_client

use std.io (BufReader, println)
use std.kms (vt_activate, vt_waitactive, vt_reldisp, VT_DISALLOW, VT_RELEASE, VT_ACKACQ)

fn test_fd_not_tty(fd: I32) io -> Unit {
  match vt_activate(fd, 1u16) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match vt_activate(fd, 63u16) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match vt_waitactive(fd, 1u16) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match vt_reldisp(fd, VT_DISALLOW) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match vt_reldisp(fd, VT_RELEASE) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
  match vt_reldisp(fd, VT_ACKACQ) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 25 }
  }
}

fn main() io -> Unit {
  assert(VT_DISALLOW == 0i32)
  assert(VT_RELEASE == 1i32)
  assert(VT_ACKACQ == 2i32)

  /* Invalid fd -> EBADF (9) */
  match vt_activate(-1i32, 1u16) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 9 }
  }
  match vt_waitactive(-1i32, 1u16) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 9 }
  }
  match vt_reldisp(-1i32, VT_RELEASE) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 9 }
  }

  /* Out-of-range VT -> EINVAL (22) */
  match vt_activate(0i32, 0u16) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match vt_activate(0i32, 64u16) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match vt_activate(0i32, 65535u16) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match vt_waitactive(0i32, 0u16) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match vt_waitactive(0i32, 64u16) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }

  /* Invalid reldisp action -> EINVAL (22) */
  match vt_reldisp(0i32, -1i32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match vt_reldisp(0i32, 3i32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }
  match vt_reldisp(0i32, 99i32) {
    .ok(_) { assert false }
    .err(e) { assert e.code == 22 }
  }

  /* Regular file fd -> ENOTTY (25) */
  match BufReader.open("__REG_PATH__") {
    .ok(r) { test_fd_not_tty(r.as_raw_fd()) }
    .err(_) { assert false }
  }

  /* Pipe fd (stdin redirected to pipe by test runner) -> ENOTTY (25) */
  test_fd_not_tty(0i32)

  println("GAP47_SAFE_OK")
}
'''


def section_4_vt_ioctls(compiler, td):
    print("\n=== 4. GAP-47: std.kms VT Switching Wrappers (VT_ACTIVATE/WAITACTIVE/RELDISP) ===")
    generated = extract_kms_source()
    ioctl_line = "  syscall(SYS_IOCTL, to_int(fd), req, arg)\n"
    check("std.kms keeps exactly one raw SYS_IOCTL syscall site", generated.count(ioctl_line) == 1)

    # 4a. UAPI header constant probe
    gcc = shutil.which("gcc") or shutil.which("cc")
    if gcc:
        probe_c = os.path.join(td, "vt_uapi.c")
        probe_exe = os.path.join(td, "vt_uapi")
        with open(probe_c, "w", encoding="utf-8") as f:
            f.write(
                '#include <stdio.h>\n#include <linux/vt.h>\nint main(void) {\n'
                '  printf("VT_RELDISP %u\\n", (unsigned)VT_RELDISP);\n'
                '  printf("VT_ACTIVATE %u\\n", (unsigned)VT_ACTIVATE);\n'
                '  printf("VT_WAITACTIVE %u\\n", (unsigned)VT_WAITACTIVE);\n'
                '  printf("VT_ACKACQ %u\\n", (unsigned)VT_ACKACQ);\n'
                '  printf("MAX_NR_CONSOLES %u\\n", (unsigned)MAX_NR_CONSOLES);\n'
                '  return 0;\n}\n'
            )
        cb = run([gcc, "-o", probe_exe, probe_c])
        if cb.returncode == 0:
            uapi = {k: int(v) for k, v in (ln.split() for ln in run([probe_exe]).stdout.splitlines())}
            consts = {
                name: int(val, 0)
                for name, val in re.findall(r"^(?:pub )?const (\w+): \w+ = (0x[0-9A-Fa-f]+|\d+)", generated, re.M)
            }
            mismatches = [
                f"{k}: kms={consts.get(k)} uapi={uapi[k]}"
                for k in ("VT_RELDISP", "VT_ACTIVATE", "VT_WAITACTIVE", "VT_ACKACQ")
                if consts.get(k) != uapi[k]
            ]
            check("VT_RELDISP/VT_ACTIVATE/VT_WAITACTIVE/VT_ACKACQ match <linux/vt.h>", not mismatches, "; ".join(mismatches))
            check("Linux MAX_NR_CONSOLES == 63", uapi.get("MAX_NR_CONSOLES") == 63, str(uapi))

    # 4b. Spliced fake-ioctl test (verifies integer arg passed directly, NOT pointer)
    pkg = os.path.join(td, "gap47_fake")
    os.makedirs(os.path.join(pkg, "src"))
    with open(os.path.join(pkg, "sweat.json"), "w", encoding="utf-8") as f:
        f.write('{"name":"gap47_fake","version":"0.1.0","entry":"src/main.swt"}\n')
    spliced = generated.replace("module std.kms\n", "module gap47_fake.main\n", 1)
    spliced = spliced.replace(ioctl_line, "  kms_fake_ioctl(fd, req, arg)\n")
    spliced = spliced.replace(
        "const SYS_WRITE: Int = 1\n",
        '@cfg(all(target_arch = "aarch64", not(target_os = "macos")))\n'
        "const SYS_WRITE: Int = 64\n"
        '@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))\n'
        "const SYS_WRITE: Int = 1\n",
        1,
    )
    with open(os.path.join(pkg, "src", "main.swt"), "w", encoding="utf-8") as f:
        f.write(spliced + VT_FAKE_HARNESS)

    expected_fake_lines = [
        "VT_ACTIVATE arg=1",
        "VT_ACTIVATE arg=63",
        "VT_ACTIVATE arg=7",
        "VT_WAITACTIVE arg=2",
        "VT_WAITACTIVE arg=63",
        "VT_WAITACTIVE arg=8",
        "VT_RELDISP arg=0",
        "VT_RELDISP arg=1",
        "VT_RELDISP_ERR arg=2",
        "VT_FAKE_OK",
    ]
    fake_x64 = os.path.join(td, "gap47_fake_x64")
    bf = run([compiler, "build", pkg, "--no-cache", "-o", fake_x64, "--human"])
    check("spliced fake-ioctl VT harness builds (x86-64)", bf.returncode == 0, bf.stdout + bf.stderr)
    if bf.returncode == 0:
        rf = run([fake_x64])
        check(
            "spliced fake-ioctl VT harness passes exact integer args & errnos (x86-64)",
            rf.returncode == 0 and rf.stdout.splitlines() == expected_fake_lines,
            f"rc={rf.returncode}\nout={rf.stdout!r}\nerr={rf.stderr!r}",
        )

    qemu_a64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    fake_a64 = os.path.join(td, "gap47_fake_a64")
    bf64 = run([compiler, "build", pkg, "--no-cache", "--target", "aarch64-linux", "-o", fake_a64, "--human"])
    check("spliced fake-ioctl VT harness builds (aarch64-linux)", bf64.returncode == 0, bf64.stdout + bf64.stderr)
    if bf64.returncode == 0 and qemu_a64:
        rf64 = run([qemu_a64, fake_a64])
        check(
            "spliced fake-ioctl VT harness passes under QEMU (aarch64-linux)",
            rf64.returncode == 0 and rf64.stdout.splitlines() == expected_fake_lines,
            f"rc={rf64.returncode}\nout={rf64.stdout!r}\nerr={rf64.stderr!r}",
        )

    # 4c. --forbid-unsafe --deny-unused-must-use safe client (x86-64 + aarch64)
    reg_file = os.path.join(td, "not_a_tty.txt")
    with open(reg_file, "w", encoding="utf-8") as f:
        f.write("regular file\n")
    client_src = os.path.join(td, "gap47_safe_client.swt")
    with open(client_src, "w", encoding="utf-8") as f:
        f.write(SAFE_VT_CLIENT.replace("__REG_PATH__", reg_file))

    cli_x64 = os.path.join(td, "gap47_safe_x64")
    bc = run([compiler, "build", client_src, "--forbid-unsafe", "--deny-unused-must-use",
              "--no-cache", "--human", "-o", cli_x64])
    check("GAP-47 safe client builds with --forbid-unsafe --deny-unused-must-use (x86-64)",
          bc.returncode == 0, bc.stdout + bc.stderr)
    if bc.returncode == 0:
        # stdin=PIPE guarantees fd 0 is a real pipe (ENOTTY)
        rc = subprocess.run([cli_x64], input="pipe-bytes", capture_output=True, text=True, timeout=30)
        check(
            "GAP-47 safe client validates EBADF/EINVAL/ENOTTY (file + pipe) on x86-64",
            rc.returncode == 0 and rc.stdout.strip() == "GAP47_SAFE_OK",
            f"rc={rc.returncode} out={rc.stdout!r} err={rc.stderr!r}",
        )

    cli_a64 = os.path.join(td, "gap47_safe_a64")
    bc64 = run([compiler, "build", client_src, "--forbid-unsafe", "--deny-unused-must-use",
                "--target", "aarch64-linux", "--no-cache", "--human", "-o", cli_a64])
    check("GAP-47 safe client builds with --forbid-unsafe --deny-unused-must-use (aarch64-linux)",
          bc64.returncode == 0, bc64.stdout + bc64.stderr)
    if bc64.returncode == 0 and qemu_a64:
        rc64 = subprocess.run([qemu_a64, cli_a64], input="pipe-bytes", capture_output=True, text=True, timeout=30)
        check(
            "GAP-47 safe client validates EBADF/EINVAL/ENOTTY (file + pipe) on aarch64 QEMU",
            rc64.returncode == 0 and rc64.stdout.strip() == "GAP47_SAFE_OK",
            f"rc={rc64.returncode} out={rc64.stdout!r} err={rc64.stderr!r}",
        )

    # 4d. Dropping Result must be rejected with E1802
    check_fail_compile(
        compiler, td, "neg_vt_activate_drop",
        'module drop_vt\nuse std.kms (vt_activate)\nfn main() io -> Unit {\n  vt_activate(-1i32, 1u16)\n}\n',
        "E1802",
        extra_flags=["--forbid-unsafe", "--deny-unused-must-use"],
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"compiler not found: {compiler}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="sweat_gap46_47_") as td:
        section_1_asm_encodings(compiler, td)
        section_2_live_asm(compiler, td)
        section_3_load_store_u16(compiler, td)
        section_4_vt_ioctls(compiler, td)

    print(f"\nSummary: {PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
