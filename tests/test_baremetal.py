#!/usr/bin/env python3
"""
Sweat Bare-Metal & OS-Kernel Verification Suite (Ring 0 x86-64 + EL1 AArch64).

Verifies all 5 bare-metal capabilities + LIVE QEMU Ring-0 64-bit kernel boot:
  1. --freestanding, --kernel, --no-simd, --no-red-zone, --link-base <hex>, @section, @panic_handler, @global_allocator, @global_dealloc
  2. Hardware struct layout: @repr(C), @repr(C, packed), @align(N) up to 4096+, packed ref rejection (E1703)
  3. Volatile MMIO & explicit memory fences (STRICTLY unsafe-gated! E0801 outside unsafe, optimizer barrier safety)
  4. Native zero-external-assembler inline assembly asm!(...) (STRICTLY unsafe-gated! regalloc clobber safety --release == --no-opt)
  5. @naked & @interrupt (all-GPR save/restore, iretq/eret, zero XMM, zero red-zone)
  6. LIVE Ring-0 QEMU x86-64 boot (CR0.TS=1 hardware-enforcing 0 XMM!) proving COM1 serial, packed IDT + 4096B PageTable + lidt + live int 0x80 -> @interrupt -> iretq, Ring-0 @global_allocator backing RC String/List/Box with 0 leaks, Ring-0 pure zero-libc SHA-512, @naked, and live @panic_handler cleanly exiting QEMU!
  7. AArch64 EL1 --kernel --emit-obj disassembly & readelf verification (0 svc, 0 SIMD/FP, mrs/dsb/isb/tlbi/eret).
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

from elf_checks import PF_R, PF_W, PF_X, PT_LOAD, parse_elf64
from test_native_layout import PAGE, elf_loads, elf_sections
from test_uefi import OVMF_FD

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.path.join(ROOT, "build", "sweat-stage2")
if not os.path.exists(SWEAT):
    SWEAT = os.path.join(ROOT, "sweat")

PASSED = 0
FAILED = 0


def ok(msg):
    global PASSED
    PASSED += 1
    print(f"  [PASS] {msg}")


def fail(msg, detail=""):
    global FAILED
    FAILED += 1
    print(f"  [FAIL] {msg}")
    if detail:
        for ln in detail.splitlines()[:30]:
            print(f"         {ln}")


def run(cmd, cwd=None, timeout=30):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def check_fail_compile(td, name, src, expected_code, extra_flags=None):
    p = os.path.join(td, f"{name}.swt")
    out = os.path.join(td, f"{name}.bin")
    with open(p, "w") as f:
        f.write(src)
    cmd = [SWEAT, "build", p, "--no-cache", "--human", "-o", out]
    if extra_flags:
        cmd.extend(extra_flags)
    r = run(cmd)
    combined = r.stdout + "\n" + r.stderr
    if r.returncode != 0 and expected_code in combined:
        ok(f"negative test `{name}` rejected with {expected_code}")
    else:
        fail(f"negative test `{name}` expected failure with {expected_code}, got rc={r.returncode}", combined)


def section_1_negative_tests(td):
    print("\n=== 1. Security & unsafe-Gating Negative Compile-Fail Tests ===")
    check_fail_compile(
        td, "asm_no_unsafe",
        'module neg1\nfn main() -> Unit {\n  asm!("nop")\n}\n',
        "E0801",
    )
    check_fail_compile(
        td, "vread_no_unsafe",
        'module neg2\nuse std.rt (ptr_from_int)\nfn main() -> Unit {\n  let p = unsafe { ptr_from_int(0usize) }\n  let _ = volatile_read_u32(p)\n}\n',
        "E0801",
    )
    check_fail_compile(
        td, "vwrite_no_unsafe",
        'module neg3\nuse std.rt (ptr_from_int)\nfn main() -> Unit {\n  let p = unsafe { ptr_from_int(0usize) }\n  volatile_write_u8(p, 1u8)\n}\n',
        "E0801",
    )
    check_fail_compile(
        td, "fence_no_unsafe",
        'module neg4\nfn main() -> Unit {\n  fence_seq_cst()\n}\n',
        "E0801",
    )
    check_fail_compile(
        td, "pause_no_unsafe",
        'module neg5\nfn main() -> Unit {\n  cpu_pause()\n}\n',
        "E0801",
    )
    check_fail_compile(
        td, "align_non_pow2",
        'module neg6\n@align(3)\nstruct BadAlign {\n  x: U64\n}\nfn main() -> Unit {\n  let _ = BadAlign(x: 1u64)\n}\n',
        "E1702",
    )
    check_fail_compile(
        td, "align_zero",
        'module neg7\n@align(0)\nstruct BadAlign0 {\n  x: U64\n}\nfn main() -> Unit {\n  let _ = BadAlign0(x: 1u64)\n}\n',
        "E1702",
    )
    check_fail_compile(
        td, "packed_ref_reject",
        'module neg8\n@repr(C, packed)\nstruct Pkt {\n  tag: U8\n  addr: U64\n}\nfn take_ref(ref v: U64) -> U64 { v }\nfn main() -> Unit {\n  let p = Pkt(tag: 1u8, addr: 2u64)\n  let _ = take_ref(p.addr)\n}\n',
        "E1703",
    )
    check_fail_compile(
        td, "packed_inout_reject",
        'module neg9\n@repr(C, packed)\nstruct Pkt {\n  tag: U8\n  addr: U64\n}\nfn bump(inout v: U64) -> Unit { v += 1u64 }\nfn main() -> Unit {\n  var p = Pkt(tag: 1u8, addr: 2u64)\n  bump(inout p.addr)\n}\n',
        "E1703",
    )
    check_fail_compile(
        td, "packed_nested_ref_reject",
        'module neg9b\nstruct Plain {\n  x: U32\n  y: U32\n}\n@repr(C, packed)\nstruct Outer {\n  tag: U8\n  inn: Plain\n}\nfn take_ref(ref v: U32) -> U32 { v }\nfn main() -> Unit {\n  let o = Outer(tag: 1u8, inn: Plain(x: 2u32, y: 3u32))\n  let _ = take_ref(o.inn.y)\n}\n',
        "E1703",
    )
    check_fail_compile(
        td, "packed_nested_inout_reject",
        'module neg9c\nstruct Plain {\n  x: U32\n  y: U32\n}\n@repr(C, packed)\nstruct Outer {\n  tag: U8\n  inn: Plain\n}\nfn bump(inout v: U32) -> Unit { v += 1u32 }\nfn main() -> Unit {\n  var o = Outer(tag: 1u8, inn: Plain(x: 2u32, y: 3u32))\n  bump(inout o.inn.y)\n}\n',
        "E1703",
    )
    check_fail_compile(
        td, "packed_nested_arr_ref_reject",
        'module neg9d\n@repr(C, packed)\nstruct OuterArr {\n  tag: U8\n  arr: [U32; 4]\n}\nfn take_ref(ref v: U32) -> U32 { v }\nfn main() -> Unit {\n  let o = OuterArr(tag: 1u8, arr: [1u32, 2u32, 3u32, 4u32])\n  let _ = take_ref(o.arr[1])\n}\n',
        "E1703",
    )
    check_fail_compile(
        td, "packed_nested_method_inout_reject",
        'module neg9e\nstruct Plain {\n  x: U32\n  y: U32\n}\nimpl Plain {\n  fn bump(inout self) -> Unit { self.y += 1u32 }\n}\n@repr(C, packed)\nstruct Outer {\n  tag: U8\n  inn: Plain\n}\nfn main() -> Unit {\n  var o = Outer(tag: 1u8, inn: Plain(x: 2u32, y: 3u32))\n  (inout o.inn).bump()\n}\n',
        "E1703",
    )
    check_fail_compile(
        td, "freestanding_no_alloc",
        'module neg10\nexport fn _start() -> Unit {\n  let a = "hello "\n  let b = a + "world"\n  let _ = b\n}\n',
        "E1701",
        extra_flags=["--freestanding", "--emit-obj"],
    )


def section_2_layout_volatile_asm_parity(td):
    print("\n=== 2. Hardware Layout, Volatile Barriers & Inline Asm (--release == --no-opt) ===")
    src = r'''module bm_user_test

use std.io (println)
use std.rt (int_from_ptr, ptr_from_int)

@repr(C)
struct RegC {
  a: U8
  b: U64
  c: U16
}

@repr(C, packed)
struct IdtPtr {
  limit: U16
  base: U64
}

@repr(C, packed)
struct PackedMix {
  a: U8
  b: U64
  c: U16
  d: U32
}

@align(4096)
struct PageTable {
  entries: [U64; 512]
}

@align(4096)
var GLOBAL_PT: PageTable

var MMIO_SCRATCH: [U64; 4] = [0u64; 4]

fn test_cpuid_and_clobbers(seed: U64) unsafe -> U64 {
  /* 6 live locals across cpuid (which clobbers RAX, RBX, RCX, RDX!) */
  var l1: U64 = seed + 11u64
  var l2: U64 = seed + 22u64
  var l3: U64 = seed + 33u64
  var l4: U64 = seed + 44u64
  var l5: U64 = seed + 55u64
  var l6: U64 = seed + 66u64
  var eax: U32 = 0u32
  var ebx: U32 = 0u32
  var ecx: U32 = 0u32
  var edx: U32 = 0u32
  let leaf: U32 = 0u32
  asm!(
    "cpuid",
    inout("eax") leaf => eax,
    out("ebx") ebx,
    out("ecx") ecx,
    out("edx") edx,
    options(nomem, nostack)
  )
  assert(ebx != 0u32 || edx != 0u32)
  /* Also test generic reg operands + .byte escape hatch (2x nop) */
  var acc: U64 = l1
  asm!(
    "add {0}, {1}",
    ".byte 0x90, 0x90",
    inout(reg) acc,
    in(reg) l2,
    options(nomem, nostack)
  )
  /* rdtsc */
  var lo: U64 = 0u64
  var hi: U64 = 0u64
  asm!("rdtsc", out("rax") lo, out("rdx") hi, options(nomem, nostack))
  assert((lo | hi) != 0u64)
  acc + l3 + l4 + l5 + l6
}

fn test_volatile_loop() unsafe -> U64 {
  let p = addr_of(MMIO_SCRATCH[0])
  var sum: U64 = 0u64
  var i: U64 = 0u64
  while i < 8u64 {
    volatile_write_u64(p, i * 10u64 + 3u64)
    fence_release()
    fence_acquire()
    fence_seq_cst()
    cpu_pause()
    sum += volatile_read_u64(p)
    i += 1u64
  }
  let p8 = addr_of(MMIO_SCRATCH[1])
  volatile_write_u8(p8, 0xABu8)
  assert(volatile_read_u8(p8) == 0xABu8)
  volatile_write_u16(p8, 0xBEEFu16)
  assert(volatile_read_u16(p8) == 0xBEEFu16)
  volatile_write_u32(p8, 0xCAFEBABEu32)
  assert(volatile_read_u32(p8) == 0xCAFEBABEu32)
  sum
}

@naked
fn naked_add42(x: U64) unsafe -> U64 {
  asm!(
    "mov rax, rdi",
    "add rax, 42",
    "ret"
  )
}

/* Regression: generic out(reg) falling back to callee-saved RBX when all caller-saved regs are clobbered */
fn test_asm_fallback_callee_saved() unsafe -> U64 {
  var a: U64 = 10u64
  var b: U64 = 20u64
  var c: U64 = 30u64
  var d: U64 = 40u64
  var e: U64 = 50u64
  var i: U64 = 0u64
  var tmp: U64 = 0u64
  while i < 5u64 {
    asm!(
      "mov {0}, 0x5555",
      out(reg) tmp,
      clobber("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
    )
    assert(tmp == 0x5555u64)
    a += 1u64
    b += 2u64
    c += 3u64
    d += 4u64
    e += 5u64
    i += 1u64
  }
  a + b + c + d + e
}

/* Regression: 8/16-bit callee-saved sub-registers (r12b, r13w, r14b, r15w) directly modified in asm! */
fn test_asm_subreg_clobbers() unsafe -> U64 {
  var a: U64 = 11u64
  var b: U64 = 22u64
  var c: U64 = 33u64
  var d: U64 = 44u64
  var e: U64 = 55u64
  var i: U64 = 0u64
  while i < 4u64 {
    asm!(
      "mov r12b, 0",
      "mov r13w, 0",
      "mov r14b, 0",
      "mov r15w, 0"
    )
    a += 1u64
    b += 1u64
    c += 1u64
    d += 1u64
    e += 1u64
    i += 1u64
  }
  a + b + c + d + e
}

export fn abi_do_cpuid(leaf: U32) unsafe -> U32 {
  var eax: U32 = leaf
  var ebx: U32 = 0u32
  var ecx: U32 = 0u32
  var edx: U32 = 0u32
  asm!("cpuid", inout("eax") eax, out("ebx") ebx, out("ecx") ecx, out("edx") edx, options(nomem, nostack))
  ebx | edx
}

export fn abi_clob_r12(x: U64) unsafe -> U64 {
  asm!("mov r12, 0x1234", clobber("r12"), options(nomem, nostack))
  x + 7u64
}

export fn abi_nested() async -> Int {
  let src: Channel[Int] = Channel.new(1usize)
  let v = select {
    _ = src.recv() { 1 }
    default {
      unsafe { asm!("nop", clobber("r13"), options(nomem, nostack)) }
      91
    }
  }
  v
}

fn main() io -> Unit {
  /* 1. Struct layout sizes & alignments */
  assert(@size_of(RegC) == 24)
  assert(@align_of(RegC) == 8)
  assert(@size_of(IdtPtr) == 10)
  assert(@align_of(IdtPtr) == 1)
  assert(@size_of(PackedMix) == 15)
  assert(@align_of(PackedMix) == 1)
  assert(@size_of(PageTable) == 4096)
  assert(@align_of(PageTable) == 4096)

  /* 2. Packed unaligned field read/write */
  var pm = PackedMix(a: 0x11u8, b: 0x1122334455667788u64, c: 0x99AAu16, d: 0xDEADBEEFu32)
  assert(pm.a == 0x11u8)
  assert(pm.b == 0x1122334455667788u64)
  assert(pm.c == 0x99AAu16)
  assert(pm.d == 0xDEADBEEFu32)
  pm.b = 0xCAFEBABE12345678u64
  assert(pm.b == 0xCAFEBABE12345678u64)

  /* 3. Over-aligned global AND stack allocations */
  var stack_pt = PageTable(entries: [0u64; 512])
  stack_pt.entries[7] = 0x123456u64
  GLOBAL_PT.entries[3] = 0xABCDEFu64
  @align(64)
  var loc64: U64 = 99u64
  unsafe {
    let gaddr = int_from_ptr(addr_of(GLOBAL_PT))
    let saddr = int_from_ptr(addr_of(stack_pt))
    let laddr = int_from_ptr(addr_of(loc64))
    assert(gaddr % 4096usize == 0usize)
    assert(saddr % 4096usize == 0usize)
    assert(laddr % 64usize == 0usize)
  }
  assert(stack_pt.entries[7] == 0x123456u64)
  assert(GLOBAL_PT.entries[3] == 0xABCDEFu64)
  assert(loc64 == 99u64)

  /* 4. Inline asm clobbers, volatile barriers, subreg clobbers, fallback regs, and @naked */
  let csum = unsafe { test_cpuid_and_clobbers(100u64) }
  assert(csum == 831u64)
  let fb = unsafe { test_asm_fallback_callee_saved() }
  assert(fb == 225u64)
  let sr = unsafe { test_asm_subreg_clobbers() }
  assert(sr == 185u64)
  let cpd = unsafe { abi_do_cpuid(0u32) }
  assert(cpd != 0u32)
  let r12r = unsafe { abi_clob_r12(35u64) }
  assert(r12r == 42u64)
  let vsum = unsafe { test_volatile_loop() }
  assert(vsum == 304u64)
  let nk = unsafe { naked_add42(1000u64) }
  assert(nk == 1042u64)
  println("bm-user-ok:{csum}:{vsum}:{nk}:{fb}:{sr}")
}
'''
    p = os.path.join(td, "bm_user.swt")
    with open(p, "w") as f:
        f.write(src)

    outs = {}
    for mode, flag in [("release", "--release"), ("no-opt", "--no-opt")]:
        b = os.path.join(td, f"bm_user_{mode}")
        r = run([SWEAT, "build", p, flag, "--no-cache", "--human", "--verify-codegen", "-o", b])
        if r.returncode != 0:
            fail(f"bm_user ({mode}) failed to compile", r.stdout + r.stderr)
            return
        rr = run([b])
        if rr.returncode != 0:
            fail(f"bm_user ({mode}) runtime failure rc={rr.returncode}", rr.stdout + rr.stderr)
            return
        outs[mode] = rr.stdout.strip()
        if outs[mode] == "bm-user-ok:831:304:1042:225:185":
            ok(f"bm_user ({mode}) layout + packed + align(4096) + cpuid + fallback/subreg clobbers + volatile + @naked passed ({outs[mode]})")
        else:
            fail(f"bm_user ({mode}) unexpected output: {outs[mode]}")

    if outs.get("release") == outs.get("no-opt"):
        ok("--release == --no-opt exact parity across asm! clobbers, fallback regs, subregs & volatile barriers")
    else:
        fail("--release != --no-opt parity mismatch", str(outs))

    # The default arm contains the only mention of r13 in abi_nested.
    for mode in ("no-opt", "release"):
        dis = run(["llvm-objdump", "-d", os.path.join(td, f"bm_user_{mode}")]).stdout
        for name, reg in (("abi_do_cpuid", "rbx"), ("abi_clob_r12", "r12"), ("abi_nested", "r13")):
            match = re.search(rf"<{name}>:(.*?)(?:\n\n|\Z)", dis, re.S)
            block = match.group(1) if match else ""
            slot = r"(-0x[0-9a-f]+\(%rbp\))"
            save = re.search(rf"movq\s+%{reg},\s*{slot}", block)
            if save and re.search(rf"movq\s+{re.escape(save[1])},\s*%{reg}\b", block[save.end():]):
                ok(f"--{mode} {name} saves and restores %{reg}")
            else:
                fail(f"--{mode} {name} missing %{reg} save/restore", block or dis[:800])

    # Inspect the release disassembly for volatile barriers.
    m = re.search(r"<[^>]*test_volatile_loop[^>]*>:(.*?)(?:\n\n|\Z)", dis, re.S)
    if m and all(op in m.group(1) for op in ("lfence", "sfence", "mfence", "pause")):
        ok("optimizer preserved lfence/sfence/mfence/pause inside --release loop")
    else:
        fail("volatile/fence instructions missing in --release test_volatile_loop", m.group(1) if m else dis[:800])


def section_3_link_base_and_sections(td):
    print("\n=== 3. Static --link-base 0x100000 ET_EXEC & @section ELF64 Audit ===")
    src = r'''module bm_img

@section(".rodata.magic")
pub const MAGIC: [U32; 3] = [0x1BADB002u32, 0u32, 0xE4524FFEu32]

@section(".bss.kstack")
@align(4096)
pub var KSTACK: [U8; 16384]

@section(".text.boot")
export fn _start() unsafe -> Unit {
  let _ = addr_of(MAGIC[0])
  let _ = addr_of(KSTACK[0])
  asm!("cli", "hlt")
}
'''
    p = os.path.join(td, "bm_img.swt")
    out = os.path.join(td, "bm_img.elf")
    with open(p, "w") as f:
        f.write(src)
    r = run([SWEAT, "build", p, "--kernel", "--link-base", "0x100000", "--no-cache", "--human", "-o", out])
    if r.returncode != 0:
        fail("--kernel --link-base 0x100000 compile failed", r.stdout + r.stderr)
        return
    rh = run(["readelf", "-h", "-l", "-S", out]).stdout
    if ("Type:" in rh and "EXEC" in rh
            and "INTERP" not in rh
            and re.search(r"Entry point address:\s+0x100[0-9a-f]+", rh)
            and ".text.boot" in rh and ".rodata.magic" in rh and ".bss.kstack" in rh):
        ok("--kernel --link-base 0x100000 emitted valid ET_EXEC (0 PT_INTERP, Entry=0x100xxx, @section preserved)")
    else:
        fail("ET_EXEC / @section verification failed", rh)


def check_global_permissions(td):
    from pathlib import Path
    from test_native_layout import build, check_panic, execute, line_of, write_source

    work = Path(td)
    text = """module globals
use std.env (arg_count)
use std.io (println)
var counter: Int = 0
var delta: Int = 7
fn main() io {
  counter += delta
  if arg_count() > 1usize { assert counter == 0 }
  println("value {counter}")
}
"""
    free = """module free
pub var counter: Int = 7
export fn _start() unsafe -> Unit {
  let _ = addr_of(counter)
  let _ = "kernel"
}
"""
    src = write_source(work, "globals.swt", text)
    custom = write_source(work, "placed.swt", text.replace("var delta", '@section(".data.user")\nvar delta'))
    kernel = write_source(work, "free.swt", free)
    for target, arm in (("x86_64-linux", False), ("aarch64-linux", True)):
        out = work / f"globals-{target}"
        flags = ["--target", target, "--no-cache"]
        for mode in (["--release", "--strip"], ["--no-opt", "-g"]):
            build(SWEAT, src, out, flags + mode)
            _, _, loads, _ = elf_loads(out)
            assert [h[1] for h in loads] == [PF_R | PF_X, PF_R, PF_R | PF_W], loads
            # elf_loads checks virtual pages. Check file pages separately:
            # an alias of a read-only byte in the RX mapping is forbidden.
            for first, second in zip(loads, loads[1:]):
                assert ((first[2] + first[4] + PAGE - 1) & -PAGE) <= second[2], loads
            _, _, addr, off, size, attrs, _ = elf_sections(out)[".rodata"]
            ro = loads[1]
            assert size and attrs == "A" and 0 <= off - ro[2] == addr - ro[3] <= ro[4] - size, loads
            if not arm or shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64"):
                p = execute(out, qemu=arm)
                assert p.returncode == 0 and p.stdout == "value 7\n", p
                check_panic(out, ["trap"], src, line_of(text, "assert counter"), "in main", qemu=arm)
        for program, extra in ((src, ["--link-base", "0"]), (custom, []),
                               (kernel, ["--kernel", "--link-base", "0x100000"]),
                               (kernel, ["--freestanding"])):
            build(SWEAT, program, out, flags + extra)
            headers = parse_elf64(out)[2]
            assert [h[1] for h in headers if h[0] == PT_LOAD] == [PF_R | PF_X, PF_R | PF_W], headers
        ok(f"{target}: separate read-only data for hosted globals; explicit layouts preserved")


def section_4_live_qemu_ring0_kernel(td):
    print("\n=== 4. LIVE QEMU Ring-0 64-bit Kernel Boot (CR0.TS=1, IDT, int 0x80, RC Heap, SHA-512, Panic) ===")

    # 1. Tiny 32->64-bit Multiboot1 trampoline (GNU as).
    #    Sets up identity-mapped 4-level paging for first 1 GiB (2 MiB huge pages),
    #    switches to 64-bit Long Mode, EXPLICITLY SETS CR0.TS=1 (FPU/SSE trap!) so ANY
    #    accidental XMM/SSE instruction in Sweat kernel code triggers #NM and crashes QEMU,
    #    sets 64 KiB 16-byte-aligned stack, and calls Sweat `kmain`!
    boot_s = r'''
.section .multiboot, "a"
.align 4
.long 0x1BADB002
.long 0x00000000
.long -(0x1BADB002 + 0x00000000)

.section .bss
.align 4096
pml4:
  .skip 4096
pdpt:
  .skip 4096
pd0:
  .skip 4096
.align 16
boot_stack_bottom:
  .skip 65536
boot_stack_top:

.section .rodata
.align 8
gdt64:
  .quad 0x0000000000000000
  .quad 0x00AF9A000000FFFF  /* 0x08: 64-bit code segment (DPL=0, L=1) */
  .quad 0x00AF92000000FFFF  /* 0x10: 64-bit data segment (DPL=0) */
gdt64_ptr:
  .word (gdt64_ptr - gdt64 - 1)
  .quad gdt64

.section .text.boot32, "ax"
.code32
.global _multiboot_entry
_multiboot_entry:
  cli
  movl $boot_stack_top, %esp

  /* Build identity map [0 .. 1 GiB) using 512 x 2 MiB pages */
  movl $pdpt, %eax
  orl  $0x03, %eax
  movl %eax, pml4

  movl $pd0, %eax
  orl  $0x03, %eax
  movl %eax, pdpt

  xorl %ecx, %ecx
.Lmap_pd:
  movl %ecx, %eax
  shll $21, %eax
  orl  $0x83, %eax
  movl %eax, pd0(,%ecx,8)
  movl $0, pd0+4(,%ecx,8)
  incl %ecx
  cmpl $512, %ecx
  jne  .Lmap_pd

  /* Enable PAE (CR4.PAE = bit 5), keep OSFXSR=0 */
  movl %cr4, %eax
  orl  $(1 << 5), %eax
  movl %eax, %cr4

  /* Load PML4 into CR3 */
  movl $pml4, %eax
  movl %eax, %cr3

  /* Enable Long Mode (IA32_EFER.LME = bit 8) */
  movl $0xC0000080, %ecx
  rdmsr
  orl  $(1 << 8), %eax
  wrmsr

  /* Enable Paging (CR0.PG=bit 31) + Task-Switched (CR0.TS=bit 3) so ANY SSE/XMM traps #NM! */
  movl %cr0, %eax
  orl  $((1 << 31) | (1 << 3)), %eax
  movl %eax, %cr0

  lgdt gdt64_ptr
  ljmp $0x08, $_long_mode_start

.code64
.extern kmain
_long_mode_start:
  movw $0x10, %ax
  movw %ax, %ds
  movw %ax, %es
  movw %ax, %ss
  xorw %ax, %ax
  movw %ax, %fs
  movw %ax, %gs
  movq $boot_stack_top, %rsp
  andq $-16, %rsp
  xorq %rbp, %rbp
  call kmain
.Lhalt:
  cli
  hlt
  jmp .Lhalt
'''

    linker_ld = r'''
ENTRY(_multiboot_entry)
SECTIONS {
  . = 0x00100000;
  .multiboot ALIGN(4) : { *(.multiboot) }
  .text ALIGN(4096) : {
    *(.text.boot32)
    *(.text.boot)
    *(.text .text.*)
  }
  .rodata ALIGN(4096) : { *(.rodata .rodata.*) }
  .data ALIGN(4096) : { *(.data .data.*) }
  .bss ALIGN(4096) : {
    *(.bss .bss.* COMMON)
  }
}
'''

    kernel_swt = r'''module sweat_kernel

use std.rt (load_u8, load_u64, store_u8, store_u64, ptr_from_int, int_from_ptr, heap_live_count, str_ptr, str_len, to_u8, to_u16, to_u32, to_u64)
use std.pqc (sha512_hex)

/* --- Hardware Structs --- */
@repr(C, packed)
struct IdtEntry {
  off_lo: U16
  selector: U16
  ist: U8
  type_attr: U8
  off_mid: U16
  off_hi: U32
  zero: U32
}

@repr(C, packed)
struct IdtPtr {
  limit: U16
  base: U64
}

@align(4096)
struct PageTable {
  entries: [U64; 512]
}

/* --- Kernel Globals in Custom Sections --- */
@section(".bss.kheap")
@align(4096)
var KHEAP: [U8; 262144]

var KHEAP_POS: USize = 0usize
var KALLOC_CALLS: U64 = 0u64
var KDEALLOC_CALLS: U64 = 0u64

@align(4096)
var KERNEL_PT: PageTable

@align(16)
var IDT: [IdtEntry; 256]

var IDTR: IdtPtr
var IRQ80_COUNT: U64 = 0u64
var IRQ80_RIP: U64 = 0u64
var MMIO_BUF: [U64; 4]

/* --- Ring-0 Port I/O & COM1 Serial (0x3F8) --- */
fn outb(port: U16, val: U8) unsafe -> Unit {
  asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack))
}

fn inb(port: U16) unsafe -> U8 {
  var v: U8 = 0u8
  asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack))
  v
}

fn serial_init() unsafe -> Unit {
  outb(0x3F9u16, 0x00u8)
  outb(0x3FBu16, 0x80u8)
  outb(0x3F8u16, 0x03u8)
  outb(0x3F9u16, 0x00u8)
  outb(0x3FBu16, 0x03u8)
  outb(0x3FAu16, 0xC7u8)
  outb(0x3FCu16, 0x0Bu8)
}

fn serial_putc(c: U8) unsafe -> Unit {
  while (inb(0x3FDu16) & 0x20u8) == 0u8 {
    cpu_pause()
  }
  outb(0x3F8u16, c)
}

fn serial_write_raw(p: RawPtr, len: USize) unsafe -> Unit {
  var i: USize = 0usize
  while i < len {
    serial_putc(load_u8(p, i))
    i += 1usize
  }
}

fn serial_puts(s: String) unsafe -> Unit {
  serial_write_raw(str_ptr(s), str_len(s))
}

fn serial_put_u64(v: U64) unsafe -> Unit {
  if v == 0u64 {
    serial_putc(48u8)
    return
  }
  var buf: [U8; 24] = [0u8; 24]
  var n: USize = 0usize
  var cur = v
  while cur > 0u64 {
    let d = cur % 10u64
    buf[n] = to_u8(48u64 + d)
    cur = cur / 10u64
    n += 1usize
  }
  while n > 0usize {
    n -= 1usize
    serial_putc(buf[n])
  }
}

fn qemu_exit(code: U8) unsafe -> Unit {
  outb(0x00F4u16, code)
  asm!("cli", "hlt")
}

/* --- Pluggable Ring-0 @global_allocator & @global_dealloc (ZERO syscalls!) --- */
@global_allocator
fn kalloc(size: USize, align: USize) unsafe -> RawPtr {
  var al = align
  if al < 16usize {
    al = 16usize
  }
  let base = int_from_ptr(addr_of(KHEAP[0]))
  let cur = base + KHEAP_POS
  let mask = al - 1usize
  let aligned = (cur + mask) & (0xffffffffffffffffusize ^ mask)
  let new_pos = (aligned - base) + size
  if new_pos > 262144usize {
    return ptr_from_int(0usize)
  }
  KHEAP_POS = new_pos
  KALLOC_CALLS += 1u64
  ptr_from_int(aligned)
}

@global_dealloc
fn kdealloc(ptr: RawPtr, size: USize, align: USize) unsafe -> Unit {
  let _ = ptr
  let _ = size
  let _ = align
  KDEALLOC_CALLS += 1u64
}

/* --- Pluggable Ring-0 @panic_handler --- */
@panic_handler
fn kernel_panic(msg_ptr: RawPtr, msg_len: USize) unsafe -> Unit {
  serial_puts("KERNEL_PANIC:")
  serial_write_raw(msg_ptr, msg_len)
  serial_putc(10u8)
  qemu_exit(0u8)
}

/* --- Live Ring-0 @interrupt Handler (saves all 15 GPRs, returns via iretq!) --- */
@interrupt
export fn isr80(frame: RawPtr) unsafe -> Unit {
  IRQ80_COUNT += 1u64
  IRQ80_RIP = volatile_read_u64(frame)
}

/* --- @naked Kernel Utility --- */
@naked
fn naked_triple_plus1(x: U64) unsafe -> U64 {
  asm!(
    "mov rax, rdi",
    "add rax, rdi",
    "add rax, rdi",
    "add rax, 1",
    "ret"
  )
}

fn set_idt_gate(vec: USize, handler: U64) -> Unit {
  IDT[vec] = IdtEntry(
    off_lo: to_u16(handler & 0xFFFFu64),
    selector: 0x08u16,
    ist: 0u8,
    type_attr: 0x8Eu8,
    off_mid: to_u16((handler >> 16u64) & 0xFFFFu64),
    off_hi: to_u32((handler >> 32u64) & 0xFFFFFFFFu64),
    zero: 0u32
  )
}

/* --- Exercise Sweat RC String + List[Int] + Box[Int] + std.pqc SHA-512 in Ring 0 --- */
fn test_ring0_rc_and_pqc() unsafe -> Unit {
  let s1 = "Ring0-"
  let s2 = "Sweat"
  let s3 = s1 + s2
  assert(s3 == "Ring0-Sweat")
  assert(s3 != "Ring0-Other")

  var nums: List[Int] = List.empty()
  var i: Int = 1
  while i <= 10 {
    nums.push(i * i)
    i += 1
  }
  var total: Int = 0
  for n in nums {
    total += n
  }
  assert(total == 385)

  var bx = Box.new(777)
  assert(bx.get() == 777)
  bx.set(999)
  assert(bx.get() == 999)

  let digest = sha512_hex("abc")
  let want = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
  assert(digest == want)
  serial_puts("RING0_SHA512_OK:")
  serial_puts(digest)
  serial_putc(10u8)
}

@section(".text.boot")
export fn kmain() unsafe -> Unit {
  serial_init()
  serial_puts("SWEAT_RING0_BOOT_OK\n")

  /* 1. Volatile MMIO + Fences */
  let mp = addr_of(MMIO_BUF[0])
  volatile_write_u8(mp, 0x5Au8)
  fence_release()
  fence_acquire()
  assert(volatile_read_u8(mp) == 0x5Au8)
  volatile_write_u32(mp, 0x13579BDFu32)
  fence_seq_cst()
  assert(volatile_read_u32(mp) == 0x13579BDFu32)
  volatile_write_u64(mp, 0x0123456789ABCDEFu64)
  assert(volatile_read_u64(mp) == 0x0123456789ABCDEFu64)
  serial_puts("RING0_VOLATILE_OK\n")

  /* 2. @repr(C, packed) & @align(4096) PageTable + IDT + live int 0x80 */
  assert(@size_of(IdtEntry) == 16)
  assert(@size_of(IdtPtr) == 10)
  assert(@align_of(IdtPtr) == 1)
  assert(@size_of(PageTable) == 4096)
  assert(@align_of(PageTable) == 4096)

  var stack_pt = PageTable(entries: [0u64; 512])
  stack_pt.entries[0] = 0x1003u64
  KERNEL_PT.entries[0] = 0x2003u64
  assert(int_from_ptr(addr_of(KERNEL_PT)) % 4096usize == 0usize)
  assert(int_from_ptr(addr_of(stack_pt)) % 4096usize == 0usize)
  assert(stack_pt.entries[0] == 0x1003u64)
  assert(KERNEL_PT.entries[0] == 0x2003u64)

  let isr_addr = to_u64(int_from_ptr(fn_addr(isr80)))
  set_idt_gate(0x80usize, isr_addr)
  IDTR = IdtPtr(limit: 4095u16, base: to_u64(int_from_ptr(addr_of(IDT[0]))))
  let idtr_p = addr_of(IDTR)
  asm!("lidt [{0}]", in(reg) idtr_p)

  /* Preserve 5 live GPR locals across hardware int 0x80 -> isr80 -> iretq! */
  let k1: U64 = 1001u64
  let k2: U64 = 2002u64
  let k3: U64 = 3003u64
  let k4: U64 = 4004u64
  let k5: U64 = 5005u64
  asm!("int 0x80")
  asm!("int 0x80")
  assert(IRQ80_COUNT == 2u64)
  assert(IRQ80_RIP != 0u64)
  assert(k1 + k2 + k3 + k4 + k5 == 15015u64)
  serial_puts("RING0_IDT_INT80_OK:count=")
  serial_put_u64(IRQ80_COUNT)
  serial_putc(10u8)

  /* 3. @naked check */
  assert(naked_triple_plus1(100u64) == 301u64)
  serial_puts("RING0_NAKED_OK\n")

  /* 4. Live Ring-0 @global_allocator + RC String/List/Box + SHA-512 + 0 leaks! */
  test_ring0_rc_and_pqc()
  let live = heap_live_count()
  assert(live == 0u64)
  assert(KALLOC_CALLS > 0u64)
  assert(KDEALLOC_CALLS == KALLOC_CALLS)
  serial_puts("RING0_HEAP_0LEAK_OK:allocs=")
  serial_put_u64(KALLOC_CALLS)
  serial_putc(10u8)

  /* 5. Trigger intentional assert panic -> @panic_handler prints & exits QEMU cleanly! */
  assert(1 == 2)
}
'''

    boot_s_path = os.path.join(td, "boot.S")
    boot_o_path = os.path.join(td, "boot.o")
    ld_path = os.path.join(td, "kernel.ld")
    k_swt_path = os.path.join(td, "kernel.swt")
    k_o_path = os.path.join(td, "kernel.o")
    k_elf64 = os.path.join(td, "kernel64.elf")
    k_elf32 = os.path.join(td, "kernel32.elf")

    with open(boot_s_path, "w") as f:
        f.write(boot_s)
    with open(ld_path, "w") as f:
        f.write(linker_ld)
    with open(k_swt_path, "w") as f:
        f.write(kernel_swt)

    # Assemble boot trampoline
    r = run(["/usr/bin/as", "--64", boot_s_path, "-o", boot_o_path])
    if r.returncode != 0:
        fail("assemble boot.S failed", r.stdout + r.stderr)
        return
    ok("assembled 32->64-bit Multiboot trampoline (CR0.TS=1 FPU/SSE hardware trap enabled)")

    # Compile Sweat kernel with --kernel --emit-obj
    r = run([SWEAT, "build", k_swt_path, "--kernel", "--emit-obj", "--no-cache", "--human", "-o", k_o_path])
    if r.returncode != 0:
        fail("compile kernel.swt --kernel --emit-obj failed", r.stdout + r.stderr)
        return
    ok("compiled 64-bit Sweat kernel.swt --kernel --emit-obj")

    # Static disassembly & ELF audit on Sweat kernel.o
    dis = run(["llvm-objdump", "-d", k_o_path]).stdout
    shdrs = run(["readelf", "-S", k_o_path]).stdout
    xmm_hits = re.findall(r"\b[xyz]mm\d+\b", dis, re.I)
    sys_hits = re.findall(r"\bsyscall\b", dis, re.I)
    rz_hits = re.findall(r"-(?:0x)?[0-9a-f]+\(%rsp\)", dis, re.I)
    if not xmm_hits:
        ok("llvm-objdump audit on kernel.o: ZERO xmm/ymm/zmm SIMD instructions")
    else:
        fail(f"kernel.o contains {len(xmm_hits)} SIMD/XMM instructions!", str(xmm_hits[:20]))
    if not sys_hits:
        ok("llvm-objdump audit on kernel.o: ZERO syscall instructions")
    else:
        fail(f"kernel.o contains {len(sys_hits)} syscall instructions!", str(sys_hits[:10]))
    if not rz_hits:
        ok("llvm-objdump audit on kernel.o: ZERO negative-rsp red-zone accesses")
    else:
        fail(f"kernel.o contains red-zone accesses!", str(rz_hits[:10]))
    if "iretq" in dis:
        ok("llvm-objdump audit on kernel.o: @interrupt isr80 returns via iretq")
    else:
        fail("iretq missing from kernel.o disassembly")
    if ".text.boot" in shdrs and ".bss.kheap" in shdrs:
        ok("readelf -S audit on kernel.o: custom @section(.text.boot, .bss.kheap) preserved")
    else:
        fail("custom @section headers missing in kernel.o", shdrs)

    # Link with /usr/bin/ld -T kernel.ld -> elf64 -> objcopy -O elf32-i386 for QEMU Multiboot1
    r = run(["/usr/bin/ld", "-m", "elf_x86_64", "-nostdlib", "-z", "max-page-size=0x1000", "-T", ld_path, boot_o_path, k_o_path, "-o", k_elf64])
    if r.returncode != 0:
        fail("linking kernel with /usr/bin/ld -T kernel.ld failed", r.stdout + r.stderr)
        return
    r = run(["/usr/bin/objcopy", "-O", "elf32-i386", k_elf64, k_elf32])
    if r.returncode != 0:
        fail("objcopy -O elf32-i386 failed", r.stdout + r.stderr)
        return
    ok("linked kernel64.elf via /usr/bin/ld -T kernel.ld and prepared Multiboot ELF32 image")

    # BOOT LIVE IN QEMU x86-64!
    qemu_cmd = [
        "/usr/bin/qemu-system-x86_64",
        "-kernel", k_elf32,
        "-nographic",
        "-no-reboot",
        "-m", "64M",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]
    r = run(qemu_cmd, timeout=20)
    serial = r.stdout
    print("  --- LIVE QEMU Ring-0 Serial Output ---")
    for ln in serial.strip().splitlines():
        print(f"    | {ln}")
    print(f"  --- QEMU exit code: {r.returncode} ---")

    # isa-debug-exit returns (val << 1) | 1; writing 0 to 0xf4 exits with status 1
    expected_markers = [
        "SWEAT_RING0_BOOT_OK",
        "RING0_VOLATILE_OK",
        "RING0_IDT_INT80_OK:count=2",
        "RING0_NAKED_OK",
        "RING0_SHA512_OK:ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "RING0_HEAP_0LEAK_OK:allocs=",
        "KERNEL_PANIC:assertion failed",
    ]
    missing = [m for m in expected_markers if m not in serial]
    if r.returncode == 1 and not missing:
        ok("LIVE QEMU Ring-0 64-bit Sweat kernel booted, passed COM1/MMIO/IDT+int0x80+iretq/@naked/RC-heap(0 leaks)/SHA-512/@panic_handler, and exited cleanly!")
    else:
        fail(f"LIVE QEMU Ring-0 boot check failed (rc={r.returncode}, missing={missing})", serial + "\n" + r.stderr)


def section_5_aarch64_el1_kernel(td):
    print("\n=== 5. AArch64 EL1 Bare-Metal Kernel (--target aarch64-linux --kernel --emit-obj) ===")
    src = r'''module a64_el1_kernel

use std.rt (ptr_from_int, int_from_ptr, to_u64)

@repr(C, packed)
struct ArmDesc {
  tag: U8
  addr: U64
  flags: U16
}

@align(4096)
struct ArmPageTable {
  entries: [U64; 512]
}

@section(".bss.kpt")
@align(4096)
pub var EL1_PT: ArmPageTable

@section(".bss.kheap")
@align(4096)
var A64_HEAP: [U8; 16384]
var A64_POS: USize = 0usize

@global_allocator
fn a64_kalloc(size: USize, align: USize) unsafe -> RawPtr {
  let base = int_from_ptr(addr_of(A64_HEAP[0]))
  let p = base + A64_POS
  A64_POS += size
  ptr_from_int(p)
}

@global_dealloc
fn a64_kdealloc(ptr: RawPtr, size: USize, align: USize) unsafe -> Unit {
  let _ = ptr
  let _ = size
  let _ = align
}

@panic_handler
fn a64_panic(msg_ptr: RawPtr, msg_len: USize) unsafe -> Unit {
  let _ = msg_ptr
  let _ = msg_len
  asm!("wfi")
}

@naked
export fn el1_wfi_loop() unsafe -> Unit {
  asm!("wfi", "ret")
}

@interrupt
export fn el1_irq_handler(frame: RawPtr) unsafe -> Unit {
  let v = volatile_read_u32(frame)
  volatile_write_u32(frame, v + 1u32)
}

@section(".text.el1")
export fn el1_main(mmio: RawPtr) unsafe -> U64 {
  assert(@size_of(ArmDesc) == 11)
  assert(@align_of(ArmDesc) == 1)
  assert(@size_of(ArmPageTable) == 4096)
  assert(@align_of(ArmPageTable) == 4096)

  var el: U64 = 0u64
  asm!(
    "mrs {0}, CurrentEL",
    "dsb sy",
    "isb",
    "tlbi vmalle1",
    out(reg) el
  )
  volatile_write_u32(mmio, 0x55AAu32)
  fence_seq_cst()
  cpu_pause()
  let r = to_u64(volatile_read_u32(mmio))
  let pc = to_u64(popcnt(el | r))
  EL1_PT.entries[0] = el | r | pc
  let d = ArmDesc(tag: 1u8, addr: el, flags: 2u16)
  d.addr + r + pc
}
'''
    p = os.path.join(td, "a64_el1.swt")
    out = os.path.join(td, "a64_el1.o")
    with open(p, "w") as f:
        f.write(src)
    r = run([SWEAT, "build", p, "--target", "aarch64-linux", "--kernel", "--emit-obj", "--no-cache", "--human", "-o", out])
    if r.returncode != 0:
        fail("AArch64 --kernel --emit-obj compile failed", r.stdout + r.stderr)
        return
    shdrs = run(["readelf", "-S", out]).stdout
    dis = run(["llvm-objdump", "-d", out]).stdout

    if ".text.el1" in shdrs and ".bss.kpt" in shdrs:
        ok("AArch64 EL1 readelf -S: custom @section(.text.el1, .bss.kpt) preserved")
    else:
        fail("AArch64 EL1 custom sections missing", shdrs)

    required_ops = ["mrs", "dsb\tsy", "isb", "tlbi\tvmalle1", "eret", "dmb\tish", "wfi", "yield"]
    missing = [op for op in required_ops if op not in dis]
    if not missing:
        ok("AArch64 EL1 llvm-objdump: verified mrs, dsb sy, isb, tlbi vmalle1, eret, dmb ish, wfi, yield")
    else:
        fail(f"AArch64 EL1 missing expected instructions: {missing}", dis)

    svc_hits = re.findall(r"\bsvc\b", dis)
    fp_hits = re.findall(r"\b(?:fadd|fsub|fmul|fdiv|fmov|fcmp)\b|\b[vq]\d+\b", dis)
    if not svc_hits:
        ok("AArch64 EL1 llvm-objdump: ZERO svc (Linux syscall) instructions")
    else:
        fail(f"AArch64 EL1 contains svc instructions!", str(svc_hits))
    if not fp_hits:
        ok("AArch64 EL1 llvm-objdump: ZERO FP/NEON/SIMD instructions (incl. scalar SWAR popcnt)")
    else:
        fail(f"AArch64 EL1 contains FP/NEON instructions!", str(fp_hits[:20]))


def section_6_tase_os_flagship(td):
    print("\n=== 6. Flagship `examples/tase-os/` (Live OVMF UEFI Boot + Live QEMU Ring-0 Kernel) ===")
    boot_pkg = os.path.join(ROOT, "examples", "tase-os", "boot")
    kern_pkg = os.path.join(ROOT, "examples", "tase-os", "kernel")

    # 6a. sweat fmt --check on both packages
    for label, pkg in [("examples/tase-os/boot", boot_pkg), ("examples/tase-os/kernel", kern_pkg)]:
        r = run([SWEAT, "fmt", pkg, "--check", "--human"])
        if r.returncode == 0:
            ok(f"sweat fmt --check {label} passed")
        else:
            fail(f"sweat fmt --check {label} failed", r.stdout + r.stderr)

    # 6b. Build & LIVE EDK2 OVMF boot of examples/tase-os/boot
    efi_path = os.path.join(td, "tase_os_boot.efi")
    r = run([SWEAT, "build", boot_pkg, "--target", "uefi-x64", "--no-cache", "--human", "-o", efi_path])
    if r.returncode != 0:
        fail("build examples/tase-os/boot --target uefi-x64 failed", r.stdout + r.stderr)
    else:
        ok(f"built examples/tase-os/boot -> BOOTX64.EFI ({os.path.getsize(efi_path)} B)")
        esp_dir = os.path.join(td, "tase_os_esp")
        os.makedirs(os.path.join(esp_dir, "EFI", "BOOT"), exist_ok=True)
        shutil.copy2(efi_path, os.path.join(esp_dir, "EFI", "BOOT", "BOOTX64.EFI"))
        ovmf_cmd = [
            "/usr/bin/qemu-system-x86_64",
            "-bios", OVMF_FD,
            "-drive", f"file=fat:rw:{esp_dir},format=raw",
            "-net", "none",
            "-nographic",
            "-no-reboot",
        ]
        rq = run(ovmf_cmd, timeout=25)
        want_uefi = [
            "TASE_OS_UEFI_BOOT_START",
            "UEFI_REV:",
            "UEFI_MMAP_ENTRIES:",
            "UEFI_SHA512:ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "TASE_OS_UEFI_OK",
        ]
        miss = [m for m in want_uefi if m not in rq.stdout]
        if rq.returncode == 0 and not miss and "SWEAT PANIC" not in rq.stdout:
            ok("LIVE OVMF boot of examples/tase-os/boot passed (EFI SystemTable + GetMemoryMap + SHA-512 + ResetSystem)")
        else:
            fail(f"LIVE OVMF boot of examples/tase-os/boot failed (rc={rq.returncode}, missing={miss})", rq.stdout + rq.stderr)

    # 6c. Build, audit & LIVE QEMU Ring-0 (CR0.TS=1) boot of examples/tase-os/kernel
    ko_path = os.path.join(td, "tase_os_kernel.o")
    r = run([SWEAT, "build", kern_pkg, "--kernel", "--emit-obj", "--no-cache", "--human", "-o", ko_path])
    if r.returncode != 0:
        fail("build examples/tase-os/kernel --kernel --emit-obj failed", r.stdout + r.stderr)
        return
    dis = run(["llvm-objdump", "-d", ko_path]).stdout
    shdrs = run(["readelf", "-S", ko_path]).stdout
    xmm_hits = re.findall(r"\b[xyz]mm\d+\b", dis, re.I)
    sys_hits = re.findall(r"\bsyscall\b", dis, re.I)
    rz_hits = re.findall(r"-(?:0x)?[0-9a-f]+\(%rsp\)", dis, re.I)
    if not xmm_hits and not sys_hits and not rz_hits and "iretq" in dis and ".bss.karena" in shdrs and ".bss.kpt" in shdrs:
        ok("examples/tase-os/kernel.o audit: 0 XMM, 0 syscall, 0 red-zone, iretq + custom @section verified")
    else:
        fail("examples/tase-os/kernel.o static audit failed", f"xmm={xmm_hits[:5]} sys={sys_hits[:5]} rz={rz_hits[:5]}")

    boot_o_path = os.path.join(td, "boot.o")
    ld_path = os.path.join(td, "kernel.ld")
    k64 = os.path.join(td, "tase_os_k64.elf")
    k32 = os.path.join(td, "tase_os_k32.elf")
    r = run(["/usr/bin/ld", "-m", "elf_x86_64", "-nostdlib", "-z", "max-page-size=0x1000", "-T", ld_path, boot_o_path, ko_path, "-o", k64])
    if r.returncode != 0:
        fail("linking examples/tase-os/kernel failed", r.stdout + r.stderr)
        return
    r = run(["/usr/bin/objcopy", "-O", "elf32-i386", k64, k32])
    if r.returncode != 0:
        fail("objcopy examples/tase-os/kernel failed", r.stdout + r.stderr)
        return
    rq = run([
        "/usr/bin/qemu-system-x86_64",
        "-kernel", k32,
        "-nographic",
        "-no-reboot",
        "-m", "64M",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ], timeout=20)
    want_kern = [
        "TASE_OS_KERNEL_BOOT_OK",
        "TASE_OS_PMM_OK:free=62",
        "TASE_OS_IDT_OK:count=2",
        "TASE_OS_ARENA_OK",
        "TASE_OS_RING_OK:sum=3600",
        "TASE_OS_SHA512_OK:ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "TASE_OS_HEAP_0LEAK_OK:allocs=",
        "TASE_OS_KERNEL_ALL_OK",
    ]
    miss = [m for m in want_kern if m not in rq.stdout]
    if rq.returncode == 1 and not miss:
        ok("LIVE QEMU Ring-0 boot of examples/tase-os/kernel passed (CR0.TS=1, ctz PMM, IDT+int0x80+iretq, Arena.from_buffer, RingBuf, SHA-512, 0 leaks)")
    else:
        fail(f"LIVE QEMU Ring-0 boot of examples/tase-os/kernel failed (rc={rq.returncode}, missing={miss})", rq.stdout + rq.stderr)


def main():
    global SWEAT
    ap = argparse.ArgumentParser(description="Sweat Bare-Metal & OS-Kernel Verification Suite")
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    SWEAT = os.path.abspath(args.compiler)
    print(f"Using compiler: {SWEAT}")
    with tempfile.TemporaryDirectory(prefix="sweat-baremetal-") as td:
        section_1_negative_tests(td)
        section_2_layout_volatile_asm_parity(td)
        section_3_link_base_and_sections(td)
        check_global_permissions(td)
        section_4_live_qemu_ring0_kernel(td)
        section_5_aarch64_el1_kernel(td)
        section_6_tase_os_flagship(td)

    print(f"\n=== Bare-Metal & OS-Kernel Suite Summary: {PASSED} passed, {FAILED} failed ===")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
