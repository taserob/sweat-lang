#!/usr/bin/env python3
"""Comprehensive UEFI x86-64 (--target uefi-x64) Test Suite.

Verifies native PE32+ UEFI Application emission and LIVE boot execution on real
EDK2 OVMF UEFI firmware under qemu-system-x86_64:
  1. Strict PE32+/UEFI binary validation (Subsystem=10, DllCharacteristics=0x0160,
     zero .idata/imports, zero RWX sections, valid .reloc, exact PE CheckSum,
     llvm-objdump -p -d, llvm-readobj, target aliases & incremental cache separation).
  2. Live OVMF boot: Minimal 3-line `fn main()` Hello UEFI + clean `exit(0)` shutdown.
  3. Live OVMF boot: Direct `pub fn efi_main(image_handle, system_table)` writing
     manual UTF-16LE via `ConOut->OutputString` and shutting down via
     `RuntimeServices->ResetSystem(EfiResetShutdown)`.
  4. Live OVMF boot: Clean `efi_main` returning `0u64` (`EFI_SUCCESS`) back to
     OVMF firmware without fault/crash (verified with clean transition to BDS/Shell).
  5. Live OVMF boot: Complex Sweat computation (structs, loops, recursion, arrays,
     inout/ref, 10-arg Win64 stack frames) + `EFI_SYSTEM_TABLE` signature ("IBI SYST"),
     `EFI_BOOT_SERVICES` ("BOOTSERV"), `EFI_RUNTIME_SERVICES` ("RUNTSERV"), UEFI
     revision & FirmwareVendor ("EDK II") readback, live `BootServices->AllocatePool` /
     `FreePool`, Sweat `heap_alloc`/`heap_free`/`buf_alloc`/`buf_free`, and 5-arg
     `BootServices->GetMemoryMap` (Win64 stack arg 5).
  6. Live OVMF boot: Pure zero-libc Sweat FIPS 180-4 SHA-512 running inside
     `BOOTX64.EFI` on OVMF (tested under both `-bios OVMF.4m.fd` and pflash
     `OVMF_CODE.4m.fd` + `OVMF_VARS.4m.fd`), printing exact NIST digests.
"""

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU_X64 = shutil.which("qemu-system-x86_64") or "/usr/bin/qemu-system-x86_64"
LLVM_OBJDUMP = shutil.which("llvm-objdump") or "/usr/bin/llvm-objdump"
LLVM_READOBJ = shutil.which("llvm-readobj") or "/usr/bin/llvm-readobj"
OVMF_FD = "/usr/share/edk2/x64/OVMF.4m.fd"
OVMF_CODE = "/usr/share/edk2/x64/OVMF_CODE.4m.fd"
OVMF_VARS = "/usr/share/edk2/x64/OVMF_VARS.4m.fd"
if not os.path.isfile(OVMF_FD):
    OVMF_FD = "/usr/share/ovmf/OVMF.fd"
if not os.path.isfile(OVMF_CODE):
    OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.fd"
    OVMF_VARS = "/usr/share/OVMF/OVMF_VARS_4M.fd"


passed = 0
failed = 0


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(args, cwd=None, timeout=60):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def compute_pe_checksum(data: bytes, csum_off: int) -> int:
    """Independent Microsoft CheckSumMappedFile implementation."""
    assert len(data) % 4 == 0, f"PE size not 4-byte aligned: {len(data)}"
    checksum = 0
    for off in range(0, len(data), 4):
        if off == csum_off:
            continue
        dw = struct.unpack_from("<I", data, off)[0]
        checksum += dw
        if checksum >= (1 << 32):
            checksum = (checksum & 0xFFFFFFFF) + (checksum >> 32)
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum = (checksum + (checksum >> 16)) & 0xFFFF
    return (checksum + len(data)) & 0xFFFFFFFF


def parse_uefi_pe32plus(path: str):
    """Strict PE32+ / UEFI 2.10 Application validator."""
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) >= 0x400, f"truncated UEFI PE: {len(data)}"
    assert data[:2] == b"MZ", f"bad DOS magic: {data[:2]!r}"
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert e_lfanew == 0x80, f"unexpected e_lfanew: {e_lfanew:#x}"
    assert data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00", "missing PE\\0\\0 signature"

    # COFF File Header (20 bytes)
    coff_off = e_lfanew + 4
    machine, nsects, _ts, _symtab, _nsyms, opt_sz, chars = struct.unpack_from("<HHIIIHH", data, coff_off)
    assert machine == 0x8664, f"bad COFF machine: {machine:#x}"
    assert nsects == 4, f"expected 4 UEFI sections (.text,.rdata,.data,.reloc), got {nsects}"
    assert opt_sz == 240, f"expected SizeOfOptionalHeader 240, got {opt_sz}"
    assert (chars & 0x0002) != 0, f"EXECUTABLE_IMAGE missing: {chars:#x}"
    assert (chars & 0x0001) == 0, f"RELOCS_STRIPPED must NOT be set on UEFI image: {chars:#x}"

    # PE32+ Optional Header (240 bytes)
    opt_off = coff_off + 20
    (
        magic, _lmaj, _lmin, sz_code, sz_idata, _sz_udata, entry_rva, base_code,
        image_base, sect_align, file_align, _os_maj, _os_min, _img_maj, _img_min,
        _sub_maj, _sub_min, _win32_ver, sz_image, sz_headers, csum, subsys, dll_chars,
        _stk_res, _stk_com, _heap_res, _heap_com, _loader_flags, num_dd
    ) = struct.unpack_from("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", data, opt_off)

    assert magic == 0x020B, f"bad PE32+ magic: {magic:#x}"
    assert sect_align == 0x1000, f"UEFI SectionAlignment must be 0x1000, got {sect_align:#x}"
    assert file_align == 0x200, f"FileAlignment must be 0x200, got {file_align:#x}"
    assert sz_headers == 0x400, f"expected SizeOfHeaders 0x400, got {sz_headers:#x}"
    assert sz_image % sect_align == 0, f"SizeOfImage not aligned: {sz_image:#x}"
    assert entry_rva >= 0x1000, f"bad AddressOfEntryPoint: {entry_rva:#x}"
    assert base_code == 0x1000, f"bad BaseOfCode: {base_code:#x}"
    assert subsys == 10, f"expected Subsystem 10 (IMAGE_SUBSYSTEM_EFI_APPLICATION), got {subsys}"
    assert dll_chars == 0x0160, f"expected DllCharacteristics 0x0160 (HIGH_ENTROPY_VA|DYNAMIC_BASE|NX_COMPAT), got {dll_chars:#x}"
    assert num_dd == 16, f"expected 16 data directories, got {num_dd}"

    # Verify exact PE CheckSum
    csum_off = opt_off + 0x40
    expected_csum = compute_pe_checksum(data, csum_off)
    assert csum != 0 and csum == expected_csum, f"bad PE CheckSum: stored={csum:#x}, expected={expected_csum:#x}"

    # Data Directories: ZERO imports, ZERO IAT, valid BASERELOC (entry 5)
    dd_off = opt_off + 112
    data_dirs = [struct.unpack_from("<II", data, dd_off + i * 8) for i in range(16)]
    assert data_dirs[1] == (0, 0), f"UEFI must have ZERO Import Table, got {data_dirs[1]}"
    assert data_dirs[12] == (0, 0), f"UEFI must have ZERO IAT, got {data_dirs[12]}"
    reloc_dir_rva, reloc_dir_sz = data_dirs[5]
    assert reloc_dir_rva > 0 and reloc_dir_sz >= 8, f"invalid BASERELOC directory: {data_dirs[5]}"

    # Section Headers
    sh_off = opt_off + opt_sz
    sections = {}
    prev_end_rva = 0x1000
    for i in range(nsects):
        nm_r, vsize, rva, raw_sz, raw_off, _pr, _pl, _nr, _nl, schars = struct.unpack_from(
            "<8sIIIIIIHHI", data, sh_off + i * 40
        )
        nm = nm_r.split(b"\x00", 1)[0].decode("ascii")
        assert raw_off % file_align == 0 and raw_sz % file_align == 0, f"unaligned raw section {nm}"
        assert rva % sect_align == 0, f"unaligned section RVA {nm}: {rva:#x}"
        assert raw_off + raw_sz <= len(data), f"section {nm} exceeds file size"
        assert rva >= prev_end_rva, f"overlapping section {nm}: {rva:#x} < {prev_end_rva:#x}"
        # Strict W^X: NEVER RWX (MEM_WRITE=0x80000000 | MEM_EXECUTE=0x20000000)
        is_w = (schars & 0x80000000) != 0
        is_x = (schars & 0x20000000) != 0
        assert not (is_w and is_x), f"RWX section forbidden in UEFI: {nm} chars={schars:#x}"
        prev_end_rva = rva + ((max(vsize, 1) + sect_align - 1) & ~(sect_align - 1))
        sections[nm] = {
            "vsize": vsize,
            "rva": rva,
            "raw_sz": raw_sz,
            "raw_off": raw_off,
            "chars": schars,
        }

    assert ".idata" not in sections, "UEFI image must NOT contain .idata"
    assert b"kernel32.dll" not in data.lower(), "UEFI image must NOT reference kernel32.dll"
    assert sections[".text"]["rva"] == 0x1000 and sections[".text"]["chars"] == 0x60000020
    assert sections[".rdata"]["chars"] == 0x40000040
    assert sections[".data"]["chars"] == 0xC0000040
    assert sections[".reloc"]["chars"] == 0x42000040
    assert sz_image == prev_end_rva, f"SizeOfImage mismatch: {sz_image:#x} vs {prev_end_rva:#x}"
    assert sections[".text"]["rva"] <= entry_rva < sections[".text"]["rva"] + sections[".text"]["vsize"]

    # Validate .reloc base-relocation blocks
    rel_sec = sections[".reloc"]
    assert reloc_dir_rva == rel_sec["rva"] and reloc_dir_sz <= rel_sec["vsize"]
    rel_bytes = data[rel_sec["raw_off"] : rel_sec["raw_off"] + reloc_dir_sz]
    pos = 0
    blocks = 0
    while pos < len(rel_bytes):
        assert pos + 8 <= len(rel_bytes), "truncated .reloc block header"
        page_rva, blk_sz = struct.unpack_from("<II", rel_bytes, pos)
        assert blk_sz >= 8 and blk_sz % 4 == 0 and pos + blk_sz <= len(rel_bytes), f"bad .reloc block size {blk_sz}"
        assert page_rva % 0x1000 == 0, f"unaligned .reloc page RVA {page_rva:#x}"
        for eoff in range(pos + 8, pos + blk_sz, 2):
            entry = struct.unpack_from("<H", rel_bytes, eoff)[0]
            rtype = entry >> 12
            assert rtype in (0, 10), f"unexpected relocation type {rtype} in .reloc"
        pos += blk_sz
        blocks += 1
    assert blocks >= 1, "expected at least one valid .reloc block"

    # Cross-check with pefile if installed
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=False)
        assert pe.OPTIONAL_HEADER.Subsystem == 10
        assert pe.OPTIONAL_HEADER.CheckSum == pe.generate_checksum()
        assert not hasattr(pe, "DIRECTORY_ENTRY_IMPORT")
        assert hasattr(pe, "DIRECTORY_ENTRY_BASERELOC")
        pe.close()
    except ImportError:
        pass

    return {
        "data": data,
        "entry_rva": entry_rva,
        "image_base": image_base,
        "checksum": csum,
        "sections": sections,
        "reloc_blocks": blocks,
    }


def build_uefi(compiler: str, src_path: str, out_efi: str, target_triple="uefi-x64", extra_args=None):
    cmd = [compiler, "build", src_path, "--target", target_triple, "--no-cache", "-o", out_efi, "--human"]
    if extra_args:
        cmd.extend(extra_args)
    return run_cmd(cmd)


def boot_ovmf(efi_path: str, td: str, name: str, use_pflash: bool = False, timeout: int = 25):
    """Create a temporary FAT ESP with EFI/BOOT/BOOTX64.EFI and boot LIVE on real EDK2 OVMF."""
    esp_dir = os.path.join(td, f"esp_{name}")
    boot_dir = os.path.join(esp_dir, "EFI", "BOOT")
    os.makedirs(boot_dir, exist_ok=True)
    shutil.copy2(efi_path, os.path.join(boot_dir, "BOOTX64.EFI"))

    cmd = [QEMU_X64]
    if use_pflash:
        vars_copy = os.path.join(td, f"ovmf_vars_{name}.fd")
        shutil.copy2(OVMF_VARS, vars_copy)
        cmd.extend([
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
            "-drive", f"if=pflash,format=raw,file={vars_copy}",
        ])
    else:
        cmd.extend(["-bios", OVMF_FD])

    cmd.extend([
        "-drive", f"file=fat:rw:{esp_dir},format=raw",
        "-net", "none",
        "-nographic",
        "-no-reboot",
    ])
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout, res.stderr, False
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        return -1, out, err, True


def main():
    parser = argparse.ArgumentParser(description="Sweat --target uefi-x64 LIVE OVMF test suite")
    parser.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = parser.parse_args()
    compiler = os.path.abspath(args.compiler)

    assert os.path.exists(compiler), f"compiler not found: {compiler}"
    assert os.path.exists(QEMU_X64), f"qemu-system-x86_64 not found: {QEMU_X64}"
    assert os.path.exists(OVMF_FD), f"OVMF firmware not found: {OVMF_FD}"

    with tempfile.TemporaryDirectory(prefix="sweat_uefi_") as td:
        print("=" * 72)
        print("1. Minimal Hello UEFI (`fn main()` & `efi_main`) — Live OVMF Boot")
        print("=" * 72)

        # 1a. 3-line Sweat `fn main()` printing via automatic ConOut->OutputString + exit(0)
        hello_main_src = r"""module main
use std.io (println, print)
use std.rt (exit)

fn main() io -> Unit {
  print("SWEAT_UEFI_MAIN:")
  println("Hello, UEFI!")
  unsafe { exit(0i32) }
}
"""
        f1a = os.path.join(td, "hello_main.swt")
        with open(f1a, "w") as f:
            f.write(hello_main_src)
        e1a = os.path.join(td, "hello_main.efi")
        b1a = build_uefi(compiler, f1a, e1a)
        check(b1a.returncode == 0 and os.path.exists(e1a), "1a. build minimal `fn main()` --target uefi-x64", b1a.stderr)
        try:
            info1a = parse_uefi_pe32plus(e1a)
            check(True, f"1a. strict PE32+/UEFI validation (Subsys=10, 0x0160, 0 .idata, 0 RWX, .reloc, CheckSum={info1a['checksum']:#x})")
        except Exception as exc:
            check(False, "1a. strict PE32+/UEFI validation", str(exc))

        rc1a, out1a, err1a, to1a = boot_ovmf(e1a, td, "hello_main")
        check(
            not to1a and rc1a == 0 and "SWEAT_UEFI_MAIN:Hello, UEFI!" in out1a,
            "1a. LIVE OVMF boot: `fn main()` prints via ConOut->OutputString & shuts down cleanly (rc=0)",
            f"rc={rc1a} timeout={to1a} out={out1a!r} err={err1a!r}",
        )

        # 1b. Direct `pub fn efi_main(image_handle, system_table)` with manual UTF-16LE ConOut->OutputString
        #     and direct RuntimeServices->ResetSystem(EfiResetShutdown)
        hello_efi_src = r"""module uefi_hello
use std.rt (syscall, load_u64, store_u8, heap_alloc, heap_free, ptr_from_int, to_usize)

fn put_u16_char(buf: RawPtr, idx: USize, ch: U8) unsafe -> Unit {
  store_u8(buf, idx * 2usize, ch)
  store_u8(buf, idx * 2usize + 1usize, 0u8)
}

pub fn efi_main(image_handle: RawPtr, system_table: RawPtr) unsafe io -> U64 {
  let _ = image_handle
  let con_out = ptr_from_int(to_usize(load_u64(system_table, 0x40usize)))
  let out_str = ptr_from_int(to_usize(load_u64(con_out, 0x08usize)))
  let rs = ptr_from_int(to_usize(load_u64(system_table, 0x58usize)))
  let reset_sys = ptr_from_int(to_usize(load_u64(rs, 0x68usize)))

  /* Manually encode UTF-16LE "Hello, UEFI!\r\n\0" */
  let u16_buf = heap_alloc(64usize)
  put_u16_char(u16_buf, 0usize, 72u8)   /* H */
  put_u16_char(u16_buf, 1usize, 101u8)  /* e */
  put_u16_char(u16_buf, 2usize, 108u8)  /* l */
  put_u16_char(u16_buf, 3usize, 108u8)  /* l */
  put_u16_char(u16_buf, 4usize, 111u8)  /* o */
  put_u16_char(u16_buf, 5usize, 44u8)   /* , */
  put_u16_char(u16_buf, 6usize, 32u8)   /*   */
  put_u16_char(u16_buf, 7usize, 85u8)   /* U */
  put_u16_char(u16_buf, 8usize, 69u8)   /* E */
  put_u16_char(u16_buf, 9usize, 70u8)   /* F */
  put_u16_char(u16_buf, 10usize, 73u8)  /* I */
  put_u16_char(u16_buf, 11usize, 33u8)  /* ! */
  put_u16_char(u16_buf, 12usize, 13u8)  /* \r */
  put_u16_char(u16_buf, 13usize, 10u8)  /* \n */
  put_u16_char(u16_buf, 14usize, 0u8)   /* NUL */

  let st = syscall(out_str, con_out, u16_buf)
  assert st == 0
  heap_free(u16_buf)

  /* RuntimeServices->ResetSystem(EfiResetShutdown=2, EFI_SUCCESS=0, 0, NULL) */
  let _ = syscall(reset_sys, 2, 0, 0, ptr_from_int(0usize))
  0u64
}
"""
        f1b = os.path.join(td, "hello_efi.swt")
        with open(f1b, "w") as f:
            f.write(hello_efi_src)
        e1b = os.path.join(td, "hello_efi.efi")
        b1b = build_uefi(compiler, f1b, e1b)
        check(b1b.returncode == 0 and os.path.exists(e1b), "1b. build `pub fn efi_main` --target uefi-x64", b1b.stderr)
        try:
            _ = parse_uefi_pe32plus(e1b)
            check(True, "1b. strict PE32+/UEFI validation for `efi_main` binary")
        except Exception as exc:
            check(False, "1b. strict PE32+/UEFI validation for `efi_main`", str(exc))

        rc1b, out1b, err1b, to1b = boot_ovmf(e1b, td, "hello_efi")
        check(
            not to1b and rc1b == 0 and "Hello, UEFI!" in out1b and "SWEAT PANIC" not in out1b,
            "1b. LIVE OVMF boot: direct `efi_main` UTF-16LE `ConOut->OutputString` + `ResetSystem(Shutdown)`",
            f"rc={rc1b} timeout={to1b} out={out1b!r} err={err1b!r}",
        )

        # 1c. `efi_main` returning `0u64` cleanly to OVMF firmware (verifying ABI stack/callee-saved return!)
        ret_efi_src = r"""module uefi_return
use std.io (println)

pub fn efi_main(image_handle: RawPtr, system_table: RawPtr) unsafe io -> U64 {
  let _ = image_handle
  let _ = system_table
  println("EFI_CLEAN_RETURN_OK")
  0u64
}
"""
        f1c = os.path.join(td, "ret_efi.swt")
        with open(f1c, "w") as f:
            f.write(ret_efi_src)
        e1c = os.path.join(td, "ret_efi.efi")
        b1c = build_uefi(compiler, f1c, e1c)
        check(b1c.returncode == 0, "1c. build clean-return `efi_main() -> U64`", b1c.stderr)
        # Returning 0 lets OVMF continue cleanly to the next boot option / EFI Shell (will wait at Shell prompt)
        _rc1c, out1c, err1c, _to1c = boot_ovmf(e1c, td, "ret_efi", timeout=8)
        check(
            "EFI_CLEAN_RETURN_OK" in out1c
            and "ASSERT" not in out1c
            and "Exception" not in out1c
            and "SWEAT PANIC" not in out1c,
            "1c. LIVE OVMF boot: `efi_main` returns EFI_SUCCESS (0) cleanly to OVMF without fault/exception",
            f"out={out1c!r} err={err1c!r}",
        )

        print("\n" + "=" * 72)
        print("2. Complex Sweat ABI + SystemTable + AllocatePool/FreePool + GetMemoryMap")
        print("=" * 72)

        sys_uefi_src = r"""module uefi_sys
use std.io (print, println)
use std.rt (
  syscall, load_u8, load_u32, load_u64, store_u8, store_u32, store_u64,
  heap_alloc, heap_free, buf_alloc, buf_free,
  str_from_parts, str_ptr, str_len,
  ptr_from_int, int_from_ptr, to_u8, to_u32, to_u64, to_usize, to_int
)

struct Pair {
  a: Int
  b: Int
}

fn bump_pair(inout p: Pair, delta: Int) -> Unit {
  p.a += delta
  p.b += delta * 2
}

fn read_pair(ref p: Pair) -> Int {
  p.a + p.b
}

fn inc_scalar(inout x: Int) -> Unit {
  x += 7
}

fn fib(n: Int) -> Int {
  if n <= 1 {
    return n
  }
  fib(n - 1) + fib(n - 2)
}

fn sum_ten(a1: Int, a2: Int, a3: Int, a4: Int, a5: Int, a6: Int, a7: Int, a8: Int, a9: Int, a10: Int) -> Int {
  a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10
}

fn sum_arr8(ref xs: [U64; 8]) -> U64 {
  var acc: U64 = 0u64
  var i: USize = 0usize
  while i < 8usize {
    acc += xs[i]
    i += 1usize
  }
  acc
}

fn print_hex_u64(v: U64) unsafe io -> Unit {
  let buf = heap_alloc(20usize)
  store_u8(buf, 0usize, 48u8)  /* '0' */
  store_u8(buf, 1usize, 120u8) /* 'x' */
  var i: USize = 0usize
  while i < 16usize {
    let sh = to_u64((15usize - i) * 4usize)
    let nib = to_u8((v >> sh) & 15u64)
    var ch: U8 = 48u8 + nib
    if nib >= 10u8 {
      ch = 87u8 + nib
    }
    store_u8(buf, 2usize + i, ch)
    i += 1usize
  }
  print(str_from_parts(buf, 18usize))
  heap_free(buf)
}

fn print_dec_u64(v: U64) unsafe io -> Unit {
  if v == 0u64 {
    print("0")
    return
  }
  var digs: [U8; 20] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  var n = v
  var cnt: USize = 0usize
  while n > 0u64 {
    digs[cnt] = 48u8 + to_u8(n % 10u64)
    cnt += 1usize
    n = n / 10u64
  }
  let buf = heap_alloc(24usize)
  var j: USize = 0usize
  while j < cnt {
    store_u8(buf, j, digs[cnt - 1usize - j])
    j += 1usize
  }
  print(str_from_parts(buf, cnt))
  heap_free(buf)
}

fn write_utf16_str(con_out: RawPtr, out_fn: RawPtr, s: String) unsafe io -> Int {
  let n = str_len(s)
  let sp = str_ptr(s)
  let u16 = heap_alloc((n + 2usize) * 2usize)
  var i: USize = 0usize
  while i < n {
    store_u8(u16, i * 2usize, load_u8(sp, i))
    store_u8(u16, i * 2usize + 1usize, 0u8)
    i += 1usize
  }
  store_u8(u16, n * 2usize, 0u8)
  store_u8(u16, n * 2usize + 1usize, 0u8)
  let st = syscall(out_fn, con_out, u16)
  heap_free(u16)
  st
}

pub fn efi_main(image_handle: RawPtr, system_table: RawPtr) unsafe io -> U64 {
  assert int_from_ptr(image_handle) != 0usize
  assert int_from_ptr(system_table) != 0usize

  /* 1. Real Sweat computation: structs, loops, recursion, inout/ref, 10-arg stack frame, arrays */
  var p = Pair(a: 10, b: 20)
  bump_pair(inout p, 5)
  assert p.a == 15 && p.b == 30
  var r = read_pair(p)
  inc_scalar(inout r)
  assert r == 52
  p = Pair(a: 100, b: 200)
  assert p.a == 100 && p.b == 200
  assert fib(12) == 144
  let s10 = sum_ten(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
  assert s10 == 55
  var loop_acc = 0
  for i in 0..10 {
    if i % 2 == 1 {
      loop_acc += i
    }
  }
  assert loop_acc == 25
  var arr: [U64; 8] = [1u64, 2u64, 3u64, 4u64, 5u64, 6u64, 7u64, 8u64]
  arr[3usize] = 40u64
  assert sum_arr8(arr) == 72u64

  print("COMPUTE_OK:fib12=")
  print_dec_u64(to_u64(fib(12)))
  print(",sum10=")
  print_dec_u64(to_u64(s10))
  print(",arr8=")
  print_dec_u64(sum_arr8(arr))
  println("")

  /* 2. Inspect EFI_SYSTEM_TABLE header signature ("IBI SYST" = 0x5453595320494249),
        UEFI spec revision, FirmwareVendor (CHAR16*), FirmwareRevision, BootServices & RuntimeServices */
  let st_sig = load_u64(system_table, 0x00usize)
  assert st_sig == 0x5453595320494249u64
  let st_rev = load_u32(system_table, 0x08usize)
  let fw_vendor = ptr_from_int(to_usize(load_u64(system_table, 0x18usize)))
  let fw_rev = load_u32(system_table, 0x20usize)
  let con_out = ptr_from_int(to_usize(load_u64(system_table, 0x40usize)))
  let out_fn = ptr_from_int(to_usize(load_u64(con_out, 0x08usize)))
  let rs = ptr_from_int(to_usize(load_u64(system_table, 0x58usize)))
  let bs = ptr_from_int(to_usize(load_u64(system_table, 0x60usize)))

  let bs_sig = load_u64(bs, 0x00usize)
  let rs_sig = load_u64(rs, 0x00usize)
  assert bs_sig == 0x56524553544f4f42u64 /* "BOOTSERV" */
  assert rs_sig == 0x56524553544e5552u64 /* "RUNTSERV" */

  print("SYSTAB_SIG=")
  print_hex_u64(st_sig)
  print(" UEFI_REV=")
  print_dec_u64(to_u64(st_rev >> 16u32))
  print(".")
  print_dec_u64(to_u64(st_rev & 0xffffu32))
  print(" FW_REV=")
  print_hex_u64(to_u64(fw_rev))
  print(" FW_VENDOR=")
  let vst = syscall(out_fn, con_out, fw_vendor)
  assert vst == 0
  println("")

  /* 3. Direct UTF-16LE ConOut->OutputString call */
  let ust = write_utf16_str(con_out, out_fn, "UTF16_DIRECT_OK\r\n")
  assert ust == 0

  /* 4. Live BootServices->AllocatePool / FreePool direct indirect calls + Sweat buf_alloc/buf_free */
  let alloc_pool = ptr_from_int(to_usize(load_u64(bs, 0x40usize)))
  let free_pool = ptr_from_int(to_usize(load_u64(bs, 0x48usize)))
  let ptr_holder = heap_alloc(16usize)
  let ast = syscall(alloc_pool, 2, 4096, ptr_holder)
  assert ast == 0
  let pool_mem = ptr_from_int(to_usize(load_u64(ptr_holder, 0usize)))
  assert int_from_ptr(pool_mem) != 0usize
  var k: USize = 0usize
  while k < 512usize {
    store_u64(pool_mem, k * 8usize, to_u64(k) * 0x01010101u64 + 0xdeadbeefu64)
    k += 1usize
  }
  var psum: U64 = 0u64
  k = 0usize
  while k < 512usize {
    let got = load_u64(pool_mem, k * 8usize)
    assert got == to_u64(k) * 0x01010101u64 + 0xdeadbeefu64
    psum += got
    k += 1usize
  }
  let fst = syscall(free_pool, pool_mem)
  assert fst == 0
  heap_free(ptr_holder)

  let b = buf_alloc(1024usize)
  assert int_from_ptr(b.ptr) != 0usize && b.cap == 1024usize
  store_u64(b.ptr, 0usize, 0x1122334455667788u64)
  assert load_u64(b.ptr, 0usize) == 0x1122334455667788u64
  buf_free(b)

  print("POOL_OK:sum=")
  print_hex_u64(psum)
  println("")

  /* 5. Live 5-arg Win64 ABI call: BootServices->GetMemoryMap (tests [RSP+32] 5th arg!) */
  let get_mmap = ptr_from_int(to_usize(load_u64(bs, 0x38usize)))
  let mmap_meta = heap_alloc(64usize)
  let mmap_buf = heap_alloc(32768usize)
  store_u64(mmap_meta, 0usize, 32768u64) /* MemoryMapSize */
  let msz_ptr = mmap_meta
  let mkey_ptr = ptr_from_int(int_from_ptr(mmap_meta) + 8usize)
  let dsz_ptr = ptr_from_int(int_from_ptr(mmap_meta) + 16usize)
  let dver_ptr = ptr_from_int(int_from_ptr(mmap_meta) + 24usize)
  let mst = syscall(get_mmap, msz_ptr, mmap_buf, mkey_ptr, dsz_ptr, dver_ptr)
  assert mst == 0
  let actual_msz = load_u64(mmap_meta, 0usize)
  let desc_sz = load_u64(mmap_meta, 16usize)
  let desc_ver = load_u32(mmap_meta, 24usize)
  assert actual_msz > 0u64 && desc_sz >= 40u64 && desc_ver == 1u32
  print("MMAP_OK:bytes=")
  print_dec_u64(actual_msz)
  print(",desc_sz=")
  print_dec_u64(desc_sz)
  print(",desc_ver=")
  print_dec_u64(to_u64(desc_ver))
  println("")
  heap_free(mmap_buf)
  heap_free(mmap_meta)

  println("ALL_UEFI_SYS_OK")
  let reset_sys = ptr_from_int(to_usize(load_u64(rs, 0x68usize)))
  let _ = syscall(reset_sys, 2, 0, 0, ptr_from_int(0usize))
  0u64
}
"""
        f2 = os.path.join(td, "uefi_sys.swt")
        with open(f2, "w") as f:
            f.write(sys_uefi_src)
        e2 = os.path.join(td, "uefi_sys.efi")
        b2 = build_uefi(compiler, f2, e2)
        check(b2.returncode == 0 and os.path.exists(e2), "2a. build full UEFI system/ABI/protocol test", b2.stderr)
        try:
            info2 = parse_uefi_pe32plus(e2)
            check(True, f"2a. strict PE32+/UEFI validation (CheckSum={info2['checksum']:#x})")
        except Exception as exc:
            check(False, "2a. strict PE32+/UEFI validation", str(exc))

        rc2, out2, err2, to2 = boot_ovmf(e2, td, "uefi_sys")
        check(
            not to2
            and rc2 == 0
            and "COMPUTE_OK:fib12=144,sum10=55,arr8=72" in out2
            and "SYSTAB_SIG=0x5453595320494249" in out2
            and "FW_VENDOR=" in out2
            and "EDK II" in out2
            and "UTF16_DIRECT_OK" in out2
            and "POOL_OK:sum=" in out2
            and "MMAP_OK:bytes=" in out2
            and ",desc_ver=1" in out2
            and "ALL_UEFI_SYS_OK" in out2
            and "SWEAT PANIC" not in out2,
            "2b. LIVE OVMF boot: compute/inout/10-arg + IBI SYST + EDK II + UTF-16 + AllocatePool/FreePool + 5-arg GetMemoryMap",
            f"rc={rc2} timeout={to2} out={out2!r} err={err2!r}",
        )

        # 2c. Multi-chunk (>300B) UTF-16LE print, mixed \n / \r\n, eprintln, relocated address < 4 GiB
        #     (proving OVMF relocated ImageBase=0x140000000!), zero-rodata binary, and assert-panic clean shutdown
        chunk_src = r"""module uefi_chunks
use std.io (print, println, eprintln)
use std.rt (exit, str_ptr, int_from_ptr)

fn main() io -> Unit {
  let probe = "RELOC_PROBE"
  let addr = int_from_ptr(str_ptr(probe))
  /* ImageBase is 0x140000000 (5 GiB); OVMF relocates into low physical RAM (< 4 GiB)! */
  assert addr != 0usize && addr < 0x100000000usize
  println("RELOC_VERIFIED_OK")
  /* >300-byte string forces 3 UTF-16LE ConOut->OutputString chunks + mixed \n / \r\n */
  print("CHUNK_START:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nMID_LINE:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\nTAIL_LINE:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:CHUNK_END\n")
  eprintln("STDERR_UEFI_OK")
  unsafe { exit(0i32) }
}
"""
        f2c = os.path.join(td, "uefi_chunks.swt")
        with open(f2c, "w") as f:
            f.write(chunk_src)
        e2c = os.path.join(td, "uefi_chunks.efi")
        b2c = build_uefi(compiler, f2c, e2c)
        rc2c, out2c, err2c, to2c = boot_ovmf(e2c, td, "uefi_chunks") if b2c.returncode == 0 else (-1, "", b2c.stderr, False)
        check(
            b2c.returncode == 0
            and not to2c
            and rc2c == 0
            and "RELOC_VERIFIED_OK" in out2c
            and "CHUNK_START:0123456789abcdef" in out2c
            and "MID_LINE:AAAA" in out2c
            and ":CHUNK_END" in out2c
            and "STDERR_UEFI_OK" in out2c,
            "2c. LIVE OVMF boot: physical relocation (<4GiB vs ImageBase 0x140000000), >300B chunked UTF-16, eprintln",
            f"rc={rc2c} timeout={to2c} out={out2c!r} err={err2c!r}",
        )

        # 2d. Unmodified examples/hello builds & prints live on OVMF + assert-panic prints SWEAT PANIC & shuts down
        hello_dir = os.path.join(ROOT, "examples", "hello")
        e_hello = os.path.join(td, "examples_hello.efi")
        b_hello = build_uefi(compiler, hello_dir, e_hello)
        _rc_h, out_h, err_h, _to_h = boot_ovmf(e_hello, td, "examples_hello", timeout=8) if b_hello.returncode == 0 else (-1, "", b_hello.stderr, False)
        check(
            b_hello.returncode == 0 and "Hello, world!" in out_h and "SWEAT PANIC" not in out_h,
            "2d. LIVE OVMF boot: unmodified `examples/hello` boots & prints 'Hello, world!' out of the box",
            f"out={out_h!r} err={err_h!r}",
        )

        panic_src = "module p\nfn main() io -> Unit {\n  assert 1 == 2\n}\n"
        f_pan = os.path.join(td, "uefi_panic.swt")
        with open(f_pan, "w") as f:
            f.write(panic_src)
        e_pan = os.path.join(td, "uefi_panic.efi")
        b_pan = build_uefi(compiler, f_pan, e_pan)
        rc_p, out_p, err_p, to_p = boot_ovmf(e_pan, td, "uefi_panic") if b_pan.returncode == 0 else (-1, "", b_pan.stderr, False)
        check(
            b_pan.returncode == 0 and not to_p and rc_p == 0 and "SWEAT PANIC" in out_p,
            "2e. LIVE OVMF boot: failed `assert` prints 'SWEAT PANIC' & shuts down cleanly via ResetSystem",
            f"rc={rc_p} timeout={to_p} out={out_p!r} err={err_p!r}",
        )

        zero_ro_src = "module z\npub fn efi_main(ih: RawPtr, st: RawPtr) -> U64 {\n  let _ = ih\n  let _ = st\n  0u64\n}\n"
        f_zr = os.path.join(td, "uefi_zero_ro.swt")
        with open(f_zr, "w") as f:
            f.write(zero_ro_src)
        e_zr = os.path.join(td, "uefi_zero_ro.efi")
        b_zr = build_uefi(compiler, f_zr, e_zr)
        zr_ok = False
        if b_zr.returncode == 0:
            try:
                _ = parse_uefi_pe32plus(e_zr)
                zr_ok = True
            except Exception:
                zr_ok = False
        check(zr_ok, "2f. zero-rodata `efi_main` passes strict PE32+/UEFI validation", b_zr.stderr)

        # 2g. Array bounds-check: in-bounds `arr[3usize]` succeeds, OOB `arr[4usize]` traps with SWEAT PANIC
        oob_pos_src = r"""module uefi_oob_pos
use std.io (println)
use std.rt (exit)

fn read_idx(idx: USize) -> U64 {
  var arr: [U64; 4] = [10u64, 20u64, 30u64, 40u64]
  arr[idx]
}

fn main() io -> Unit {
  assert read_idx(3usize) == 40u64
  println("IN_BOUNDS_OK")
  let _ = read_idx(4usize)
  println("UNREACHABLE_OOB")
  unsafe { exit(0i32) }
}
"""
        f_oob1 = os.path.join(td, "uefi_oob_pos.swt")
        with open(f_oob1, "w") as f:
            f.write(oob_pos_src)
        e_oob1 = os.path.join(td, "uefi_oob_pos.efi")
        b_oob1 = build_uefi(compiler, f_oob1, e_oob1)
        rc_o1, out_o1, err_o1, to_o1 = boot_ovmf(e_oob1, td, "uefi_oob_pos") if b_oob1.returncode == 0 else (-1, "", b_oob1.stderr, False)
        check(
            b_oob1.returncode == 0 and not to_o1 and rc_o1 == 0
            and "IN_BOUNDS_OK" in out_o1
            and "SWEAT PANIC" in out_o1 and "UNREACHABLE_OOB" not in out_o1,
            "2g. LIVE OVMF boot: safe array bounds (`arr[3usize]` ok, OOB `arr[4usize]` traps with 'SWEAT PANIC')",
            f"rc={rc_o1} timeout={to_o1} out={out_o1!r} err={err_o1!r}",
        )

        arithmetic = os.path.join(ROOT, "tests", "fixtures", "checked_arithmetic.swt")
        image = os.path.join(td, "uefi_arithmetic.efi")
        built = build_uefi(compiler, arithmetic, image)
        if built.returncode == 0:
            rc, out, err, timed_out = boot_ovmf(image, td, "arithmetic")
            check(rc == 0 and not timed_out and "ARITHMETIC_OK" in out
                  and "SWEAT PANIC" in out and "UNEXPECTED_WRAP" not in out,
                  "UEFI narrow shift, floating-point arithmetic and checked compound addition", out + err)
        else:
            check(False, "UEFI arithmetic builds", built.stderr)

        parity = os.path.join(ROOT, "tests", "fixtures", "nonlinux_parity.swt")
        parity_efi = os.path.join(td, "uefi_parity.efi")
        built_p = build_uefi(compiler, parity, parity_efi)
        if built_p.returncode == 0:
            try:
                _ = parse_uefi_pe32plus(parity_efi)
                pe_ok = True
            except Exception as exc:
                pe_ok = False
                built_p_err = str(exc)
            check(pe_ok, "UEFI full feature-parity PE32+ passes strict structural validation", "" if pe_ok else built_p_err)
            rc, out, err, timed_out = boot_ovmf(parity_efi, td, "parity")
            check(rc == 0 and not timed_out and "NONLINUX_PARITY_OK" in out and "SWEAT PANIC" not in out,
                  "LIVE OVMF boot: fails/?/else, Option/Result, String+fmt, closures, op-overload, float/sqrt, break expr, volatile, mem/rot",
                  out + err)
        else:
            check(False, "UEFI full feature-parity fixture builds", built_p.stderr)

        # 2h. Zero-arg property methods (`s.len`, `s.is_empty`, user `impl` `c.get` & chained `c.tag.len`)
        prop_src = r"""module uefi_props
use std.io (println)
use std.rt (exit)

struct Counter {
  v: Int
  label: String
}

impl Counter {
  fn get(ref self) -> Int {
    self.v
  }
  fn tag(ref self) -> String {
    self.label
  }
}

fn main() io -> Unit {
  var s = "CHOSEN_TRUE"
  assert s.len == 11usize
  assert !s.is_empty
  assert s.byte_at(0usize) == 67u8
  let empty = ""
  assert empty.len == 0usize
  assert empty.is_empty
  assert "hello".len == 5usize
  let c = Counter(v: 42, label: "UEFI")
  assert c.get == 42
  assert c.tag.len == 4usize
  assert !c.tag.is_empty
  println("PROP_METHODS_OK")
  unsafe { exit(0i32) }
}
"""
        f_prop = os.path.join(td, "uefi_props.swt")
        with open(f_prop, "w") as f:
            f.write(prop_src)
        e_prop = os.path.join(td, "uefi_props.efi")
        b_prop = build_uefi(compiler, f_prop, e_prop)
        rc_pr, out_pr, err_pr, to_pr = boot_ovmf(e_prop, td, "uefi_props") if b_prop.returncode == 0 else (-1, "", b_prop.stderr, False)
        check(
            b_prop.returncode == 0 and not to_pr and rc_pr == 0
            and "PROP_METHODS_OK" in out_pr and "SWEAT PANIC" not in out_pr,
            "2h. LIVE OVMF boot: zero-arg property methods (`s.len`, `s.is_empty`, `c.get`, chained `c.tag.len`, `byte_at`)",
            f"rc={rc_pr} timeout={to_pr} out={out_pr!r} err={err_pr!r}",
        )

        # 2i. Repeat array initializer `[val; N]` (scalar, large zeroed, eval-once side effect, struct repeat)
        rep_src = r"""module uefi_array_rep
use std.io (println)
use std.rt (exit)

struct Pair {
  a: U64
  b: U64
}

fn bump(inout n: U64) -> U64 {
  n += 1u64
  0x55aau64
}

fn main() io -> Unit {
  var calls: U64 = 0u64
  var rep: [U64; 16] = [bump(inout calls); 16]
  assert calls == 1u64
  var i: USize = 0usize
  while i < 16usize {
    assert rep[i] == 0x55aau64
    i += 1usize
  }
  var big: [U64; 80] = [0u64; 80]
  var j: USize = 0usize
  while j < 80usize {
    assert big[j] == 0u64
    j += 1usize
  }
  var ps: [Pair; 4] = [Pair(a: 11u64, b: 22u64); 4]
  assert ps[0usize].a == 11u64 && ps[0usize].b == 22u64
  assert ps[3usize].a == 11u64 && ps[3usize].b == 22u64
  println("ARRAY_REP_OK")
  unsafe { exit(0i32) }
}
"""
        f_rep = os.path.join(td, "uefi_array_rep.swt")
        with open(f_rep, "w") as f:
            f.write(rep_src)
        e_rep = os.path.join(td, "uefi_array_rep.efi")
        b_rep = build_uefi(compiler, f_rep, e_rep)
        rc_rp, out_rp, err_rp, to_rp = boot_ovmf(e_rep, td, "uefi_array_rep") if b_rep.returncode == 0 else (-1, "", b_rep.stderr, False)
        check(
            b_rep.returncode == 0 and not to_rp and rc_rp == 0
            and "ARRAY_REP_OK" in out_rp and "SWEAT PANIC" not in out_rp,
            "2i. LIVE OVMF boot: repeat arrays (`[bump(); 16]` eval-once `0x55aa`, `[0u64; 80]`, `[Pair; 4]`)",
            f"rc={rc_rp} timeout={to_rp} out={out_rp!r} err={err_rp!r}",
        )

        print("\n" + "=" * 72)
        print("3. Pure Zero-Libc Sweat SHA-512 inside BOOTX64.EFI on Live OVMF")
        print("=" * 72)

        sha512_msg = "Sweat UEFI x86-64 OVMF boot!"
        want_empty = hashlib.sha512(b"").hexdigest()
        want_abc = hashlib.sha512(b"abc").hexdigest()
        want_msg = hashlib.sha512(sha512_msg.encode("ascii")).hexdigest()

        sha512_uefi_src = r"""module uefi_sha512
use std.io (print, println)
use std.rt (
  syscall, load_u8, load_u64, store_u8,
  heap_alloc, heap_free, str_ptr, str_len, str_from_parts,
  ptr_from_int, int_from_ptr, to_u8, to_u64, to_usize, wrapping_add
)

fn rotr64(x: U64, n: U64) -> U64 {
  (x >> n) | (x << (64u64 - n))
}

fn sha512_block(inout h: [U64; 8], ref ks: [U64; 80], blk: RawPtr) unsafe -> Unit {
  var w: [U64; 80] = [
    0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64,
    0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64,
    0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64,
    0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64,
    0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64,
    0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64,
    0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64,
    0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64
  ]
  var i: USize = 0usize
  while i < 16usize {
    let o = i * 8usize
    let b0 = to_u64(load_u8(blk, o + 0usize)) << 56u64
    let b1 = to_u64(load_u8(blk, o + 1usize)) << 48u64
    let b2 = to_u64(load_u8(blk, o + 2usize)) << 40u64
    let b3 = to_u64(load_u8(blk, o + 3usize)) << 32u64
    let b4 = to_u64(load_u8(blk, o + 4usize)) << 24u64
    let b5 = to_u64(load_u8(blk, o + 5usize)) << 16u64
    let b6 = to_u64(load_u8(blk, o + 6usize)) << 8u64
    let b7 = to_u64(load_u8(blk, o + 7usize))
    w[i] = b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7
    i += 1usize
  }
  while i < 80usize {
    let s0 = rotr64(w[i - 15usize], 1u64) ^ rotr64(w[i - 15usize], 8u64) ^ (w[i - 15usize] >> 7u64)
    let s1 = rotr64(w[i - 2usize], 19u64) ^ rotr64(w[i - 2usize], 61u64) ^ (w[i - 2usize] >> 6u64)
    w[i] = wrapping_add(wrapping_add(wrapping_add(w[i - 16usize], s0), w[i - 7usize]), s1)
    i += 1usize
  }
  var a = h[0usize]
  var b = h[1usize]
  var c = h[2usize]
  var d = h[3usize]
  var e = h[4usize]
  var f = h[5usize]
  var g = h[6usize]
  var hh = h[7usize]
  i = 0usize
  while i < 80usize {
    let S1 = rotr64(e, 14u64) ^ rotr64(e, 18u64) ^ rotr64(e, 41u64)
    let ch = (e & f) ^ ((e ^ 0xffffffffffffffffu64) & g)
    let t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(hh, S1), ch), ks[i]), w[i])
    let S0 = rotr64(a, 28u64) ^ rotr64(a, 34u64) ^ rotr64(a, 39u64)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let t2 = wrapping_add(S0, maj)
    hh = g
    g = f
    f = e
    e = wrapping_add(d, t1)
    d = c
    c = b
    b = a
    a = wrapping_add(t1, t2)
    i += 1usize
  }
  h[0usize] = wrapping_add(h[0usize], a)
  h[1usize] = wrapping_add(h[1usize], b)
  h[2usize] = wrapping_add(h[2usize], c)
  h[3usize] = wrapping_add(h[3usize], d)
  h[4usize] = wrapping_add(h[4usize], e)
  h[5usize] = wrapping_add(h[5usize], f)
  h[6usize] = wrapping_add(h[6usize], g)
  h[7usize] = wrapping_add(h[7usize], hh)
}

fn sha512_print_hex(label: String, msg: String) unsafe io -> Unit {
  let ks: [U64; 80] = [
    0x428a2f98d728ae22u64, 0x7137449123ef65cdu64, 0xb5c0fbcfec4d3b2fu64, 0xe9b5dba58189dbbcu64,
    0x3956c25bf348b538u64, 0x59f111f1b605d019u64, 0x923f82a4af194f9bu64, 0xab1c5ed5da6d8118u64,
    0xd807aa98a3030242u64, 0x12835b0145706fbeu64, 0x243185be4ee4b28cu64, 0x550c7dc3d5ffb4e2u64,
    0x72be5d74f27b896fu64, 0x80deb1fe3b1696b1u64, 0x9bdc06a725c71235u64, 0xc19bf174cf692694u64,
    0xe49b69c19ef14ad2u64, 0xefbe4786384f25e3u64, 0x0fc19dc68b8cd5b5u64, 0x240ca1cc77ac9c65u64,
    0x2de92c6f592b0275u64, 0x4a7484aa6ea6e483u64, 0x5cb0a9dcbd41fbd4u64, 0x76f988da831153b5u64,
    0x983e5152ee66dfabu64, 0xa831c66d2db43210u64, 0xb00327c898fb213fu64, 0xbf597fc7beef0ee4u64,
    0xc6e00bf33da88fc2u64, 0xd5a79147930aa725u64, 0x06ca6351e003826fu64, 0x142929670a0e6e70u64,
    0x27b70a8546d22ffcu64, 0x2e1b21385c26c926u64, 0x4d2c6dfc5ac42aedu64, 0x53380d139d95b3dfu64,
    0x650a73548baf63deu64, 0x766a0abb3c77b2a8u64, 0x81c2c92e47edaee6u64, 0x92722c851482353bu64,
    0xa2bfe8a14cf10364u64, 0xa81a664bbc423001u64, 0xc24b8b70d0f89791u64, 0xc76c51a30654be30u64,
    0xd192e819d6ef5218u64, 0xd69906245565a910u64, 0xf40e35855771202au64, 0x106aa07032bbd1b8u64,
    0x19a4c116b8d2d0c8u64, 0x1e376c085141ab53u64, 0x2748774cdf8eeb99u64, 0x34b0bcb5e19b48a8u64,
    0x391c0cb3c5c95a63u64, 0x4ed8aa4ae3418acbu64, 0x5b9cca4f7763e373u64, 0x682e6ff3d6b2b8a3u64,
    0x748f82ee5defb2fcu64, 0x78a5636f43172f60u64, 0x84c87814a1f0ab72u64, 0x8cc702081a6439ecu64,
    0x90befffa23631e28u64, 0xa4506cebde82bde9u64, 0xbef9a3f7b2c67915u64, 0xc67178f2e372532bu64,
    0xca273eceea26619cu64, 0xd186b8c721c0c207u64, 0xeada7dd6cde0eb1eu64, 0xf57d4f7fee6ed178u64,
    0x06f067aa72176fbau64, 0x0a637dc5a2c898a6u64, 0x113f9804bef90daeu64, 0x1b710b35131c471bu64,
    0x28db77f523047d84u64, 0x32caab7b40c72493u64, 0x3c9ebe0a15c9bebcu64, 0x431d67c49c100d4cu64,
    0x4cc5d4becb3e42b6u64, 0x597f299cfc657e2au64, 0x5fcb6fab3ad6faecu64, 0x6c44198c4a475817u64
  ]
  var h: [U64; 8] = [
    0x6a09e667f3bcc908u64, 0xbb67ae8584caa73bu64, 0x3c6ef372fe94f82bu64, 0xa54ff53a5f1d36f1u64,
    0x510e527fade682d1u64, 0x9b05688c2b3e6c1fu64, 0x1f83d9abfb41bd6bu64, 0x5be0cd19137e2179u64
  ]
  let data = str_ptr(msg)
  let len = str_len(msg)
  var pos: USize = 0usize
  while pos + 128usize <= len {
    sha512_block(inout h, ks, ptr_from_int(int_from_ptr(data) + pos))
    pos += 128usize
  }
  let rem = len - pos
  let tail = heap_alloc(256usize)
  var k: USize = 0usize
  while k < rem {
    store_u8(tail, k, load_u8(data, pos + k))
    k += 1usize
  }
  store_u8(tail, rem, 0x80u8)
  var total_blk: USize = 128usize
  if rem >= 112usize {
    total_blk = 256usize
  }
  let bit_len = to_u64(len) << 3u64
  var bi: USize = 0usize
  while bi < 8usize {
    let sh = to_u64((7usize - bi) * 8usize)
    store_u8(tail, total_blk - 8usize + bi, to_u8((bit_len >> sh) & 255u64))
    bi += 1usize
  }
  sha512_block(inout h, ks, tail)
  if total_blk == 256usize {
    sha512_block(inout h, ks, ptr_from_int(int_from_ptr(tail) + 128usize))
  }
  heap_free(tail)

  let hex = heap_alloc(128usize)
  var hi: USize = 0usize
  while hi < 8usize {
    let word = h[hi]
    var ni: USize = 0usize
    while ni < 16usize {
      let sh = to_u64((15usize - ni) * 4usize)
      let nib = to_u8((word >> sh) & 15u64)
      var ch: U8 = 48u8 + nib
      if nib >= 10u8 {
        ch = 87u8 + nib
      }
      store_u8(hex, hi * 16usize + ni, ch)
      ni += 1usize
    }
    hi += 1usize
  }
  print(label)
  println(str_from_parts(hex, 128usize))
  heap_free(hex)
}

pub fn efi_main(image_handle: RawPtr, system_table: RawPtr) unsafe io -> U64 {
  let _ = image_handle
  sha512_print_hex("SHA512_EMPTY=", "")
  sha512_print_hex("SHA512_ABC=", "abc")
  sha512_print_hex("SHA512_MSG=", "Sweat UEFI x86-64 OVMF boot!")
  let rs = ptr_from_int(to_usize(load_u64(system_table, 0x58usize)))
  let reset_sys = ptr_from_int(to_usize(load_u64(rs, 0x68usize)))
  let _ = syscall(reset_sys, 2, 0, 0, ptr_from_int(0usize))
  0u64
}
"""
        f3 = os.path.join(td, "uefi_sha512.swt")
        with open(f3, "w") as f:
            f.write(sha512_uefi_src)
        e3 = os.path.join(td, "uefi_sha512.efi")
        b3 = build_uefi(compiler, f3, e3)
        check(b3.returncode == 0 and os.path.exists(e3), "3a. build pure zero-libc Sweat SHA-512 --target uefi-x64", b3.stderr)
        try:
            info3 = parse_uefi_pe32plus(e3)
            # SHA-512 .text spans multiple 4KB pages — validates multi-page section RVAs & RIP-relative fixups!
            check(
                info3["sections"][".text"]["vsize"] > 0x1000,
                f"3a. multi-page SHA-512 PE32+/UEFI valid (.text={info3['sections']['.text']['vsize']} B, CheckSum={info3['checksum']:#x})",
            )
        except Exception as exc:
            check(False, "3a. multi-page SHA-512 PE32+/UEFI validation", str(exc))

        rc3, out3, err3, to3 = boot_ovmf(e3, td, "sha512_bios", use_pflash=False)
        check(
            not to3
            and rc3 == 0
            and f"SHA512_EMPTY={want_empty}" in out3
            and f"SHA512_ABC={want_abc}" in out3
            and f"SHA512_MSG={want_msg}" in out3,
            "3b. LIVE OVMF (-bios OVMF.4m.fd): Sweat SHA-512 prints exact NIST digests & shuts down cleanly",
            f"rc={rc3} timeout={to3} out={out3!r} err={err3!r}",
        )

        # Also verify pflash split-firmware OVMF_CODE.4m.fd + OVMF_VARS.4m.fd!
        if os.path.exists(OVMF_CODE) and os.path.exists(OVMF_VARS):
            rc3p, out3p, err3p, to3p = boot_ovmf(e3, td, "sha512_pflash", use_pflash=True)
            check(
                not to3p
                and rc3p == 0
                and f"SHA512_ABC={want_abc}" in out3p
                and f"SHA512_MSG={want_msg}" in out3p,
                "3c. LIVE OVMF (pflash OVMF_CODE.4m.fd + OVMF_VARS.4m.fd): Sweat SHA-512 verified",
                f"rc={rc3p} timeout={to3p} out={out3p!r} err={err3p!r}",
            )

        print("\n" + "=" * 72)
        print("4. Tooling Disassembly (`llvm-objdump`, `llvm-readobj`), Aliases & Cache")
        print("=" * 72)

        od = run_cmd([LLVM_OBJDUMP, "-p", "-d", e2])
        check(
            od.returncode == 0
            and "coff-x86-64" in od.stdout
            and "EFI application" in od.stdout
            and "HIGH_ENTROPY_VA" in od.stdout
            and "DYNAMIC_BASE" in od.stdout
            and "NX_COMPAT" in od.stdout
            and "Base Relocation Directory [.reloc]" in od.stdout
            and "kernel32.dll" not in od.stdout
            and "callq\t*%rax" in od.stdout,
            "4a. llvm-objdump -p -d validates UEFI headers, .reloc, zero kernel32.dll, indirect `callq *%rax`",
            od.stderr or od.stdout[:500],
        )

        ro = run_cmd([LLVM_READOBJ, "--file-headers", "--coff-basereloc", e2])
        check(
            ro.returncode == 0
            and "IMAGE_SUBSYSTEM_EFI_APPLICATION" in ro.stdout
            and "IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE" in ro.stdout
            and "IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA" in ro.stdout
            and "IMAGE_DLL_CHARACTERISTICS_NX_COMPAT" in ro.stdout
            and "BaseReloc [" in ro.stdout,
            "4b. llvm-readobj --file-headers --coff-basereloc validates UEFI PE32+",
            ro.stderr or ro.stdout[:500],
        )

        # Verify panic_lbl enforces 16-byte Win64 stack alignment (`andq $-0x10, %rsp; subq $0x20, %rsp`) and ends with `ud2` (no bogus `ret`)
        od_pan = run_cmd([LLVM_OBJDUMP, "-d", e_pan])
        check(
            od_pan.returncode == 0
            and "andq\t$-0x10, %rsp" in od_pan.stdout
            and "subq\t$0x20, %rsp" in od_pan.stdout
            and "\tud2" in od_pan.stdout,
            "4b2. llvm-objdump -d confirms panic_lbl enforces 16B alignment (`andq $-0x10, %rsp; subq $0x20, %rsp`) + `ud2`",
            od_pan.stderr or od_pan.stdout[-500:],
        )

        # Target triple aliases
        for alias in ("x86_64-uefi", "x86_64-unknown-uefi", "uefi", "efi-x64"):
            eo = os.path.join(td, f"alias_{alias}.efi")
            ba = build_uefi(compiler, f1a, eo, target_triple=alias)
            ok = False
            if ba.returncode == 0 and os.path.exists(eo):
                try:
                    _ = parse_uefi_pe32plus(eo)
                    ok = True
                except Exception:
                    ok = False
            check(ok, f"4c. target alias `--target {alias}` emits valid UEFI PE32+", ba.stderr)

        # Incremental cache separation: linux-x64 vs windows-x64 vs macos-aarch64 vs uefi-x64
        cdir = os.path.join(td, "cache")
        hello_dir = os.path.join(ROOT, "examples", "hello")
        c_lin = os.path.join(td, "c_lin")
        c_win = os.path.join(td, "c_win.exe")
        c_mac = os.path.join(td, "c_mac")
        c_efi = os.path.join(td, "c_efi.efi")
        r_lin = run_cmd([compiler, "build", hello_dir, "--cache-dir", cdir, "-o", c_lin, "--human"])
        r_win = run_cmd([compiler, "build", hello_dir, "--cache-dir", cdir, "--target", "windows-x64", "-o", c_win, "--human"])
        r_mac = run_cmd([compiler, "build", hello_dir, "--cache-dir", cdir, "--target", "macos-aarch64", "-o", c_mac, "--human"])
        r_efi = run_cmd([compiler, "build", hello_dir, "--cache-dir", cdir, "--target", "uefi-x64", "-o", c_efi, "--human"])
        r_efi2 = run_cmd([compiler, "build", hello_dir, "--cache-dir", cdir, "--target", "uefi-x64", "-o", c_efi + ".hit", "--human"])
        b_lin = open(c_lin, "rb").read() if r_lin.returncode == 0 else b""
        b_win = open(c_win, "rb").read() if r_win.returncode == 0 else b""
        b_mac = open(c_mac, "rb").read() if r_mac.returncode == 0 else b""
        b_efi = open(c_efi, "rb").read() if r_efi.returncode == 0 else b""
        b_efi2 = open(c_efi + ".hit", "rb").read() if r_efi2.returncode == 0 else b""
        sub_win = struct.unpack_from("<H", b_win, 0x98 + 68)[0] if len(b_win) >= 0x100 else 0
        sub_efi = struct.unpack_from("<H", b_efi, 0x98 + 68)[0] if len(b_efi) >= 0x100 else 0
        check(
            r_lin.returncode == 0
            and r_win.returncode == 0
            and r_mac.returncode == 0
            and r_efi.returncode == 0
            and r_efi2.returncode == 0
            and b_lin[:4] == b"\x7fELF"
            and b_mac[:4] == b"\xcf\xfa\xed\xfe"
            and b_win[:2] == b"MZ" and sub_win == 3
            and b_efi[:2] == b"MZ" and sub_efi == 10
            and b_efi == b_efi2,
            "4d. incremental cache separates x86_64-linux, windows-x64 (subsys=3), macos-aarch64, and uefi-x64 (subsys=10)",
            f"rcs={(r_lin.returncode, r_win.returncode, r_mac.returncode, r_efi.returncode, r_efi2.returncode)} sub_win={sub_win} sub_efi={sub_efi}",
        )

    print("\n" + "=" * 72)
    print(f"UEFI Test Suite Summary: {passed} passed, {failed} failed")
    print("=" * 72)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
