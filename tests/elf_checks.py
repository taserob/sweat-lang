"""Read the ELF64 headers emitted by the native Linux backends."""
import os
import struct

PT_LOAD = 1
PT_INTERP = 3
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551
PF_X = 1
PF_W = 2
PF_R = 4
ET_DYN = 3
EM_X86_64 = 62
EM_AARCH64 = 183


def parse_elf64(path):
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        header = f.read(64)
        if len(header) != 64 or header[:6] != b"\x7fELF\x02\x01":
            raise ValueError(f"{path}: expected a little-endian ELF64 file")
        kind, machine = struct.unpack_from("<HH", header, 16)
        offset, = struct.unpack_from("<Q", header, 32)
        stride, count = struct.unpack_from("<HH", header, 54)
        if stride < 56 or offset + count * stride > size:
            raise ValueError(f"{path}: invalid ELF program header table")
        headers = []
        for i in range(count):
            f.seek(offset + i * stride)
            program = f.read(56)
            if len(program) != 56:
                raise ValueError(f"{path}: truncated ELF program header")
            ptype, flags, off, vaddr, _, filesz, memsz, _ = struct.unpack("<IIQQQQQQ", program)
            headers.append((ptype, flags, off, vaddr, filesz, memsz))
        return kind, machine, headers, size


def assert_zero_libc_pie(path, expected_machine=None):
    """Check a zero-libc static PIE ELF64 image.

    ``expected_machine`` pins e_machine (EM_X86_64/EM_AARCH64). The default
    None preserves existing call sites, which check both architectures:
    either known Sweat machine is accepted, anything else is rejected.
    """
    try:
        kind, machine, headers, _ = parse_elf64(path)
    except (OSError, ValueError) as error:
        return False, str(error)
    if expected_machine is not None:
        if machine != expected_machine:
            return False, f"expected e_machine {expected_machine}, got {machine}"
    elif machine not in (EM_X86_64, EM_AARCH64):
        return False, f"unexpected e_machine {machine} (expected EM_X86_64 or EM_AARCH64)"
    if kind != ET_DYN:
        return False, "expected an ET_DYN executable"
    if not any(h[0] == PT_LOAD for h in headers):
        return False, "missing PT_LOAD"
    if not any(h[0] == PT_LOAD and h[1] & PF_X for h in headers):
        return False, "missing executable PT_LOAD"
    if any(h[0] == PT_INTERP for h in headers):
        return False, "unexpected PT_INTERP"
    if any(h[0] == PT_DYNAMIC for h in headers):
        return False, "unexpected PT_DYNAMIC"
    if any(h[1] & (PF_W | PF_X) == (PF_W | PF_X) for h in headers):
        return False, "writable executable segment"
    if [h[1] for h in headers if h[0] == PT_GNU_STACK] != [PF_R | PF_W]:
        return False, "expected one read/write, non-executable PT_GNU_STACK"
    return True, ""


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-machine", type=int, default=None,
                        help="required e_machine (62=x86-64, 183=AArch64); "
                             "default accepts either known Sweat architecture")
    parser.add_argument("files", nargs="+")
    args = parser.parse_args()
    for path in args.files:
        ok, error = assert_zero_libc_pie(path, args.expect_machine)
        if not ok:
            raise SystemExit(f"{path}: {error}")
        print(f"{path}: static PIE, no PT_DYNAMIC, executable PT_LOAD, "
              "no writable executable segments, NX stack")
