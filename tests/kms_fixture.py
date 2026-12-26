"""Adapt a copy of std.kms compiled as an ordinary Linux test package."""


def native_kms_syscalls(source):
    # Only builtin modules receive AArch64 syscall translation. Keep ioctl
    # request numbers and struct offsets unchanged in the fake device.
    for name, x86, arm in (
        ("SYS_READ", 0, 63), ("SYS_WRITE", 1, 64), ("SYS_CLOSE", 3, 57),
        ("SYS_MMAP", 9, 222), ("SYS_MUNMAP", 11, 215), ("SYS_IOCTL", 16, 29),
        ("SYS_GETDENTS64", 217, 61), ("SYS_OPENAT", 257, 56),
    ):
        plain = f"const {name}: Int = {x86}\n"
        assert source.count(plain) == 1, f"expected exactly one {plain.strip()!r}"
        source = source.replace(
            plain, f'@cfg(target_arch = "aarch64")\nconst {name}: Int = {arm}\n'
            f'@cfg(not(target_arch = "aarch64"))\n{plain}')

    # The copied package cannot call std.core's private poll_raw. Linux
    # AArch64 uses ppoll with a timespec (or null for an unbounded wait).
    signature = "fn kms_poll_one(pfd: RawPtr, timeout_ms: I32) unsafe io -> Int"
    poll = signature + " {\n  std.core.poll_raw(pfd, 1usize, to_int(timeout_ms))\n}"
    assert source.count(poll) == 1, "expected exactly one kms_poll_one call to poll_raw"
    return source.replace(poll, f"""
@cfg(not(target_arch = "aarch64"))
{signature} {{
  syscall(7, pfd, 1usize, to_int(timeout_ms))
}}
@cfg(target_arch = "aarch64")
{signature} {{
  let ms = to_int(timeout_ms)
  if ms < 0 {{ return syscall(73, pfd, 1usize, 0, 0, 8) }}
  let ts: [Int; 2] = [ms / 1000, (ms % 1000) * 1000000]
  syscall(73, pfd, 1usize, addr_of(ts[0]), 0, 8)
}}""")
