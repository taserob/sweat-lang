"""Regressions for the Linux ELF hardening checks in ``sdk_parity``.

Synthetic ELF64 images are built in memory: every Linux SDK command except
the dynamically linked ``smotion`` must be a standalone PIE (no
``PT_INTERP``/``PT_DYNAMIC``); ``smotion`` must be a dynamic PIE with one
interpreter, ``PT_GNU_RELRO`` and BIND_NOW. All commands need exactly one
non-executable ``PT_GNU_STACK`` and no writable-executable segment.
"""
import io
from hashlib import sha256
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest

from elf_checks import assert_zero_libc_pie
from sdk_parity import ROOT, check_archive, check_binaries, linux_elf_issues

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 1
PF_W = 2
PF_R = 4
DT_NULL = 0
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

INTERPS = {
    "linux-x86_64": b"/lib64/ld-linux-x86-64.so.2\0",
    "linux-aarch64": b"/lib/ld-linux-aarch64.so.1\0",
}
MACHINES = {"linux-x86_64": 62, "linux-aarch64": 183}


def elf(host="linux-x86_64", *, command="scat", elf_type=3, machine=None,
        load_flags=(PF_R | PF_X,), stack_flags=(PF_R | PF_W,), dynamic=None,
        interp_count=None, interp_string=None, relro=None, bind_now="flags",
        phentsize=56, claimed_phnum=None, dynamic_pad=0, truncate_to=None,
        pn_xnum=False):
    """Build a synthetic ELF64 image; defaults are a valid SDK binary."""
    if dynamic is None:
        dynamic = command in ("smotion", "sgpu")
    if interp_count is None:
        interp_count = 1 if dynamic else 0
    if relro is None:
        relro = dynamic
    if machine is None:
        machine = MACHINES[host]
    if interp_string is None:
        interp_string = INTERPS[host]

    segments = [(PT_LOAD, flags) for flags in load_flags]
    segments += [(PT_GNU_STACK, flags) for flags in stack_flags]
    segments += [(PT_INTERP, PF_R)] * interp_count
    dynamic_at = None
    if dynamic:
        dynamic_at = len(segments)
        segments.append((PT_DYNAMIC, PF_R | PF_W))
    if relro:
        segments.append((PT_GNU_RELRO, PF_R))

    phoff = 64
    data_start = phoff + len(segments) * 56
    interp_offset = data_start
    dyn_offset = data_start + len(interp_string) + dynamic_pad
    entries = [(21, 0)]  # DT_DEBUG, ignored by the checker
    if bind_now == "tag":
        entries.append((DT_BIND_NOW, 0))
    elif bind_now == "flags":
        entries.append((DT_FLAGS, 0x8))        # DF_BIND_NOW
    elif bind_now == "flags1":
        entries.append((DT_FLAGS_1, 0x1))      # DF_1_NOW
    entries.append((DT_NULL, 0))
    dynamic_bytes = b"".join(struct.pack("<qQ", tag, value) for tag, value in entries)
    size = dyn_offset + len(dynamic_bytes) if dynamic else data_start + len(interp_string)
    image = bytearray(size + 64 if pn_xnum else size)
    image[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HH", image, 16, elf_type, machine)
    struct.pack_into("<Q", image, 32, phoff)
    struct.pack_into("<HH", image, 54, phentsize,
                     0xFFFF if pn_xnum else
                     len(segments) if claimed_phnum is None else claimed_phnum)
    if pn_xnum:  # section header 0 carries the real count in sh_info (+44)
        struct.pack_into("<Q", image, 40, size)
        struct.pack_into("<I", image, size + 44, len(segments))
    for index, (ptype, flags) in enumerate(segments):
        offset = interp_offset if ptype == PT_INTERP else dyn_offset if ptype == PT_DYNAMIC else 0
        filesz = len(interp_string) if ptype == PT_INTERP else len(dynamic_bytes) if ptype == PT_DYNAMIC else 0
        struct.pack_into("<IIQQQQQQ", image, phoff + index * 56,
                         ptype, flags, offset, offset, offset, filesz, filesz, 0x1000)
    image[interp_offset:interp_offset + len(interp_string)] = interp_string
    if dynamic:
        image[dyn_offset:dyn_offset + len(dynamic_bytes)] = dynamic_bytes
    data = bytes(image)
    return data[:truncate_to] if truncate_to is not None else data


def issues(data, host="linux-x86_64", command="scat"):
    return linux_elf_issues(io.BytesIO(data), host, command)


class CountingBytesIO(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.bytes_read = 0

    def read(self, size=-1):
        data = super().read(size)
        self.bytes_read += len(data)
        return data


class LinuxElfIssues(unittest.TestCase):
    def test_valid_static_pie_both_hosts(self):
        for host in INTERPS:
            for command in ("sweat", "scat", "sweat-mcp"):
                self.assertEqual(issues(elf(host, command=command), host, command), [],
                                 (host, command))

    def test_valid_smotion_dynamic_both_hosts(self):
        for host in INTERPS:
            for cmd in ("smotion", "sgpu"):
                for bind_now in ("flags", "flags1", "tag"):
                    data = elf(host, command=cmd, bind_now=bind_now)
                    self.assertEqual(issues(data, host, cmd), [], (host, cmd, bind_now))

    def test_machine_and_type(self):
        wrong = elf("linux-x86_64", machine=183)
        self.assertTrue(any("e_machine" in i for i in issues(wrong, "linux-x86_64", "scat")))
        self.assertEqual(issues(wrong, "linux-aarch64", "scat"), [])
        for elf_type in (0, 1, 2, 4):
            bad = elf(elf_type=elf_type)
            self.assertTrue(any("e_type" in i for i in issues(bad)), elf_type)
        # Every SDK command is a PIE, including the statically linked set.
        self.assertTrue(any("ET_DYN" in i for i in issues(elf(elf_type=2), "linux-x86_64", "scat")))
        exec_smotion = elf(command="smotion", elf_type=2)
        self.assertTrue(any("ET_DYN" in i for i in issues(exec_smotion, "linux-x86_64", "smotion")))

    def test_stack(self):
        executable = elf(stack_flags=(PF_R | PF_W | PF_X,))
        self.assertTrue(any("executable stack" in i for i in issues(executable)))
        self.assertTrue(any("PT_GNU_STACK" in i for i in issues(elf(stack_flags=()))))
        duplicated = elf(stack_flags=(PF_R | PF_W, PF_R | PF_W))
        self.assertTrue(any("PT_GNU_STACK" in i for i in issues(duplicated)))

    def test_no_writable_executable_segment(self):
        for loads in ((), (PF_R,), (PF_R | PF_W,)):
            self.assertIn("missing executable PT_LOAD", issues(elf(load_flags=loads)))
        for flags in (PF_R | PF_W | PF_X, PF_W | PF_X):
            bad = elf(load_flags=(flags,))
            self.assertTrue(any("writable executable" in i for i in issues(bad)), flags)
        self.assertEqual(issues(elf(load_flags=(PF_R | PF_X, PF_R | PF_W))), [])

    def test_interp_count(self):
        static_with_interp = elf(interp_count=1)
        self.assertTrue(any("PT_INTERP" in i for i in issues(static_with_interp)))
        for count in (0, 2):
            bad = elf(command="smotion", interp_count=count)
            self.assertTrue(any("PT_INTERP" in i for i in issues(bad, command="smotion")), count)
        for path in (b"ld-linux.so.2\0", b"/ld-linux.so.2", b"/ld\0trailing\0"):
            bad = elf(command="smotion", interp_string=path)
            self.assertIn("invalid PT_INTERP interpreter path", issues(bad, command="smotion"))

    def test_static_pie_distinguishes_dynamic_from_phdr(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp, "suite")
            image = bytearray(elf(dynamic=True, interp_count=0, relro=False))
            binary.write_bytes(image)
            self.assertEqual(assert_zero_libc_pie(binary), (False, "unexpected PT_DYNAMIC"))
            # Third header is PT_DYNAMIC (2). PT_PHDR (6) is not a dynamic section.
            struct.pack_into("<I", image, 64 + 2 * 56, 6)
            binary.write_bytes(image)
            self.assertEqual(assert_zero_libc_pie(binary), (True, ""))

    def test_dynamic_table_requires_complete_entries_and_terminator(self):
        image = bytearray(elf(command="smotion"))
        struct.pack_into("<q", image, len(image) - 16, DT_BIND_NOW)
        self.assertIn("missing DT_NULL in PT_DYNAMIC", issues(image, command="smotion"))
        for size in (0, 47, (1 << 20) + 16):
            struct.pack_into("<Q", image, 64 + 3 * 56 + 32, size)
            self.assertIn("invalid PT_DYNAMIC size", issues(image, command="smotion"))

    def test_dynamic_expectations(self):
        static_dynamic = elf(dynamic=True, interp_count=0)
        self.assertTrue(any("PT_DYNAMIC" in i for i in issues(static_dynamic)))
        dynamic_without = elf(command="smotion", dynamic=False, interp_count=0, relro=True)
        self.assertTrue(any("PT_DYNAMIC" in i for i in issues(dynamic_without, command="smotion")))

    def test_relro_and_bind_now(self):
        no_relro = elf(command="smotion", relro=False)
        self.assertTrue(any("PT_GNU_RELRO" in i for i in issues(no_relro, command="smotion")))
        no_now = elf(command="smotion", bind_now=None)
        self.assertTrue(any("BIND_NOW" in i for i in issues(no_now, command="smotion")))

    def test_truncated_and_bad_headers(self):
        self.assertTrue(issues(b""))
        self.assertTrue(issues(elf()[:32]))
        self.assertTrue(issues(elf(phentsize=32)))
        self.assertTrue(any("truncated" in i for i in issues(elf(claimed_phnum=99))))
        self.assertTrue(any("truncated" in i for i in issues(elf(truncate_to=80))))

    def test_pn_xnum_program_header_count(self):
        self.assertEqual(issues(elf(pn_xnum=True)), [])
        self.assertEqual(issues(elf(command="smotion", pn_xnum=True), command="smotion"), [])

    def test_dynamic_section_is_read_by_seeking(self):
        data = elf(command="smotion", dynamic_pad=256 * 1024)
        stream = CountingBytesIO(data)
        self.assertEqual(linux_elf_issues(stream, "linux-x86_64", "smotion"), [])
        self.assertLess(stream.bytes_read, 32768)
        self.assertGreater(len(data), 256 * 1024)


class LinuxSdkIntegration(unittest.TestCase):
    def test_check_binaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for name, data in (("sweat", elf()), ("smotion", elf(command="smotion"))):
                binary = directory / name
                binary.write_bytes(data)
                binary.chmod(0o755)
            check_binaries(directory, "linux-x86_64", ["sweat", "smotion"])
            (directory / "smotion").write_bytes(
                elf(command="smotion", stack_flags=(PF_R | PF_W | PF_X,)))
            (directory / "smotion").chmod(0o755)
            with self.assertRaises(ValueError):
                check_binaries(directory, "linux-x86_64", ["sweat", "smotion"])

    def archive(self, directory, binaries):
        manifest = (ROOT / "docs/agent/mcp.json").read_bytes()
        entries = {f"test-linux-x86_64-sdk/bin/{name}": data for name, data in binaries.items()}
        entries["test-linux-x86_64-sdk/docs/agent/mcp.json"] = manifest
        entries["test-linux-x86_64-sdk/LICENSE"] = b"MIT"
        with tarfile.open(Path(directory, "test-linux-x86_64-sdk.tar.gz"), "w:gz") as package:
            for path, data in entries.items():
                entry = tarfile.TarInfo(path)
                entry.size = len(data)
                entry.mode = 0o755
                package.addfile(entry, io.BytesIO(data))
        return {"docs/agent/mcp.json": sha256(manifest).digest(),
                "LICENSE": sha256(b"MIT").digest()}

    def test_check_archive(self):
        good = {"sweat": elf(), "smotion": elf(command="smotion")}
        with tempfile.TemporaryDirectory() as tmp:
            source = self.archive(tmp, good)
            check_archive(Path(tmp), "test", "linux-x86_64", ["sweat", "smotion"], source)
            self.archive(tmp, {"sweat": elf(), "smotion": elf(command="smotion", bind_now=None)})
            with self.assertRaises(ValueError):
                check_archive(Path(tmp), "test", "linux-x86_64", ["sweat", "smotion"], source)
            self.archive(tmp, {"scat": elf(interp_count=1)})
            with self.assertRaises(ValueError):
                check_archive(Path(tmp), "test", "linux-x86_64", ["scat"], source)


if __name__ == "__main__":
    unittest.main()
