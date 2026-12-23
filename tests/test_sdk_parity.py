"""Catch drift before packaging and exercise the release archive checks."""
import contextlib
import io
from hashlib import sha256
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile
from unittest.mock import patch

import sdk_parity
from repack_macos_sdk import repack
from sdk_parity import ROOT, HOSTS, catalog, check_archive, check_binaries, commands, compare, native, source_files


def header(host):
    data = bytearray(256)
    if host == "windows-x64":
        data[:2] = b"MZ"
        data[60] = 64
        data[64:70] = b"PE\0\0\x64\x86"
        data[88:90] = b"\x0b\x02"
    elif host == "macos-aarch64":
        data[:8] = bytes.fromhex("cffaedfe0c000001")
        data[12] = 2
    else:
        # Static PIE with a non-executable stack and executable load.
        data[:6] = b"\x7fELF\x02\x01"
        data[16] = 3
        data[18] = 62 if host == "linux-x86_64" else 183
        data[32:40] = (64).to_bytes(8, "little")    # e_phoff
        data[54:56] = (56).to_bytes(2, "little")    # e_phentsize
        data[56:58] = (2).to_bytes(2, "little")     # e_phnum
        data[64:68] = (0x6474E551).to_bytes(4, "little")  # PT_GNU_STACK
        data[68:72] = (6).to_bytes(4, "little")     # p_flags: PF_R|PF_W (NX)
        data[120:124] = (1).to_bytes(4, "little")   # PT_LOAD
        data[124:128] = (5).to_bytes(4, "little")   # PF_R|PF_X
    return bytes(data)


class Parity(unittest.TestCase):
    def test_preview_executables(self):
        with tempfile.TemporaryDirectory() as tmp:
            for host in ("linux-x86_64", "linux-aarch64"):
                name = "test-" + host
                tools = [(cmd, header(host) + cmd.encode()) for cmd in ("sweat", "sweat-install")]
                hashes = {cmd: sha256(data).digest() for cmd, data in tools}
                def write(entries):
                    with tarfile.open(Path(tmp, name + ".tar.gz"), "w:gz") as archive:
                        for cmd, data in entries:
                            entry = tarfile.TarInfo(name + "/bin/" + cmd)
                            entry.mode = 0o755
                            entry.size = len(data)
                            archive.addfile(entry, io.BytesIO(data))
                write(tools)
                sdk_parity.check_preview(Path(tmp), name, hashes)
                for entries in (tools[:1], tools + tools[:1],
                                [("sweat", b"stale"), tools[1]],
                                [tools[0], ("sweat-install", b"stale")]):
                    write(entries)
                    with self.assertRaises(ValueError):
                        sdk_parity.check_preview(Path(tmp), name, hashes)

    def test_macos_repack(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "test-macos-aarch64"
            bins = root / "bin"
            bins.mkdir(parents=True)
            tool = bins / "sweat"
            tool.write_bytes(header("macos-aarch64"))
            tool.chmod(0o755)
            (root / "LICENSE").write_bytes(b"MIT")
            src = Path(tmp) / (root.name + ".tar.gz")
            out = Path(tmp) / "signed" / src.name
            out.parent.mkdir()
            with tarfile.open(src, "w:gz") as archive:
                archive.add(root, arcname=root.name)
            tool.write_bytes(tool.read_bytes() + b"fixture signature")
            extra = bins / "extra"
            extra.touch()
            with self.assertRaises(ValueError):
                repack(src, bins, out)
            self.assertFalse(out.exists())
            extra.unlink()
            repack(src, bins, out)
            with tarfile.open(out) as archive:
                self.assertEqual(archive.extractfile(root.name + "/LICENSE").read(), b"MIT")
                self.assertEqual(archive.extractfile(root.name + "/bin/sweat").read(), tool.read_bytes())
            with self.assertRaises(FileExistsError):
                repack(src, bins, out)
            out.unlink()
            tool.rename(extra)
            with self.assertRaises(ValueError):
                repack(src, bins, out)
            self.assertFalse(out.exists())

    def test_development_inventory(self):
        expected = set(catalog())
        for host in HOSTS:
            compare(host, expected, commands(host))

    def test_equal_counts_are_insufficient(self):
        for names in [["sweat", "sweat"], ["sweat", "extra"]]:
            with self.assertRaises(ValueError):
                compare("test", ["sweat", "scat"], names)

    def test_architecture(self):
        for host in HOSTS:
            for other in HOSTS:
                self.assertEqual(native(header(host), other), host == other)
            self.assertFalse(native(b"", host))

    def test_built_files(self):
        for host in HOSTS:
            with tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                binary = directory / ("sweat.exe" if host == "windows-x64" else "sweat")
                binary.write_bytes(header(host))
                binary.chmod(0o755)
                check_binaries(directory, host, ["sweat"])
                (directory / "stale").touch()
                with self.assertRaises(ValueError):
                    check_binaries(directory, host, ["sweat"])

    def test_built_dir_override(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sdk_parity, "catalog", return_value=["sweat"]), \
                patch.object(sdk_parity, "commands", return_value=["sweat"]), \
                patch.object(sdk_parity, "check_binaries") as check:
            with patch("sys.argv", ["sdk_parity.py", "--built", "linux-x86_64", "--built-dir", tmp]):
                sdk_parity.main()
            check.assert_called_once_with(Path(tmp), "linux-x86_64", ["sweat"])
        with patch("sys.argv", ["sdk_parity.py", "--inventory", "--built-dir", tmp]), \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                sdk_parity.main()
            self.assertEqual(error.exception.code, 2)

    def test_archive(self):
        manifest = (ROOT / "docs/agent/mcp.json").read_bytes()
        source = {"docs/agent/mcp.json": sha256(manifest).digest(), "LICENSE": sha256(b"MIT").digest()}
        with tempfile.TemporaryDirectory() as tmp:
            for host in HOSTS:
                prefix = "test-" + host + ("-sdk" if host.startswith("linux-") else "")
                windows = host == "windows-x64"
                filename = "sweat.exe" if windows else "sweat"
                for name, content, doc, good in [
                    (filename, header(host), manifest, True),
                    ("other", header(host), manifest, False),
                    (filename, b"wrong", manifest, False),
                    (filename, header(host), b"{}", False),
                ]:
                    entries = {prefix + "/bin/" + name: content, prefix + "/docs/agent/mcp.json": doc}
                    entries[prefix + "/LICENSE"] = b"MIT"
                    if windows:
                        with zipfile.ZipFile(Path(tmp, prefix + ".zip"), "w") as package:
                            for path, data in entries.items():
                                package.writestr(path, data)
                    else:
                        with tarfile.open(Path(tmp, prefix + ".tar.gz"), "w:gz") as package:
                            for path, data in entries.items():
                                entry = tarfile.TarInfo(path)
                                entry.size = len(data)
                                entry.mode = 0o755
                                package.addfile(entry, io.BytesIO(data))
                    if good:
                        check_archive(Path(tmp), "test", host, ["sweat"], source)
                        for wrong in [dict(source, missing=b""), dict(source, LICENSE=b""), {"docs/agent/mcp.json": source["docs/agent/mcp.json"]}]:
                            with self.assertRaises(ValueError):
                                check_archive(Path(tmp), "test", host, ["sweat"], wrong)
                    else:
                        with self.assertRaises(ValueError):
                            check_archive(Path(tmp), "test", host, ["sweat"], source)

    def test_archive_rejects_symlinks_and_traversal(self):
        manifest = (ROOT / "docs/agent/mcp.json").read_bytes()
        source = {"docs/agent/mcp.json": sha256(manifest).digest(), "LICENSE": sha256(b"MIT").digest(),
                  "../evil": sha256(b"evil").digest()}
        with tempfile.TemporaryDirectory() as tmp:
            host = "linux-x86_64"
            prefix = "test-" + host + "-sdk"
            # A tar symlink is not a regular file, on either side of the archive.
            with tarfile.open(Path(tmp, prefix + ".tar.gz"), "w:gz") as package:
                for path, data in [(prefix + "/bin/sweat", header(host)),
                                   (prefix + "/docs/agent/mcp.json", manifest),
                                   (prefix + "/LICENSE", b"MIT")]:
                    entry = tarfile.TarInfo(path)
                    entry.size = len(data)
                    entry.mode = 0o755
                    package.addfile(entry, io.BytesIO(data))
                link = tarfile.TarInfo(prefix + "/../evil")
                link.type = tarfile.SYMTYPE
                link.linkname = "/etc/passwd"
                package.addfile(link)
            with self.assertRaises(ValueError):
                check_archive(Path(tmp), "test", host, ["sweat"], source)
            # A regular-file entry whose name traverses out of the SDK root is
            # rejected even when the (crafted) source inventory contains it.
            with tarfile.open(Path(tmp, prefix + ".tar.gz"), "w:gz") as package:
                for path, data in [(prefix + "/bin/sweat", header(host)),
                                   (prefix + "/docs/agent/mcp.json", manifest),
                                   (prefix + "/LICENSE", b"MIT"),
                                   (prefix + "/../evil", b"evil")]:
                    entry = tarfile.TarInfo(path)
                    entry.size = len(data)
                    entry.mode = 0o755
                    package.addfile(entry, io.BytesIO(data))
            with self.assertRaises(ValueError):
                check_archive(Path(tmp), "test", host, ["sweat"], source)
            # The source archive itself must not carry traversal names.
            with tarfile.open(Path(tmp, "test-source.tar.gz"), "w:gz") as package:
                entry = tarfile.TarInfo("test/../evil")
                entry.size = 4
                package.addfile(entry, io.BytesIO(b"evil"))
            with self.assertRaises(ValueError):
                source_files(Path(tmp), "test")
            # A Windows ZIP symlink entry is rejected by its mode bits.
            windows_prefix = "test-windows-x64"
            with zipfile.ZipFile(Path(tmp, windows_prefix + ".zip"), "w") as package:
                for path, data in [(windows_prefix + "/bin/sweat.exe", header("windows-x64")),
                                   (windows_prefix + "/docs/agent/mcp.json", manifest),
                                   (windows_prefix + "/LICENSE", b"MIT")]:
                    package.writestr(path, data)
                info = zipfile.ZipInfo(windows_prefix + "/link")
                info.create_system = 3
                info.external_attr = 0o120777 << 16
                package.writestr(info, "/etc/passwd")
            with self.assertRaises(ValueError):
                check_archive(Path(tmp), "test", "windows-x64", ["sweat"], source)


if __name__ == "__main__":
    unittest.main()
