"""Catch drift before packaging and exercise the release archive checks."""
import io
from hashlib import sha256
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

from sdk_parity import ROOT, HOSTS, catalog, check_archive, check_binaries, commands, compare, native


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
        data[:6] = b"\x7fELF\x02\x01"
        data[16] = 3
        data[18] = 62 if host == "linux-x86_64" else 183
    return bytes(data)


class Parity(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
