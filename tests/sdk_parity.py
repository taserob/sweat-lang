"""Check release command sets and native file headers without extracting archives."""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
HOSTS = ("linux-x86_64", "linux-aarch64", "macos-aarch64", "windows-x64")


def compare(label, expected, actual):
    counts = Counter(actual)
    if counts != Counter(expected):
        missing = sorted(set(expected) - counts.keys())
        extra = sorted(counts.keys() - set(expected))
        duplicates = sorted(key for key, n in counts.items() if n != 1)
        raise ValueError(f"{label}: missing {missing}, extra {extra}, duplicates {duplicates}")


def commands(host):
    return subprocess.check_output(
        ["make", "--no-print-directory", "-s", "sdk-commands", "SDK_TARGET=" + host],
        cwd=ROOT, text=True).split()


def catalog():
    source = (ROOT / "tools/sweat-mcp/src/sdk.swt").read_text()
    names = re.findall(r"^[^|\n]+\|([a-z0-9_-]+)\|[^|\n]+$", source, re.M)
    apps = [p.parent.name for p in (ROOT / "apps").glob("*/sweat.json")]
    tools = subprocess.check_output(["make", "--no-print-directory", "-s", "sdk-tools"],
                                    cwd=ROOT, text=True).split()
    expected = ["sweat", *apps, *tools]
    compare("source and SDK tools", set(expected), expected)
    compare("MCP catalog", expected, names)
    if len(expected) < 53:
        raise ValueError("SDK dropped below the Alpha 1.0 command set")
    return sorted(expected)


def native(header, host):
    if len(header) < 64:
        return False
    if host.startswith("linux-"):
        machine = 62 if host == "linux-x86_64" else 183
        return (header[:6] == b"\x7fELF\x02\x01" and header[16:18] in (b"\x02\0", b"\x03\0")
                and int.from_bytes(header[18:20], "little") == machine)
    if host == "macos-aarch64":
        return header[:8] == bytes.fromhex("cffaedfe0c000001") and header[12:16] == b"\x02\0\0\0"
    pe = int.from_bytes(header[60:64], "little")
    return (header[:2] == b"MZ" and pe >= 64 and header[pe:pe+6] == b"PE\0\0\x64\x86"
            and header[pe+24:pe+26] == b"\x0b\x02" and not header[pe+23] & 32)


def check_binaries(directory, host, expected):
    suffix = ".exe" if host == "windows-x64" else ""
    entries = list(directory.iterdir())
    compare(host, [cmd + suffix for cmd in expected], [p.name for p in entries])
    for path in entries:
        if path.is_symlink() or not path.is_file() or (not suffix and not path.stat().st_mode & 0o111):
            raise ValueError(f"invalid executable at {path}")
        with path.open("rb") as stream:
            if not native(stream.read(4096), host):
                raise ValueError(f"wrong native executable format at {path}")


def digest(stream):
    result = sha256()
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        result.update(chunk)
    return result.digest()


def source_files(directory, base):
    files = {}
    with tarfile.open(directory / (base + "-source.tar.gz"), "r:gz") as archive:
        for entry in archive:
            if entry.isdir():
                continue
            path = entry.name.removeprefix(base + "/")
            if path == entry.name or not entry.isfile() or path in files:
                raise ValueError(f"invalid source entry: {entry.name}")
            with archive.extractfile(entry) as stream:
                files[path] = digest(stream)
    return files


def check_archive(directory, base, host, expected, source):
    windows = host == "windows-x64"
    name = f"{base}-{host}" + ("-sdk" if host.startswith("linux-") else "")
    archive = directory / (name + (".zip" if windows else ".tar.gz"))
    prefix = name + "/bin/"
    found = []
    bundled = set()

    with zipfile.ZipFile(archive) if windows else tarfile.open(archive, "r:gz") as package:
        for member in package.infolist() if windows else package:
            path = member.filename if windows else member.name
            if (member.is_dir() if windows else member.isdir()):
                continue
            if windows:
                if stat.S_ISLNK(member.external_attr >> 16):
                    raise ValueError(f"expected a regular file at {path}")
                stream = package.open(member)
            else:
                if not member.isfile() or (path.startswith(prefix) and not member.mode & 0o111):
                    raise ValueError(f"invalid file or mode at {path}")
                stream = package.extractfile(member)
            with stream:
                if not path.startswith(prefix):
                    relative = path.removeprefix(name + "/")
                    if relative == path or relative in bundled or source.get(relative) != digest(stream):
                        raise ValueError(f"{host}: unexpected, duplicate or stale source file {path}")
                    bundled.add(relative)
                    continue
                if not native(stream.read(4096), host):
                    raise ValueError(f"wrong native executable format at {path}")
                found.append(path[len(prefix):])
    compare(host, [cmd + (".exe" if windows else "") for cmd in expected], found)
    compare(host + " source files", source.keys(), bundled)
    if source.get("docs/agent/mcp.json") != sha256((ROOT / "docs/agent/mcp.json").read_bytes()).digest():
        raise ValueError(f"{host}: missing, duplicated or stale MCP manifest")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inventory", action="store_true")
    mode.add_argument("--archives", type=Path)
    mode.add_argument("--built", choices=HOSTS)
    parser.add_argument("--base")
    args = parser.parse_args()
    if args.archives and not args.base:
        parser.error("--archives requires --base")
    expected = catalog()
    source = source_files(args.archives, args.base) if args.archives else None
    errors = []
    for host in ([args.built] if args.built else HOSTS):
        names = commands(host)
        try:
            compare(host, expected, names)
            if args.built:
                check_binaries(ROOT / "build" / ("sdk-" + host) / "bin", host, expected)
            if args.archives:
                check_archive(args.archives, args.base, host, expected, source)
            print(f"{host} {len(names)}/{len(expected)}")
        except (ValueError, OSError, zipfile.BadZipFile, tarfile.TarError) as error:
            errors.append(str(error))
    if errors:
        raise SystemExit("SDK release blocked\n" + "\n".join(errors))


if __name__ == "__main__":
    main()
