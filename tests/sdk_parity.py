"""Check release command sets and native headers without extracting archives.

Linux binaries also get ELF program-header checks (stack, segments,
interpreter/dynamic expectations). Full releases also compare each Linux
preview's compiler and installer against the corresponding SDK.
"""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
import stat
import struct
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


PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
ET_DYN = 3
PF_X = 1
PF_W = 2
DT_NULL = 0
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
_MAX_PHNUM = 1024
_MAX_DYNAMIC_BYTES = 1 << 20


def linux_elf_issues(stream, host, command):
    """Return Linux ELF hardening problems for one seekable binary stream.

    ``stream`` may be a built file, an in-memory buffer, or an archive
    member; only the ELF header, program headers, interpreter string and
    (for the dynamically linked ``smotion``) the dynamic section are read,
    by seeking, never the whole file. Every Linux SDK command except
    ``smotion`` is a standalone static PIE: no ``PT_INTERP``/``PT_DYNAMIC``.
    ``smotion`` is linked through the system C toolchain, so it must be a
    dynamic PIE with exactly one interpreter, ``PT_GNU_RELRO`` and
    BIND_NOW. All commands need exactly one non-executable ``PT_GNU_STACK``
    and no writable-executable segment (matching ``tests/elf_checks.py``).
    The exact interpreter path is toolchain-specific and is not pinned,
    only that it is a single absolute, NUL-terminated path.
    """
    dynamic_expected = command in ("smotion", "sgpu")
    issues = []
    stream.seek(0)
    header = stream.read(64)
    if len(header) < 64 or header[:6] != b"\x7fELF\x02\x01":
        return ["not a little-endian ELF64 file"]
    machine_expected = 62 if host == "linux-x86_64" else 183
    elf_type, machine = struct.unpack_from("<HH", header, 16)
    if machine != machine_expected:
        issues.append(f"wrong e_machine {machine} for {host}")
    if elf_type != ET_DYN:
        issues.append(f"Linux SDK command must be ET_DYN (PIE), got e_type {elf_type}")
    phoff, = struct.unpack_from("<Q", header, 32)
    phentsize, phnum = struct.unpack_from("<HH", header, 54)
    if phnum == 0xFFFF:  # PN_XNUM: real count is section header 0's sh_info.
        shoff, = struct.unpack_from("<Q", header, 40)
        if not shoff:
            return issues + ["PN_XNUM without section header 0"]
        stream.seek(shoff + 44)
        raw_count = stream.read(4)
        if len(raw_count) < 4:
            return issues + ["truncated section header 0 for PN_XNUM"]
        phnum, = struct.unpack("<I", raw_count)
    if phentsize != 56:
        return issues + [f"invalid e_phentsize {phentsize}"]
    if phoff == 0 or phnum == 0:
        return issues + ["missing program headers"]
    if phnum > _MAX_PHNUM:
        return issues + [f"implausible e_phnum {phnum}"]
    stream.seek(phoff)
    raw = stream.read(phentsize * phnum)
    if len(raw) < phentsize * phnum:
        return issues + ["truncated program headers"]
    # (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align)
    segments = [struct.unpack_from("<IIQQQQQQ", raw, i * phentsize) for i in range(phnum)]

    def by_type(kind):
        return [s for s in segments if s[0] == kind]

    if not any(s[1] & PF_X for s in by_type(PT_LOAD)):
        issues.append("missing executable PT_LOAD")
    if any(s[1] & (PF_W | PF_X) == (PF_W | PF_X) for s in segments):
        issues.append("writable executable segment")
    stacks = by_type(PT_GNU_STACK)
    if len(stacks) != 1:
        issues.append(f"expected exactly one PT_GNU_STACK, found {len(stacks)}")
    elif stacks[0][1] & PF_X:
        issues.append("executable stack (PT_GNU_STACK must be non-executable)")
    interps = by_type(PT_INTERP)
    expected_interp = 1 if dynamic_expected else 0
    if len(interps) != expected_interp:
        issues.append(f"expected {expected_interp} PT_INTERP, found {len(interps)}")
    elif interps:
        stream.seek(interps[0][2])
        interp = stream.read(min(interps[0][5], 4096))
        if (len(interp) != interps[0][5] or not interp.startswith(b"/")
                or not interp.endswith(b"\0") or b"\0" in interp[:-1]):
            issues.append("invalid PT_INTERP interpreter path")
    dynamics = by_type(PT_DYNAMIC)
    expected_dynamic = 1 if dynamic_expected else 0
    if len(dynamics) != expected_dynamic:
        issues.append(f"expected {expected_dynamic} PT_DYNAMIC, found {len(dynamics)}")
    if dynamic_expected:
        if not by_type(PT_GNU_RELRO):
            issues.append("missing PT_GNU_RELRO")
        if dynamics:
            wanted = dynamics[0][5]
            if not 0 < wanted <= _MAX_DYNAMIC_BYTES or wanted % 16:
                return issues + ["invalid PT_DYNAMIC size"]
            stream.seek(dynamics[0][2])
            raw_dynamic = stream.read(wanted)
            if len(raw_dynamic) < wanted:
                issues.append("truncated PT_DYNAMIC")
            bind_now = False
            for off in range(0, len(raw_dynamic) - 15, 16):
                tag, value = struct.unpack_from("<qQ", raw_dynamic, off)
                if tag == DT_NULL:
                    break
                if (tag == DT_BIND_NOW or (tag == DT_FLAGS and value & DF_BIND_NOW)
                        or (tag == DT_FLAGS_1 and value & DF_1_NOW)):
                    bind_now = True
            else:
                issues.append("missing DT_NULL in PT_DYNAMIC")
            if not bind_now:
                issues.append("missing BIND_NOW (expected -z now)")
    return issues


def check_binaries(directory, host, expected):
    suffix = ".exe" if host == "windows-x64" else ""
    entries = list(directory.iterdir())
    compare(host, [cmd + suffix for cmd in expected], [p.name for p in entries])
    for path in entries:
        if path.is_symlink() or not path.is_file() or (not suffix and not path.stat().st_mode & 0o111):
            raise ValueError(f"invalid executable at {path}")
        with path.open("rb") as stream:
            if host.startswith("linux-"):
                issues = linux_elf_issues(stream, host, path.name)
                if issues:
                    raise ValueError(
                        f"wrong native executable format at {path}: {'; '.join(issues)}")
            elif not native(stream.read(4096), host):
                raise ValueError(f"wrong native executable format at {path}")


def digest(stream):
    result = sha256()
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        result.update(chunk)
    return result.digest()


def _safe_relative(path, entry):
    parts = path.split("/")
    if (not path or path.startswith("/") or "\\" in path
            or any(part in ("", ".", "..") for part in parts)):
        raise ValueError(f"unsafe archive path: {entry}")
    return path


def source_files(directory, base):
    files = {}
    with tarfile.open(directory / (base + "-source.tar.gz"), "r:gz") as archive:
        for entry in archive:
            if entry.isdir():
                continue
            path = entry.name.removeprefix(base + "/")
            if path == entry.name or not entry.isfile() or path in files:
                raise ValueError(f"invalid source entry: {entry.name}")
            _safe_relative(path, entry.name)
            with archive.extractfile(entry) as stream:
                files[path] = digest(stream)
    return files


PREVIEW_COMMANDS = ("sweat", "sweat-install")


def check_preview(directory, name, sdk_hashes):
    prefix = name + "/bin/"
    found = []
    with tarfile.open(directory / (name + ".tar.gz"), "r:gz") as preview:
        for member in preview:
            _safe_relative(member.name, member.name)
            if member.name != name and not member.name.startswith(name + "/"):
                raise ValueError(f"unexpected preview path: {member.name}")
            if member.isdir():
                if member.name.startswith(prefix):
                    raise ValueError(f"unexpected preview bin directory: {member.name}")
                continue
            if not member.isfile() or member.name in (name, name + "/bin"):
                raise ValueError(f"invalid preview entry: {member.name}")
            if not member.name.startswith(prefix):
                continue
            command = member.name[len(prefix):]
            found.append(command)
            with preview.extractfile(member) as stream:
                if not member.mode & 0o111 or digest(stream) != sdk_hashes.get(command):
                    raise ValueError(f"preview executable differs from SDK: {member.name}")
    compare(name + " preview", PREVIEW_COMMANDS, found)


def check_archive(directory, base, host, expected, source, previews=False):
    windows = host == "windows-x64"
    name = f"{base}-{host}" + ("-sdk" if host.startswith("linux-") else "")
    archive = directory / (name + (".zip" if windows else ".tar.gz"))
    prefix = name + "/bin/"
    found = []
    bundled = set()
    sdk_hashes = {}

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
                    if relative == path:
                        raise ValueError(f"{host}: unexpected, duplicate or stale source file {path}")
                    _safe_relative(relative, path)
                    if relative in bundled or source.get(relative) != digest(stream):
                        raise ValueError(f"{host}: unexpected, duplicate or stale source file {path}")
                    bundled.add(relative)
                    continue
                command = path[len(prefix):]
                if host.startswith("linux-"):
                    issues = linux_elf_issues(stream, host, command)
                    if issues:
                        raise ValueError(
                            f"wrong native executable format at {path}: {'; '.join(issues)}")
                    if previews and command in PREVIEW_COMMANDS:
                        stream.seek(0)
                        sdk_hashes[command] = digest(stream)
                elif not native(stream.read(4096), host):
                    raise ValueError(f"wrong native executable format at {path}")
                found.append(command)
    compare(host, [cmd + (".exe" if windows else "") for cmd in expected], found)
    compare(host + " source files", source.keys(), bundled)
    if source.get("docs/agent/mcp.json") != sha256((ROOT / "docs/agent/mcp.json").read_bytes()).digest():
        raise ValueError(f"{host}: missing, duplicated or stale MCP manifest")
    if previews and host.startswith("linux-"):
        check_preview(directory, f"{base}-{host}", sdk_hashes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inventory", action="store_true")
    mode.add_argument("--archives", type=Path)
    mode.add_argument("--built", choices=HOSTS)
    parser.add_argument("--built-dir", type=Path,
                        help="validate an isolated bin directory with --built instead of build/sdk-HOST/bin")
    parser.add_argument("--base")
    parser.add_argument("--previews", action="store_true", help="also require matching Linux previews")
    args = parser.parse_args()
    if args.archives and not args.base:
        parser.error("--archives requires --base")
    if args.previews and not args.archives:
        parser.error("--previews requires --archives")
    if args.built_dir and not args.built:
        parser.error("--built-dir requires --built")
    expected = catalog()
    source = source_files(args.archives, args.base) if args.archives else None
    errors = []
    for host in ([args.built] if args.built else HOSTS):
        names = commands(host)
        try:
            compare(host, expected, names)
            if args.built:
                directory = args.built_dir or ROOT / "build" / ("sdk-" + host) / "bin"
                check_binaries(directory, host, expected)
            if args.archives:
                check_archive(args.archives, args.base, host, expected, source, args.previews)
            print(f"{host} {len(names)}/{len(expected)}")
        except (ValueError, OSError, zipfile.BadZipFile, tarfile.TarError) as error:
            errors.append(str(error))
    if errors:
        raise SystemExit("SDK release blocked\n" + "\n".join(errors))


if __name__ == "__main__":
    main()
