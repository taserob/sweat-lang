"""Run small, strict-safe Sweat programs against the same backend matrix."""

import json
import platform
import shutil
import subprocess
from pathlib import Path

from elf_checks import EM_AARCH64, EM_X86_64, assert_zero_libc_pie


WASI = """
const fs = require('fs');
const { WASI } = require('wasi');
const wasi = new WASI({version: 'preview1'});
const module_ = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const imports = {wasi_snapshot_preview1: wasi.wasiImport};
process.exit(wasi.start(new WebAssembly.Instance(module_, imports)) || 0);
"""


class Cases:
    def __init__(self, compiler, directory):
        self.compiler = Path(compiler).resolve()
        self.dir = Path(directory)
        self.qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        self.node = shutil.which("node")

    def source(self, name, text):
        path = self.dir / (name + ".swt")
        path.write_text(text, encoding="utf-8")
        return path

    def reject(self, name, text, code, *, primary_file=None, only=False):
        path = self.source(name, text)
        p = subprocess.run([self.compiler, "check", path, "--no-cache", "--json"],
                           text=True, capture_output=True, timeout=60)
        errors = [json.loads(line) for line in p.stderr.splitlines()]
        matches = [error for error in errors if error.get("code") == code
                   and error["severity"] == "error" and Path(error["primary"]["file"]) == (primary_file or path)]
        assert p.returncode == 1 and matches, (name, code, p)
        if only:
            assert sum(e["severity"] == "error" for e in errors) == 1, (name, errors)
        return matches[0]

    def build(self, source, target, flags):
        binary = self.dir / (source.stem + "-" + target)
        p = subprocess.run([self.compiler, "build", source, "--no-cache", "--forbid-unsafe",
                            "--deny-unused-must-use", "--target", target, *flags, "-o", binary],
                           text=True, capture_output=True, timeout=120)
        assert p.returncode == 0, p
        if target in ("x86_64-linux", "aarch64-linux"):
            machine = EM_AARCH64 if target == "aarch64-linux" else EM_X86_64
            ok, reason = assert_zero_libc_pie(binary, machine)
            assert ok, (binary, reason)
        return binary

    def run(self, source, *, stdout="", panic=None, desktop=False):
        linux = platform.system() == "Linux"
        machine = platform.machine().lower()
        x86 = shutil.which("qemu-x86_64-static") or shutil.which("qemu-x86_64")
        runners = {
            "x86_64-linux": [] if linux and machine in ("x86_64", "amd64") else [x86] if x86 else None,
            "aarch64-linux": [] if linux and machine in ("aarch64", "arm64") else [self.qemu] if self.qemu else None,
            "wasm32": [self.node, "--no-warnings", "-e", WASI] if self.node else None,
        }
        for target, runner in runners.items():
            for flags in [("--no-opt",), ("--release", "--strip")]:
                binary = self.build(source, target, flags)
                if runner is None:
                    print(f"{source.name} {target}: built only (runner unavailable)")
                    continue
                p = subprocess.run([*runner, binary], text=True, capture_output=True, timeout=30)
                if panic is None:
                    assert (p.returncode, p.stdout, p.stderr) == (0, stdout, ""), (flags, p)
                elif target == "wasm32":
                    # Wasm bounds checks use the unreachable opcode. WASI
                    # propagates the WebAssembly trap to the Node host.
                    assert (p.returncode, p.stdout) == (1, stdout), (flags, p)
                    assert "RuntimeError: unreachable" in p.stderr, (flags, p)
                else:
                    assert p.returncode == 101 and panic in p.stderr and p.stdout == stdout, (flags, p)
        if desktop:
            for target in ("windows-x64", "macos-aarch64"):
                self.build(source, target, ("--release", "--strip"))
        print(f"{source.name}: backend checks passed")
