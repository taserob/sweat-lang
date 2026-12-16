"""Build portable host checks on Linux or run one trusted extracted kit locally."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

TARGETS = {
    "x86_64-linux": ("Linux", "x86_64"),
    "aarch64-linux": ("Linux", "aarch64"),
    "macos-aarch64": ("Darwin", "aarch64"),
    "windows-x64": ("Windows", "x86_64"),
}
CASES = {
    "hello": ("examples/hello", "--release", 0, "Hello, world!"),
    "checked": ("tests/fixtures/checked_arithmetic.swt", "--no-opt", 101, "ARITHMETIC_OK"),
    "optimized": ("tests/fixtures/checked_arithmetic.swt", "--release", 101, "ARITHMETIC_OK"),
    "parity": ("tests/fixtures/nonlinux_parity.swt", "--release", 0, "NONLINUX_PARITY_OK"),
}


def filename(name, target):
    return name + (".exe" if target == "windows-x64" else "")


def prepare(root, output):
    compiler = root / "build/sweat"
    for target in TARGETS:
        kit = output / target
        kit.mkdir(parents=True, exist_ok=False)
        meta = {"target": target, "compiler_sha256": sha256(compiler.read_bytes()).hexdigest(),
                "sha256": {}}
        for name, (source, flag, _, _) in CASES.items():
            dest = kit / filename(name, target)
            subprocess.run([compiler, "build", source, "--no-cache", "--strip", flag,
                            "--target", target, "-o", dest], cwd=root, check=True,
                           stdout=subprocess.DEVNULL, timeout=60)
            meta["sha256"][dest.name] = sha256(dest.read_bytes()).hexdigest()
        (kit / "manifest.json").write_text(json.dumps(meta, indent=2) + "\n")
        shutil.copyfile(__file__, kit / "check.py")
        print(f"Built {kit}")


def check(kit, emulate=False):
    manifest = (kit / "manifest.json").read_bytes()
    meta = json.loads(manifest)
    target = meta["target"]
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    host = (platform.system(), arch)
    runner = []
    if emulate:
        if host != ("Linux", "x86_64") or target != "aarch64-linux":
            raise SystemExit("Use --emulate only for the Linux ARM64 kit on Linux x86-64.")
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if not qemu:
            raise SystemExit("QEMU user mode is required.")
        runner = [qemu]
    elif host != TARGETS[target]:
        raise SystemExit(f"This kit needs {target}, got {host}.")
    with tempfile.TemporaryDirectory(prefix="sweat-host-") as tmp:
        for name, (_, _, status, expected) in CASES.items():
            exe = Path(tmp) / filename(name, target)
            shutil.copyfile(kit / exe.name, exe)
            if sha256(exe.read_bytes()).hexdigest() != meta["sha256"][exe.name]:
                raise SystemExit(f"Checksum mismatch for {name}")
            exe.chmod(0o700)
            if target == "macos-aarch64":
                subprocess.run(["codesign", "--force", "--sign", "-", exe], check=True, timeout=30)
                subprocess.run(["codesign", "--verify", "--strict", exe], check=True, timeout=30)
            result = subprocess.run([*runner, exe], cwd=tmp, capture_output=True, text=True, timeout=30)
            if result.returncode != status or result.stdout.strip() != expected:
                raise RuntimeError((name, result.returncode, result.stdout, result.stderr))
    print(json.dumps({"target": target, "os": platform.system(), "release": platform.release(),
                      "machine": machine, "runner": runner or ["host"],
                      "manifest_sha256": sha256(manifest).hexdigest(), "passed": list(CASES)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare", type=Path, help="create one directory per target")
    parser.add_argument("--emulate", action="store_true", help="use QEMU for Linux ARM64")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    if args.prepare:
        prepare(here.parent, args.prepare.resolve())
    else:
        check(here, args.emulate)
