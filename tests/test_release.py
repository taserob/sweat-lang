"""Rehearse a detached signature with disposable keys and isolated copies."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = json.loads((ROOT / "compiler/sweat.json").read_text())["version"]
NAME = f"sweat-{VERSION}-linux"


def keypair(path):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "local-test",
                    "-f", path], check=True, timeout=15)
    return path.with_suffix(".pub").read_text()


def rehearse(directory):
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    assert qemu, "install QEMU user mode to verify the ARM64 compiler"
    for suffix, runner in (("", []), ("-aarch64", [qemu])):
        host = ROOT / "build" / ("sweat" + suffix)
        rebuilt = directory / host.name
        subprocess.run([*runner, host, "build", "compiler", "--release", "--strip",
                        "--no-cache", "--human", "-o", rebuilt], cwd=ROOT, check=True, timeout=360)
        assert rebuilt.read_bytes() == host.read_bytes(), host
        print(f"Reproduced {host.name} with its own compiler")

    key = directory / "temporary"
    trusted = directory / "allowed"
    good = keypair(key)
    other = keypair(directory / "untrusted")
    trusted.write_text("taserob " + good)
    env = dict(os.environ, RELEASE_DIR=str(directory), SIGNING_KEY=str(key),
               ALLOWED_SIGNERS=str(trusted))
    for var in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "SSH_AUTH_SOCK", "WITH_SOURCE"):
        env.pop(var, None)

    def make(target, success=True):
        result = subprocess.run(["make", target], env=env, cwd=ROOT, text=True,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        assert (result.returncode == 0) == success, (target, result.stdout, result.stderr)

    archives = []
    for arch in ("x86_64", "aarch64"):
        archive = directory / f"{NAME}-{arch}.tar.gz"
        shutil.copyfile(ROOT / "build" / archive.name, archive)
        archives.append(archive)
    sums = directory / f"{NAME}.sha256"
    manifest = "".join(f"{sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in archives)
    make("release-manifest")
    assert sums.read_text() == manifest
    make("verify-release", False)
    make("sign-release")
    make("verify-release")
    trusted.write_text("taserob " + other)
    make("verify-release", False)
    trusted.write_text("taserob " + good)
    sums.write_text(manifest.splitlines(True)[0])
    make("verify-release", False)
    make("sign-release", False)
    sums.write_text(manifest)
    make("verify-release")
    for archive in archives:
        with archive.open("r+b") as f:
            original = f.read(1)
            f.seek(0)
            f.write(bytes([original[0] ^ 1]))
        make("verify-release", False)
        make("sign-release", False)
        with archive.open("r+b") as f:
            f.write(original)
    make("verify-release")
    print("Verified the signed manifest for both archives and rejected missing, modified and untrusted inputs")

    env["WITH_SOURCE"] = "1"
    source = directory / f"sweat-{VERSION}-source.tar.gz"
    make("release-manifest", False)
    source.write_bytes(b"source archive fixture")
    make("release-manifest")
    combined = directory / f"sweat-{VERSION}.sha256"
    assert combined.read_text() == manifest + f"{sha256(source.read_bytes()).hexdigest()}  {source.name}\n"
    make("sign-release")
    make("verify-release")
    source.write_bytes(b"modified")
    make("verify-release", False)
    make("sign-release", False)
    assert sums.read_text() == manifest
    print("Verified the combined manifest and rejected missing and modified source archives")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sweat-sign-") as tmp:
        rehearse(Path(tmp))
