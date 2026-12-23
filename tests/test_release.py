"""Rehearse a detached signature with disposable keys and isolated copies."""
import argparse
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


def rehearse(directory, with_sdk=False):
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
    for var in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "SSH_AUTH_SOCK", "WITH_SOURCE", "WITH_SDK", "REHEARSAL"):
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
    make("sign-release", False)
    assert not (directory / f"{NAME}.sha256.sig").exists()
    env["REHEARSAL"] = "1"
    make("sign-release")
    make("verify-release")
    del env["REHEARSAL"]
    make("verify-release", False)
    env["REHEARSAL"] = "1"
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
    del env["REHEARSAL"]
    make("sign-release", False)
    assert not (directory / f"sweat-{VERSION}.sha256.sig").exists()
    env["REHEARSAL"] = "1"
    make("sign-release")
    make("verify-release")
    source.write_bytes(b"modified")
    make("verify-release", False)
    make("sign-release", False)
    assert sums.read_text() == manifest
    print("Verified the combined manifest and rejected missing and modified source archives")

    # Use real SDK archives so the normal parity gate runs before signing.
    del env["REHEARSAL"]
    env["WITH_SDK"] = "1"
    make("sign-release", False)
    if not with_sdk:
        return
    shutil.copyfile(ROOT / "build" / source.name, source)
    files = archives + [source]
    for suffix in ("linux-x86_64-sdk.tar.gz", "linux-aarch64-sdk.tar.gz",
                   "macos-aarch64.tar.gz", "windows-x64.zip"):
        sdk = directory / f"sweat-{VERSION}-{suffix}"
        shutil.copyfile(ROOT / "build" / sdk.name, sdk)
        files.append(sdk)
    make("release-manifest")
    assert combined.read_text() == "".join(
        f"{sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in files)
    make("sign-release")
    make("verify-release")
    files[-1].write_bytes(b"modified")
    make("verify-release", False)
    make("sign-release", False)
    print("Verified seven-archive signing and rejected a modified SDK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--with-sdk", action="store_true", help="also verify the seven-archive set after sdk-package")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-sign-") as tmp:
        rehearse(Path(tmp), args.with_sdk)
