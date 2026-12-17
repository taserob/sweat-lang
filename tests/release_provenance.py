"""Exercise the tagged CI gate against a timestamped Sigstore bundle.

The fixture signs the five UTF-8 strings `fixture:<asset name>\n` and their
SHA256SUMS file with an independent test CA and RFC 3161 timestamp authority.
Only the signed bundle and public certificates are checked in. The fixture's
synthetic identity and custom trust root are used exclusively by this test.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def verify_release_fixture(workflow, repo_root, scratch):
    fixture = Path(repo_root) / "tests" / "fixtures" / "release"
    scratch = Path(scratch)
    dist = scratch / "dist"
    dist.mkdir()
    shim_dir = scratch / "bin"
    shim_dir.mkdir()
    gh = shutil.which("gh")
    if not gh or not shutil.which("jq"):
        raise RuntimeError("release verification requires GitHub CLI and jq")

    # Run the actual workflow commands. Only the bundle, trust material and
    # issuer come from the fixture. gh still verifies signatures and identity.
    shim = shim_dir / "gh"
    shim.write_text(
        '#!/bin/sh\nexec "$FIXTURE_GH" "$@" --bundle "$FIXTURE_BUNDLE" '
        '--custom-trusted-root "$FIXTURE_ROOT" --cert-oidc-issuer https://issuer.example.invalid\n'
    )
    shim.chmod(0o700)
    assets = workflow["env"]["RELEASE_ASSETS"].split()
    jobs = workflow["jobs"]
    attestation = jobs["attest-release"]
    assert set(attestation["needs"]) == {"smoke-linux", "smoke-macos-arm64", "smoke-windows-x64"}
    linux = jobs["smoke-linux"]
    assert linux["needs"] == "bootstrap-test-release"
    assert {entry["host"]: entry["runner"] for entry in linux["strategy"]["matrix"]["include"]} == {
        "linux-x86_64": "ubuntu-24.04",
        "linux-aarch64": "ubuntu-24.04-arm",
    }
    assert "refs/tags/v" in attestation["if"] and "'push'" in attestation["if"]
    steps = {step["name"]: step for step in attestation["steps"]}
    verify = steps["Verify release checksums"]
    assert verify["env"]["TESTED_MACHO_SHA256"] == "${{ needs.smoke-macos-arm64.outputs.macho_sha256 }}"
    assert verify["env"]["TESTED_PE_SHA256"] == "${{ needs.smoke-windows-x64.outputs.pe_sha256 }}"
    assert steps["Sign provenance for each release file"]["with"]["subject-checksums"] == "${{ runner.temp }}/release-subjects.sha256"
    policy = steps["Verify published provenance for all release files"]["run"]

    for asset in assets:
        (dist / asset).write_bytes(f"fixture:{asset}\n".encode())

    def checksum(name):
        return hashlib.sha256((dist / name).read_bytes()).hexdigest()

    def manifest():
        return "".join(f"{checksum(name)}  {name}\n" for name in assets)

    sums = dist / "SHA256SUMS"
    sums.write_text(manifest())
    env = {
        **os.environ,
        "PATH": str(shim_dir) + os.pathsep + os.environ["PATH"],
        "RUNNER_TEMP": str(scratch),
        "RELEASE_ASSETS": " ".join(assets),
        "TESTED_MACHO_SHA256": checksum("hello-macos-arm64"),
        "TESTED_PE_SHA256": checksum("hello-win64.exe"),
        "GITHUB_REPOSITORY": "offline-fixture/release-demo",
        "GITHUB_REF": "refs/tags/v-fixture",
        "GITHUB_SHA": "0123456789abcdef0123456789abcdef01234567",
        "GH_HOST": "github.com",
        "GH_TOKEN": "offline-fixture-only",
        "GH_CONFIG_DIR": str(scratch / "gh-config"),
        "GH_NO_UPDATE_NOTIFIER": "1",
        "HTTPS_PROXY": "http://127.0.0.1:1",
        "HTTP_PROXY": "http://127.0.0.1:1",
        "NO_PROXY": "",
        "FIXTURE_GH": gh,
        "FIXTURE_BUNDLE": str(fixture / "fixture.sigstore.json"),
        "FIXTURE_ROOT": str(fixture / "trusted-root.jsonl"),
    }

    def run(script, *, accept=True, **overrides):
        result = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", script], cwd=dist,
            env={**env, **overrides}, capture_output=True, text=True, timeout=30,
        )
        if (result.returncode == 0) != accept:
            raise AssertionError(f"expected acceptance={accept}, rc={result.returncode}: {result.stderr}")

    run(verify["run"])
    run(policy)
    run(policy, accept=False, GITHUB_REF="refs/tags/v-other")
    run(policy, accept=False, GITHUB_SHA="f" * 40)
    run(policy, accept=False, GITHUB_REPOSITORY="offline-fixture/other-repo")

    bundle = json.loads(Path(env["FIXTURE_BUNDLE"]).read_text())
    dsse_signature = bundle["dsseEnvelope"]["signatures"][0]
    signature = bytearray(base64.b64decode(dsse_signature["sig"]))
    signature[-1] ^= 1
    dsse_signature["sig"] = base64.b64encode(signature).decode("ascii")
    altered = scratch / "altered.sigstore.json"
    altered.write_text(json.dumps(bundle))
    run(policy, accept=False, FIXTURE_BUNDLE=str(altered))
    run(verify["run"], accept=False, TESTED_PE_SHA256="0" * 64)
    run(verify["run"], accept=False, TESTED_MACHO_SHA256="0" * 64)

    complete = sums.read_text()
    sums.write_text(complete.split("\n", 1)[1])
    run(verify["run"], accept=False)
    sums.write_text(complete)
    extra = dist / "unexpected"
    extra.write_text("extra")
    run(verify["run"], accept=False)
    extra.unlink()

    # Both files have a valid signature in the same multi-subject statement.
    # After renaming bytes the signature still covers the digest, but the
    # declared name/digest pair no longer matches the local release slot.
    compiler = dist / "sweat-linux-x86_64"
    compiler.write_bytes((dist / "sweat_printers.py").read_bytes())
    sums.write_text(manifest())
    run(verify["run"])
    run('gh attestation verify sweat-linux-x86_64 --repo "$GITHUB_REPOSITORY" --format json')
    run(policy, accept=False)
    compiler.write_bytes(b"changed fixture bytes")
    sums.write_text(manifest())
    run(verify["run"])
    run(policy, accept=False)
