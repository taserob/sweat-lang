#!/usr/bin/env python3
"""Check isolated process RUN and failure behavior on restricted Linux hosts."""

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]

# A tiny static stage executable avoids depending on a host shell, libc or
# registry. Run it by both the exec form and a custom Dockerfile SHELL.
PROBE = r'''@forbid(unsafe)
module probe.main
use std.env (var_opt, args)
use std.fs (write_string, exists, remove_file)
use std.os (symlink, chmod)
use std.io (println)
use std.proc (exit)

fn main() io -> Unit {
  let argv = args()
  if argv.len() != 3usize { exit(11) }
  let marker = var_opt("MARKER") else { exit(12) }
  if exists(marker) || exists("/etc/passwd") { exit(13) }
  if let .some(_) = var_opt("HOST_ONLY") { exit(14) }
  let message = var_opt("MESSAGE") else { exit(15) }
  let name = argv[1usize]
  if name == "reject" { exit(29) }
  write_string(name, message + " " + argv[2usize]) else { exit(16) }
  chmod(name, 384u32) else { exit(17) }
  if name == "exec" {
    remove_file("old") else { exit(18) }
    symlink(marker, "/link") else { exit(19) }
  }
  println("probe in image")
}
'''


def changes(image, expected_layers):
    with tarfile.open(fileobj=io.BytesIO(image)) as archive:
        def data(descriptor):
            return archive.extractfile("blobs/" + descriptor["digest"].replace(":", "/")).read()

        index = json.load(archive.extractfile("index.json"))
        manifest = json.loads(data(index["manifests"][0]))
        assert len(manifest["layers"]) == expected_layers
        return tarfile.open(fileobj=io.BytesIO(data(manifest["layers"][-1])))


def check(binary, root):
    context = root / "context"
    context.mkdir()
    marker = root / "host-only"
    marker.write_text("untouched")
    env = {"PATH": "", "SPACK_STORE": str(root / "store"), "HOST_ONLY": "host"}

    def build(recipe, *flags, runner="bwrap"):
        (context / "Dockerfile").write_text(recipe + "\n")
        result = subprocess.run(
            [binary, "build", f"--runner={runner}", *flags, "."],
            cwd=context, env=env, capture_output=True, timeout=30,
        )
        assert marker.read_text() == "untouched"
        return result

    # Never fall back to the builtin runner, and never let a stage program
    # name become an option to the outer helper.
    for command in ('["true"]', '["--help"]'):
        result = build("FROM scratch\nRUN " + command, "-o", "-")
        assert result.returncode == 2 and b"bwrap" in result.stderr and not result.stdout, result
    for command in ("USER 1000\nRUN true", "RUN --network=host true"):
        result = build("FROM scratch\n" + command, "-o", "-")
        assert result.returncode == 2 and b"RUN" in result.stderr, result
    if not Path("/usr/bin/bwrap").is_file():
        print("spack rejected isolated RUN as expected (Bubblewrap unavailable)")
        return

    probe = root / "probe"
    (probe / "src").mkdir(parents=True)
    (probe / "src/main.swt").write_text(PROBE)
    (probe / "sweat.json").write_text(json.dumps({
        "name": "probe", "version": "0.1.0", "src": "src",
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }))
    subprocess.run([ROOT / "build/sweat-stage2", "build", probe, "--release", "--strip",
                    "-o", context / "probe"], check=True)
    (context / "alias").symlink_to("/bin/probe")
    (context / "old").write_text("old")
    base = root / "base"
    result = build("FROM scratch\nCOPY probe alias /bin/\nWORKDIR /work\nCOPY old old",
                   "-o", base)
    assert result.returncode == 0, result.stderr
    recipe = f"""FROM local
ARG MESSAGE
ENV MARKER={marker}
RUN --network=none ["alias", "exec", "$MESSAGE"]
SHELL ["/bin/probe", "shell"]
RUN raw command"""
    flags = ("--base", f"local={base}", "--build-arg", "MESSAGE=from arg", "-o", "-")
    result = build(recipe, *flags)
    if result.returncode and b"bwrap:" in result.stderr and any(
        msg in result.stderr.lower() for msg in (
            b"namespace", b"operation not permitted", b"permission denied",
            b"no permissions", b"not allowed", b"unknown option",
        )
    ):
        assert b"bwrap RUN failed" in result.stderr and not result.stdout, result
        print("spack rejected isolated RUN on restricted host:", result.stderr.decode().strip())
        return
    assert result.returncode == 0 and result.stderr.count(b"probe in image") == 2, result.stderr
    with changes(result.stdout, 2) as delta:
        assert set(delta.getnames()) == {"work/exec", "work/shell", "work/.wh.old", "link"}
        assert delta.extractfile("work/exec").read() == b"from arg $MESSAGE"
        assert delta.extractfile("work/shell").read() == b"from arg raw command"
        assert delta.getmember("work/shell").mode == 0o600
        assert delta.getmember("link").issym() and delta.getmember("link").linkname == str(marker)
    # A cached replay, a second real overlay mount and a full materialization
    # all have to produce the same whiteout and preserve the inherited mode.
    snapshots = list((root / "store/snapshots").glob("*/index"))
    assert len(snapshots) == 1
    env["SPACK_OVERLAY"] = "0"
    full = build(recipe, *flags, "--no-cache")
    assert full.returncode == 0 and full.stdout == result.stdout, full.stderr
    del env["SPACK_OVERLAY"]
    warm = build(recipe, *flags)
    assert warm.stdout == result.stdout and warm.stderr.count(b"cached RUN") == 2, warm.stderr
    assert b"probe in image" not in warm.stderr
    cold = build(recipe, *flags, "--no-cache")
    assert cold.stdout == result.stdout and cold.stderr.count(b"probe in image") == 2, cold.stderr
    changed = build(recipe, *flags, "--build-arg", "MESSAGE=changed")
    assert changed.returncode == 0 and changed.stderr.count(b"probe in image") == 2
    with changes(changed.stdout, 2) as delta:
        assert delta.extractfile("work/exec").read() == b"changed $MESSAGE"
    # A different command invalidates only the second result. Context
    # changes before both RUN steps must invalidate both cache entries.
    altered = build(recipe.replace("raw command", "other command"), *flags)
    assert altered.returncode == 0 and altered.stderr.count(b"cached RUN") == 1
    assert altered.stderr.count(b"probe in image") == 1
    copied = recipe.replace("ARG MESSAGE", "ARG MESSAGE\nCOPY old /extra")
    for text in ("first", "second"):
        (context / "old").write_text(text)
        result_copy = build(copied, *flags)
        assert result_copy.returncode == 0 and result_copy.stderr.count(b"probe in image") == 2
    (context / "old").write_text("old")
    # Re-execute after cache corruption and repair the damaged contents.
    for blob in (root / "store" / "run").glob("sha256:*"):
        blob.write_bytes(b"corrupt")
    repaired = build(recipe, *flags)
    assert repaired.stdout == result.stdout and repaired.stderr.count(b"probe in image") == 2
    assert build(recipe, *flags).stderr.count(b"cached RUN") == 2
    result = build(recipe + '\nRUN ["/bin/probe", "reject", "ignored"]', *flags)
    assert result.returncode == 2 and b"exit 29" in result.stderr and not result.stdout, result
    # COPY must still see lower-layer types and inherited directory contents.
    rejected = build("FROM local\nCOPY old /bin/alias/file", *flags)
    assert rejected.returncode == 2 and b"not a directory" in rejected.stderr
    copied = build("FROM local AS first\nFROM scratch\nCOPY --from=first /work/ /dst/", *flags)
    assert copied.returncode == 0, copied.stderr
    with changes(copied.stdout, 1) as layer:
        assert layer.extractfile("dst/old").read() == b"old"
    output = root / "export"
    exported = build("FROM local", *flags[:-2], "-o", output)
    assert exported.returncode == 0, exported.stderr
    layer = max((base / "blobs/sha256").iterdir(), key=lambda f: f.stat().st_size)
    dest = output / "blobs/sha256" / layer.name
    expected = layer.read_bytes()
    for blob in (dest, layer):
        stamp = blob.stat()
        blob.write_bytes(b"!" + expected[1:])
        os.utime(blob, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        checked = build("FROM local", *flags[:-2], "-o", output)
        if blob == dest:
            assert checked.returncode == 0 and dest.read_bytes() == expected, checked.stderr
        else:
            assert checked.returncode == 2 and b"digest mismatch" in checked.stderr
    layer.write_bytes(expected)
    assert build("FROM local", *flags[:-2], "-o", output).returncode == 0
    print("spack Bubblewrap RUN checks passed")

    # Optional live shell smoke test. The fixture is a local image layout,
    # so the test itself never contacts a registry.
    if layout := os.getenv("SPACK_TEST_ALPINE"):
        result = build("""FROM alpine AS build
ARG MESSAGE
WORKDIR /work
COPY old .
RUN mkdir -p /out && echo "$MESSAGE" > /out/result
RUN --network=none ["/bin/sh", "-c", "cat old >> /out/result"]
FROM scratch
COPY --from=build /out/ /site/""",
                       "--base", f"alpine={Path(layout).resolve()}", "--build-arg",
                       "MESSAGE=welcome", "-o", "-")
        assert result.returncode == 0, result.stderr
        with changes(result.stdout, 1) as layer:
            assert set(layer.getnames()) == {"site", "site/result"}
            assert layer.extractfile("site/result").read() == b"welcome\nold"
        alpine = ("--base", f"alpine={Path(layout).resolve()}", "-o", "-")
        recipe = "FROM alpine\nRUN rm /etc/issue && touch /etc/empty"
        cold = build(recipe, *alpine, "--no-cache")
        assert cold.returncode == 0, cold.stderr
        with changes(cold.stdout, 2) as delta:
            assert set(delta.getnames()) == {"etc/.wh.issue", "etc/empty"}
        assert build(recipe, *alpine).stdout == cold.stdout
        assert build(recipe, *alpine).stdout == cold.stdout
        # An opaque directory hides all the lower children. Reject the
        # change if it cannot be represented by the sparse importer.
        opaque = build("FROM alpine\nRUN rm -rf /etc && mkdir /etc", *alpine)
        assert opaque.returncode == 2 and b"opaque" in opaque.stderr, opaque.stderr
        print("spack Alpine multi-stage RUN checks passed")

        # Exercise subordinate ownership only when this account is configured
        # for it. No container daemon or registry access is required.
        if Path("/usr/bin/unshare").exists() and os.getuid() != 0 and not subprocess.run(
                ["/usr/bin/unshare", "--map-auto", "--map-root-user", "--mount", "/usr/bin/true"],
                capture_output=True, timeout=10).returncode:
            mapped = "bwrap-mapped"
            real = """FROM alpine
RUN mkdir -m 700 /private && chown 101:102 /private
RUN test "$(stat -c %u:%g /private)" = "101:102" && echo ok >/result"""
            fresh = build(real, *alpine, runner=mapped)
            assert fresh.returncode == 0, fresh.stderr
            with changes(fresh.stdout, 2) as delta:
                folder = delta.getmember("private")
                assert (folder.uid, folder.gid, folder.mode) == (101, 102, 0o700)
                assert delta.extractfile("result").read() == b"ok\n"
            hit = build(real, *alpine, runner=mapped)
            assert hit.stdout == fresh.stdout and hit.stderr.count(b"cached RUN") == 2
            assert build(real, *alpine, "--no-cache", runner=mapped).stdout == fresh.stdout
            unmapped = build(real, *alpine)
            assert unmapped.returncode == 2 and b"cached RUN" not in unmapped.stderr
            print("spack mapped ownership, replay and isolation checks passed")


if __name__ == "__main__":
    binary_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build/spack"
    with tempfile.TemporaryDirectory() as directory:
        check(binary_path.resolve(), Path(directory))
