"""Exercise spack COPY against a local context and a previous build stage."""

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile


def entries(blob):
    """Read an OCI archive without extracting any paths on the host."""
    result = {}
    with tarfile.open(fileobj=io.BytesIO(blob)) as image:
        def data(desc):
            name = "blobs/" + desc["digest"].replace(":", "/")
            return image.extractfile(name).read()

        index = json.load(image.extractfile("index.json"))
        manifest = json.loads(data(index["manifests"][0]))
        for descriptor in manifest["layers"]:
            with tarfile.open(fileobj=io.BytesIO(data(descriptor))) as layer:
                for item in layer:
                    value = layer.extractfile(item).read() if item.isfile() else None
                    result[item.name] = item, value
    return result


def checks(binary, root):
    context = root / "context"
    src = context / "src"
    (src / "private").mkdir(parents=True)
    (src / "empty").mkdir()
    (src / "one.txt").write_text("one")
    (src / "two.txt").write_text("two")
    (src / "two.txt").chmod(0o711)
    (src / "name with spaces").write_bytes(bytes(range(256)))
    (src / "α.txt").write_text("alpha")
    (src / ".hidden").touch()
    (src / "private/key").write_text("excluded")
    (src / "private/public.txt").write_text("included")
    (src / "temp.log").touch()
    (context / "temp.log").touch()
    (context / "link").symlink_to("src/one.txt")
    (root / "outside").write_text("never copy this")
    (context / "up").symlink_to("..")
    os.mkfifo(context / "pipe")
    ignore = context / ".dockerignore"
    ignore.write_text("# Ignore logs anywhere\n**/*.log\nsrc/private/\n"
                      "!src/private/public.txt\npipe\n")
    recipe = context / "Dockerfile"

    def run(*args, stdin=b"", fail=False):
        result = subprocess.run(
            [binary, *args], cwd=root, env={"PATH": "", "SPACK_STORE": str(root / "store")},
            input=stdin, capture_output=True, timeout=10,
        )
        if fail:
            assert result.returncode > 0 and result.stderr and not result.stdout, (
                args, result.returncode, result.stderr
            )
        else:
            assert result.returncode == 0, (args, result.returncode, result.stderr)
        return result.stdout

    def build(instructions, fail=False):
        recipe.write_text("FROM scratch\n" + instructions + "\n")
        return run("build", "-o", "-", "context", fail=fail)

    blob = build("COPY . /app/")
    tree = entries(blob)
    assert set(tree) == {
        "app", "app/link", "app/up", "app/src", "app/src/empty", "app/src/private",
        "app/src/one.txt", "app/src/two.txt", "app/src/name with spaces",
        "app/src/α.txt", "app/src/.hidden", "app/src/private/public.txt",
    }, tree.keys()
    assert tree["app/link"][0].issym() and tree["app/link"][0].linkname == "src/one.txt"
    assert tree["app/up"][0].issym() and tree["app/up"][0].linkname == ".."
    assert tree["app/src/two.txt"][0].mode == 0o711
    assert tree["app/src/empty"][0].isdir()
    assert tree["app/src/name with spaces"][1] == bytes(range(256))
    assert tree["app/src/private/public.txt"][1] == b"included"
    (src / "private/key").write_text("changed but still excluded")
    os.utime(src / "one.txt", (9, 33))
    assert build("COPY . /app/") == blob

    # Rebuilding with the output inside the context must not include the old archive.
    for _ in range(2):
        run("build", "-o", "context/image.tar", "context")
        assert (context / "image.tar").read_bytes() == blob
    (context / "image.tar").unlink()

    restored = entries(build("COPY src/private /public"))
    assert set(restored) == {"public", "public/public.txt"}
    assert restored["public/public.txt"][1] == b"included"

    selection = entries(build(
        "WORKDIR /work\n"
        "COPY --chmod=0500 --chown=17:23 src/[ot]??.txt out/\n"
        'COPY ["src/name with spaces", "./payload"]\n'
        "COPY src/**/public.txt ./public\n"
        "FROM scratch\n"
        "COPY --from=0 /work/out/*.txt /final/\n"
        "COPY --from=0 /work/payload /work/public /files/\n"
        "COPY --from=0 /work/out /tree"
    ))
    info, value = selection["final/one.txt"]
    assert (info.mode, info.uid, info.gid, value) == (0o500, 17, 23, b"one")
    assert selection["final/two.txt"][1] == b"two"
    assert selection["files/payload"][1] == bytes(range(256))
    assert selection["files/public"][1] == b"included"
    assert selection["tree/two.txt"][1] == b"two"

    # File-specific rules take precedence over the context's root .dockerignore.
    special = context / "Other"
    special.write_text("FROM scratch\nCOPY . /\n")
    special_ignore = context / "Other.dockerignore"
    special_ignore.write_text("*\n!temp.log\n!Other\n!Other.dockerignore\n")
    custom = run("build", "-f", "context/Other", "-o", "-", "context")
    assert set(entries(custom)) == {"temp.log"}
    special_ignore.unlink()
    special.unlink()
    inline = run("build", "-f", "-", "-o", "-", "context",
                 stdin=b"FROM scratch\nCOPY /src/one.txt /one\n")
    assert entries(inline)["one"][1] == b"one"

    for instruction in (
        "COPY ../outside /bad", "COPY /../outside /bad", "COPY up/outside /bad",
        "COPY src/one.txt /../../bad", "COPY src/one.txt /.wh.bad",
        "COPY src/* /file", "COPY missing* /", "COPY Dockerfile /bad",
        "COPY .dockerignore /bad", "COPY src/private/key /bad",
        "COPY --chmod=888 src/one.txt /bad", "COPY --chown=4294967295 src/one.txt /bad",
        "COPY --chown=1:2:3 src/one.txt /bad", "COPY link /link\nCOPY src/one.txt /link/file",
    ):
        build(instruction, fail=True)
    ignore.write_text("")
    build("COPY pipe /fifo", fail=True)
    (context / "pipe").unlink()
    ignore.unlink()
    ignore.symlink_to("../outside")
    build("COPY . /", fail=True)
    ignore.unlink()
    (src / ".wh.invalid").touch()
    build("COPY src/ /", fail=True)
    (src / ".wh.invalid").unlink()

    direct = entries(run("pack", "--copy", str(context) + ":/"))
    assert direct["src/private/key"][1] == b"changed but still excluded"
    assert direct["src/temp.log"][1] == b""
    assert direct["up"][0].issym() and direct["up"][0].linkname == ".."
    assert (root / "outside").read_text() == "never copy this"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        checks(Path(sys.argv[1] if len(sys.argv) > 1 else "build/spack").resolve(), Path(directory))
    print("spack context checks passed")
