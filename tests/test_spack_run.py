"""Exercise the in-memory RUN interpreter with no host commands on PATH."""

import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile


def contents(image):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(image)) as archive:
        def read(descriptor):
            path = "blobs/" + descriptor["digest"].replace(":", "/")
            return archive.extractfile(path).read()

        index = json.load(archive.extractfile("index.json"))
        manifest = json.loads(read(index["manifests"][0]))
        for descriptor in manifest["layers"]:
            with tarfile.open(fileobj=io.BytesIO(read(descriptor))) as layer:
                for entry in layer:
                    name = entry.name.removeprefix("./")
                    if entry.isfile():
                        files[name] = layer.extractfile(entry).read(), entry.mode
    return files


def check(binary, root):
    context = root / "context"
    context.mkdir()
    marker = root / "host only"
    marker.write_bytes(b"untouched")
    payload = bytes(range(256)) * 12
    (context / "data").write_bytes(payload)
    (context / "link").symlink_to(marker)

    def build(recipe, fail=False, greeting="good morning"):
        (context / "Dockerfile").write_text("FROM scratch\n" + recipe + "\n")
        result = subprocess.run(
            [binary, "build", "--output", "type=oci,dest=-",
             "--build-arg", f"GREETING={greeting}", "."],
            cwd=context, env={"HOME": str(root), "PATH": ""}, capture_output=True,
            timeout=15,
        )
        assert marker.read_bytes() == b"untouched"
        if fail:
            assert result.returncode == 2 and result.stderr and not result.stdout, (
                recipe, result.returncode, result.stderr
            )
        else:
            assert result.returncode == 0, (recipe, result.stderr)
        return result

    recipe = r"""
ARG GREETING
ENV NAME="Δ"
WORKDIR /app
COPY data data
RUN --network=none mkdir -p out/empty tmp && touch tmp/old tmp/new
RUN echo "$GREETING ${NAME}" > 'hello world' && echo -n '$NAME' >> 'hello world'
RUN printf ' %s%%\n' "50" >> 'hello world' && cp 'hello world' out/
RUN ["chmod", "+x", "out/hello world"]
RUN ["touch", "out/$NAME"]
RUN ["/bin/sh", "-c", "pwd > out/where"]
RUN chmod 0600 data && cat data data > out/binary && cat 'hello world'
RUN rm -rf tmp && rm 'hello world' && rm -f missing && true
"""
    result = build(recipe)
    greeting = "good morning Δ\n$NAME 50%\n".encode()
    assert greeting in result.stderr
    assert contents(result.stdout) == {
        "app/data": (payload, 0o600),
        "app/out/hello world": (greeting, 0o755),
        "app/out/$NAME": (b"", 0o644),
        "app/out/where": (b"/app\n", 0o644),
        "app/out/binary": (payload * 2, 0o644),
    }
    assert result.stdout == build(recipe).stdout
    text = '" && false && echo $(pwd)'
    reply = build('ARG GREETING\nRUN echo -n "$GREETING">/text', greeting=text)
    assert contents(reply.stdout)["text"][0] == text.encode()

    # Absolute paths are rooted in the image. A file outside the context is
    # neither readable by cat nor writable through a redirect.
    build(f'RUN cat "{marker}"', fail=True)
    output = build(f'RUN mkdir -p "{root}" && echo image > "{marker}"')
    assert contents(output.stdout)[str(marker).lstrip("/")][0] == b"image\n"

    for bad in (
        "RUN false && touch /unreachable",
        "RUN /bin/true",
        "RUN echo hello | cat",
        "RUN echo hello ; true",
        "RUN echo hello || true",
        "RUN echo $(pwd)",
        "RUN echo `pwd`",
        'RUN echo "unclosed quote',
        "RUN echo hi > /one > /two",
        "RUN echo hi 2>/two",
        "RUN echo >",
        "RUN echo hello &&",
        "RUN echo hi > /missing/path",
        "RUN echo hi > ../escape",
        "RUN touch .wh.bad",
        "RUN touch file && mkdir -p file/child",
        "RUN rm -rf /",
        "RUN rm missing",
        "RUN chmod 7777 /x",
        "RUN cat /etc/passwd",
        "COPY link /link\nRUN cat /link",
        "COPY link /link\nRUN echo forbidden > /link",
        "RUN --network=host true",
        "RUN --mount=type=cache true",
        'RUN ["sh", "-c", "unsupported-command"]',
        'RUN ["touch", 1]',
        "RUN []",
        'RUN ["sh", "-c", "echo ok\\nfalse"]',
        "RUN " + " && ".join(["true"] * 257),
        'SHELL ["/bin/bash", "-c"]\nRUN true',
        "USER 1000\nRUN true",
    ):
        build(bad, fail=True)


if __name__ == "__main__":
    exe = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("build/spack")
    with tempfile.TemporaryDirectory() as directory:
        check(exe.resolve(), Path(directory))
    print("spack in-memory RUN checks passed")
