#!/usr/bin/env python3
"""Exercise spack end to end, then run the focused OCI and builder suites."""

import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

from test_spack_context import entries


def config(raw):
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        def read(ref):
            name = "blobs/" + ref["digest"].replace(":", "/")
            return json.load(archive.extractfile(name))

        index = json.load(archive.extractfile("index.json"))
        manifest = read(index["manifests"][0])
        return read(manifest["config"])["config"]


def check(binary, root):
    store = root / "state"
    project = root / "project"
    project.mkdir()

    def call(*args, recipe=None, fail=False):
        cmd = [binary, *args]
        if recipe is not None:
            cmd.extend(("-f", "-"))
        proc = subprocess.run(cmd, cwd=project, capture_output=True, timeout=20,
                              input=recipe.encode() if recipe is not None else b"",
                              env={"PATH": "", "SPACK_STORE": str(store)})
        if fail:
            assert proc.returncode == 2 and proc.stderr and not proc.stdout, (
                cmd, recipe, proc.returncode, proc.stderr
            )
            return proc.stderr
        assert proc.returncode == 0, (cmd, recipe, proc.returncode, proc.stderr)
        return proc.stdout

    assert b"spack build" in call("--help")
    assert call("--version").startswith(b"spack ")
    (project / "data").write_bytes(b"original")
    recipe = r"""
# Comments and blank lines are accepted.
ARG SOURCE=scratch
FROM --platform=$TARGETPLATFORM ${SOURCE} AS original
ARG GREETING=Hello
ENV SITE=/opt/site \
    NAME="$GREETING world"
WORKDIR $SITE
RUN echo "$NAME" > message
COPY data file
LABEL test="multi stage" version="${VERSION:-v1}"
ENTRYPOINT ["/bin/cat"]
CMD ["message"]

FROM original AS changed
ENV NAME=changed
RUN echo "$NAME" > message
ENTRYPOINT ["/bin/true"]

FROM original AS final
COPY --from=1 /opt/site/message copy
ENV NAME=now WAS="$NAME"
VOLUME ["/var/data", "/tmp/with spaces"]
EXPOSE 8080 53/udp
USER 123:456
STOPSIGNAL SIGQUIT
"""
    flags = ("build", "-o", "-", "--build-arg=GREETING=Good morning")
    image = call(*flags, recipe=recipe)
    assert call(*flags, "--no-cache", recipe=recipe) == image
    tree = entries(image)
    assert tree["opt/site/message"][1] == b"Good morning world\n"
    assert tree["opt/site/copy"][1] == b"changed\n"
    assert tree["opt/site/file"][1] == b"original"
    assert config(image) == {
        "Env": ["SITE=/opt/site", "NAME=now", "WAS=Good morning world"],
        "WorkingDir": "/opt/site",
        "Labels": {"test": "multi stage", "version": "v1"},
        "Entrypoint": ["/bin/cat"], "Cmd": ["message"],
        "Volumes": {"/var/data": {}, "/tmp/with spaces": {}},
        "ExposedPorts": {"8080/tcp": {}, "53/udp": {}},
        "User": "123:456", "StopSignal": "SIGQUIT",
    }

    changed = call(*flags, "--target", "changed", recipe=recipe + "RUN false\n")
    assert config(changed)["Cmd"] == []
    assert config(changed)["Entrypoint"] == ["/bin/true"]
    assert set(entries(changed)) == {"opt", "opt/site", "opt/site/message", "opt/site/file"}
    before = call(*flags, "--target=0", recipe=recipe)
    assert entries(before)["opt/site/message"][1] == b"Good morning world\n"
    call("build", "-t", "project/base:v1", recipe=recipe)
    layout = store / "images/project/base:v1"
    assert json.loads(call("inspect", layout))["User"] == "123:456"
    child = call(*flags, recipe="FROM project/base:v1\nCMD echo hello\n")
    assert config(child)["Cmd"] == ["/bin/sh", "-c", "echo hello"]
    custom = call(*flags, recipe='FROM scratch\nSHELL ["/busybox","sh","-c"]\nENTRYPOINT echo $NAME\n')
    assert config(custom)["Entrypoint"] == ["/busybox", "sh", "-c", "echo $NAME"]

    # Package an actual single-file Sweat executable with a tiny runtime config.
    direct = call("pack", binary, "--copy", "data:/etc/file", "--workdir", "/work",
                  "--env", "A=1", "--label", "description=two words", "--cmd=--version",
                  "--volume", "/cache", "--user", "65532", "--expose", "9090")
    files = entries(direct)
    assert files[binary.name][1] == binary.read_bytes()
    assert files[binary.name][0].mode == 0o755
    assert files["etc/file"][1] == b"original"
    assert config(direct) == {
        "Entrypoint": ["/" + binary.name], "Cmd": ["--version"],
        "WorkingDir": "/work", "Env": ["A=1"],
        "Labels": {"description": "two words"}, "Volumes": {"/cache": {}},
        "ExposedPorts": {"9090/tcp": {}}, "User": "65532",
    }
    call("build", "--target", "missing", "-o", "-", recipe=recipe, fail=True)
    call("build", "--platform", "windows/amd64", fail=True)
    call("build", "--network=host", fail=True)
    call("pack", "--copy", "data:/etc/file", "--copy", "data:/etc/file", fail=True)
    call("inspect", root, fail=True)
    for invalid in (
        "", "CMD missing", "FROM", "FROM scratch AS 1", "FROM scratch AS same\nFROM same AS same",
        "FROM scratch\nARG 1invalid", "FROM scratch\nADD . /app", "FROM scratch\nCOPY --from=0 / /",
        "FROM scratch\nENV X='no end", "FROM scratch\nWORKDIR ${BAD",
        "FROM scratch\nLABEL x=\\", "FROM scratch\nCMD [1]",
        "FROM scratch\nENTRYPOINT [\"\\u0000\"]", "FROM scratch\nSHELL []",
        "FROM scratch\nEXPOSE 65536", "FROM scratch\nVOLUME relative",
    ):
        call(*flags, fail=True, recipe=invalid)
    err = call(*flags, fail=True, recipe="FROM scratch\n# heading\nFOO bar")
    assert b"Dockerfile:3: FOO" in err, err


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path, nargs="?", default=Path("build/spack"))
    args = parser.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory() as work:
        check(binary, Path(work))
    print("spack CLI, Dockerfile and metadata checks passed", flush=True)
    for suite in ("context", "run", "base", "oci", "isolate", "registry"):
        test = Path(__file__).with_name(f"test_spack_{suite}.py")
        subprocess.run([sys.executable, test, binary], check=True)


if __name__ == "__main__":
    main()
