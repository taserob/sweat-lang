# spack

In the 1.1 development SDK, macOS and Windows can build, inspect and
export Linux images using the offline builder. The target files still
need to work on Linux. `--runner bwrap` requires Linux and fails on
other hosts without starting the build.

Build Linux OCI images from Dockerfiles or package a compiled executable.
The Sweat binary runs as an ordinary user, without Docker or a daemon.
The default builder is offline and works with an empty `PATH`.

## Package a Sweat program

Run these commands from the repository root on Linux.

```sh
make spack
./build/sweat-stage2 build examples/hello --release --strip -o build/hello
build/spack pack build/hello -t hello:local -o build/hello.oci
build/spack inspect build/hello.oci
```

The image contains `/hello` with mode 0755 and executes it directly.
`inspect` verifies the selected manifest, config and all layers before printing
the runtime config as JSON. For a program with dynamic dependencies, include
the loader, libraries, certificates and other files it needs. The pack command
does no architecture or dependency detection.

To assemble an image from explicit files or a complete root filesystem, use
`--copy HOST:/DEST`. The `pack` keyword is optional when no binary is supplied.
Repeat `--entrypoint` and `--cmd` for separate arguments.

```sh
build/spack -t hello:local --copy build/hello:/app/hello \
  --workdir /app --entrypoint /app/hello --user 65532:65532 > build/hello.tar
```

Explicit host paths include dotfiles and preserve symbolic links. Choose
non-overlapping destinations. Direct packaging ignores Dockerfile ignore rules.

## Build a Dockerfile

The [example Dockerfile](examples/Dockerfile) uses two scratch stages, a
build argument, a generated file and a static Sweat executable. Its context
is the directory containing the compiled program.

```sh
build/spack build -f apps/spack/examples/Dockerfile --build-arg MESSAGE=Welcome \
  -t hello:example -o build/example.oci build
build/spack inspect build/example.oci
build/spack build -f apps/spack/examples/Dockerfile --target prepare \
  -o type=oci,dest=build/prepare.tar build
```

The default context is `.`. The default Dockerfile is `CONTEXT/Dockerfile`.
An explicit `-f` path is relative to the caller. Use `-f -` for stdin.
Stages build in order through the last stage or `--target NAME_OR_NUMBER`.

To check the result with another OCI implementation, build the complete
example as a tar archive and run it offline with rootless Podman. It prints
`Hello, world!` as the non-root user set by the Dockerfile.

```sh
build/spack build -f apps/spack/examples/Dockerfile -t hello:test -o build/example.tar build
podman load -i build/example.tar
podman run --rm --network=none --pull=never --read-only hello:test
```

### Supported instructions

* `FROM scratch`, an earlier stage, `--base NAME=LAYOUT`, a stored tag,
  or a previously pulled public image. Stage numbers start at zero.
* `ARG`, `ENV`, `WORKDIR`, `LABEL`, `USER`, `CMD`, `ENTRYPOINT`, `SHELL`,
  `VOLUME`, `EXPOSE` and `STOPSIGNAL`. JSON exec arguments stay literal.
  `--build-arg KEY=VALUE` sets a declared argument. Use `ARG` before
  `FROM` for base selection, then redeclare it to use it inside a stage.
* `COPY` accepts multiple sources, JSON arrays, `--from=NAME_OR_NUMBER`,
  octal `--chmod=0000..0777` and numeric `--chown=UID[:GID]`. Paths in
  the context or source stage start at its root. Relative destinations
  start at the current `WORKDIR`. Wildcards include `*`, `?`, classes
  such as `[ab]`, and `**` across directories. Later ignore rules win,
  including `!` exceptions. `FILE.dockerignore` takes precedence over
  `CONTEXT/.dockerignore`.
* Dockerfile builds exclude the selected recipe, its ignore file, the
  context's `.dockerignore`, and the output and store paths. Keep output
  and storage outside the context to avoid including new parent directories.
  Traversal through `..`, symlink parents, reserved `.wh.` names and special
  files is rejected. Hardlinked host files are stored independently.
  Extended attributes and setuid/setgid bits are omitted.

## RUN modes

The default `--runner=builtin` interprets a small set of operations on
in-memory image files. This works even with `FROM scratch`. It recognizes
`mkdir [-p]`, `touch`, `cp SOURCE DEST`, `chmod MODE|+x`, `rm [-rf]`,
`echo [-n]`, simple `printf`, `cat`, `pwd`, `true` and `false`. It accepts
shell and JSON forms, quotes, variables, `&&`, `>` and `>>`. Unsupported
commands and shell features fail. No program is launched in this mode.

Use `--runner=bwrap` to execute programs from the image, including its shell.
This requires `/usr/bin/bwrap`, working unprivileged user namespaces,
host procfs, and an executable `/tmp`. For fast rebuilds, use Bubblewrap
with `--overlay` support and a kernel that permits rootless OverlayFS.
Set `SPACK_OVERLAY=0` to materialize a private copy for every command
on other hosts or when a command recreates an opaque directory.
Each command gets isolated namespaces, a private `/proc` and `/dev`,
a fixed `localhost` hostname, build arguments and the image environment.
The standard runner maps a single ID and drops every capability.
Both runners require root as the stage user and disable
network access for RUN. `--network=none` is accepted. Isolation failures
stop the build. Host command execution is never a fallback.

For services that change file ownership or check a low port, use
`--runner=bwrap-mapped` as an unprivileged user. This mode uses
`/usr/bin/unshare --map-auto --map-root-user --mount`, subordinate
UID and GID allocations, and the system `newuidmap` and `newgidmap` helpers.
Inside the private namespaces the command receives only `CAP_CHOWN` and
`CAP_NET_BIND_SERVICE`. It stays offline. A seccomp filter blocks new
user namespaces. The builder preserves numeric owners when importing files,
replaying cached changes and writing the final OCI layer. For example, the
following runs the real Nginx configuration test using a preloaded base.

```sh
build/spack pull nginx:stable-alpine
printf 'FROM nginx:stable-alpine\nRUN nginx -t\n' | \
  build/spack build --runner=bwrap-mapped -f - -o build/nginx.oci .
```

```sh
build/spack pull alpine:3.22
build/spack build --runner=bwrap -f - -o build/site.oci . <<'DOCKERFILE'
FROM alpine:3.22 AS generate
ARG MESSAGE=welcome
RUN mkdir -p /site && echo "$MESSAGE" > /site/index.html
FROM scratch
COPY --from=generate /site/ /site/
DOCKERFILE
```

Use trusted images, Dockerfiles, contexts and private stores. Bubblewrap
uses a single mapped UID/GID and cannot reproduce arbitrary file ownership
inside the running stage. Resource quotas are left to the caller. Programs
that use clocks or randomness can produce different files across executions.

## Output, bases and caching

* `-o DIR` writes an OCI image layout. `-o FILE.tar`, `-o -` and
  `-o type=oci,dest=PATH` write an OCI archive. Add `,tar=false` to the
  latter form for a directory. File output uses host procfs and atomic
  rename. Diagnostics and RUN logs go to stderr. Errors exit with code 2.
* Without `-o`, `pack` streams tar to stdout and `build` prints its output
  directory on stderr. The directory is `$SPACK_STORE/images/TAG`, where
  a missing tag defaults to the image config digest. The store defaults
  to `$XDG_DATA_HOME/spack` or `$HOME/.local/share/spack`.
* Earlier stages and explicit base mappings take precedence over stored
  tags. For example, `--base runtime=build/hello.oci` resolves `FROM runtime`.
  Only `pull` and `build --pull` contact registries. Both resolve public
  references over HTTPS and reuse verified blobs. Use a SHA-256 digest
  reference to pin a manifest or index. Docker Hub shorthand and public
  GHCR bearer requests are supported, as are registries requiring no
  authentication. The client uses IPv4, TLS 1.3 and system roots or
  `SPACK_CA_FILE` containing a trusted PEM bundle.
* Base layers keep their original bytes. New files and deletions form one
  uncompressed layer with sorted paths and epoch timestamps. Repeated
  identical builds reuse byte-checked layout files. A reused directory
  may retain old unreferenced blobs. Distribute a fresh layout or tar
  archive to include only the current image.
* Bubblewrap caches successful RUN changes in `$SPACK_STORE/run` under a
  SHA-256 key covering architecture, command, runtime config, arguments,
  environment, parent layer digests and pending filesystem changes. Hits
  verify the cached layer digest before replay. `--no-cache` bypasses RUN
  cache reads and writes and rewrites generated blobs. Built-in
  instructions always execute. Use `--pull` separately to refresh registry
  references. There is no automatic cache eviction.

* The Bubblewrap runner reuses unpacked bases in `$SPACK_STORE/snapshots`.
  Keep this trusted, private directory outside the build context. Each import
  verifies the manifest and config. The first import verifies every layer
  and diff ID before publishing a snapshot. Reuse checks the source digest
  list and each file’s device, inode, size, change and modification times.
  The same checks protect previously verified base blobs in an output layout.
  New or changed blobs get a full digest check. A tar export always reads
  the complete image. `--no-cache` still reuses verified bases. To discard
  unpacked trees, remove the snapshots directory between builds.

## Scope and verification

Linux x86-64 and AArch64 hosts require `openat2` support. Select a single
`--platform linux/amd64` or `--platform linux/arm64`. The default is native.
Bubblewrap RUN requires native architecture. OCI and Docker schema 2 bases
can use plain, gzip or Zstandard layers. Hardlinks in bases must reference
an earlier regular file. There is no push, private registry login, emulation,
`ADD`, `ONBUILD`, build mount, heredoc or full Dockerfile frontend.

Images are buffered in memory. Allow extra space for decompressed data,
stage snapshots and archives. Budgets include 512 MiB for unpacked bases and
256 MiB each for COPY inputs, packed layers and final output, 100,000
records, 256 layers, 64 stages and 4,096 instructions. Each metadata
document is limited to 4 MiB, each Dockerfile and ignore file to 1 MiB.
Symlink preservation uses host procfs.

```sh
./build/sweat-stage2 test apps/spack
make test-spack
```

The Python integration harness independently checks tar entries, descriptor
digests, sizes, metadata, cache invalidation, base imports and failure paths.
It uses OpenSSL and local loopback for a temporary HTTPS registry. The
isolated runner test checks failure behavior on restricted hosts. To also
exercise Alpine's shell with a local layout, set `SPACK_TEST_ALPINE` to the
directory printed by `build/spack pull alpine:3.22`.

## Benchmark image builds

The [benchmark report](https://sweat.sh/benchmarks/spack/) includes raw
timings and the exact x86-64 Alpine manifest. To measure your own machine,
prepare a native Alpine layout and keep it local for the timed runs.

```sh
make spack
base=$(build/spack pull alpine:3.22)
make bench-spack SPACK_TEST_ALPINE="$base"
```

The [harness](../../tests/bench_spack.py) needs Bubblewrap and unprivileged
user namespaces. It runs seven cases in shuffled order, with two warmups
and 21 measured repetitions each. Every invocation starts a new process
and writes a new OCI tar. The timer excludes downloads, fixture creation
and validation. Results in `build/spack-benchmark.json` include every
sample, the median, nearest-rank p95, output sizes and SHA-256 digests.
To change the sample count, run
`python3 tests/bench_spack.py --alpine "$base" --runs 51`.

### Docker Buildx comparison

Run `python3 tests/bench_spack_docker.py --pull` with an OCI-capable
Buildx builder on Linux amd64. The first run fetches large public images.
The harness alternates execution order for six pairs per recipe and cache
mode. It checks digests, payloads and runtime settings outside the timer.
It writes `build/spack-docker.json` and returns a nonzero status for an
incomplete suite. Use `--case alpine` for one recipe. Nginx uses
`bwrap-mapped`. Its checks include the five temporary directory owners,
groups and modes in both images. The other recipes use `bwrap`.
