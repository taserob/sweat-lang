# Preparing a release

The sole maintainer, [@taserob](https://github.com/taserob), reviews the
results and decides whether to distribute a preview. These steps run
locally. No command below tags, uploads or changes repository visibility.

Development stays in the private repository. Publish one reviewed source
snapshot per release to [sweat-lang](https://github.com/taserob/sweat-lang).
Use a separate Git repository for the snapshots. Start with a root commit
and base later snapshots on the preceding public release. Never merge a
development branch into the public repository or mirror its tags.

Alpha 1.0 (`v1.0.0`) is the versioning baseline. The 1.1 compiler reports
`1.1.2` and the planned tag is `v1.1.2`. The numeric version identifies the exact release.
The Alpha label indicates that language and library compatibility may change.
For each subsequent release, increment the version and publish a new tag,
manifest and signature. Keep previously signed archives intact.

## Between releases

Minor releases ship on Thursdays. Keep changes on development branches and
collect them under **Unreleased** in [the changelog](../CHANGELOG.md) until the
Thursday release window. Keep the published version, signed archives and live
documentation in place during development. Record the commit when comparing
local builds that report the same version.

For language changes, check the spec and grammar, regenerate the agent
dictionary, run the compiler and affected package tests, then compare
uncached build times and stripped output sizes with the previous release.
Record which targets actually ran. Review compatibility and open issues
together before choosing a version and freezing a release candidate.

## Release candidate checklist

1. Review the version, changelog, tracked files, binary assets, license
   notices and private reporting contact. Export the reviewed tree with
   `git archive --format=tar 'HEAD^{tree}'` into an empty staging directory.
   Respect the `export-ignore` rules. Inspect every addition and deletion
   before committing the snapshot. Check that it contains no private notes,
   build outputs, local paths, Git history or signing material.
2. From a fresh x86-64 Linux checkout, run `make bootstrap` and compare
   stage 2 and stage 3. Record the source revision and compiler digest.
3. Build the VS Code extension before running the full suite. Use
   `(cd editors/vscode && npm ci --ignore-scripts --no-audit && npm run compile)`.
   Run `make test` and record failures and skips. The full test harness uses
   Python, Node, native tools, QEMU, local sockets and optional services.
   Run the targeted checks below when reviewing concurrency changes.
4. Run [`make check-security`](SECURITY_TESTING.md) with Valgrind and
   record the duration and result of `make check-soak SOAK_SECONDS=7200`.
   Run `make check-release` with
   GNU tar, gzip, Python 3.10+, GNU readelf, QEMU user mode and OpenSSH.
   The release check builds Linux x86-64 and ARM64 archives. It checks
   CLI, LSP, MCP and debug versions, type-checks each bundled package,
   exercises the installer, and rebuilds each compiler with itself.
   The signature rehearsal uses temporary copies and disposable keys.
   For one host, use `make check-preview` or
   `make check-preview PREVIEW_ARCH=aarch64`.
5. In `build/`, run `sha256sum -c sweat-1.1.2-linux.sha256`.
   The unsigned manifest covers both tarballs. Compare each archive's
   `SOURCE.sha256` against the corresponding checkout with
   `sha256sum -c /path/to/SOURCE.sha256` from the repository root. It
   records the Makefile, compiler manifest, compiler sources and installer.
6. Record target coverage. Linux ARM64 under QEMU is emulated. Cross-building
   macOS and Windows examples does not establish native runtime support.

```sh
python3 tests/test_concurrency.py --compiler build/sweat-stage2 --repeat 10 --instrumented --aarch64
python3 tests/test_nested_pool.py --compiler build/sweat-stage2 --instrumented --aarch64
python3 tests/test_service.py --compiler build/sweat-stage2 --aarch64
python3 tests/test_http_load.py --compiler build/sweat --clients 32 --batches 800 --aarch64 --memcheck
python3 tests/test_race.py --compiler build/sweat-stage2
python3 tests/test_sanitize.py --compiler build/sweat-stage2
```

## Verify the SDKs

For 1.1 and later, include every SDK command on Linux x86-64, Linux ARM64,
macOS ARM64 and Windows x64. Add new commands to the SDK build and MCP
index together. Add a native workload for each command. Keep previous
releases and their signatures unchanged.

Run `make check-sdk-inventory` before preparing a release. It compares
the application packages, developer tools and MCP inventory by name.
Each `make sdk-binaries` also checks the files and native headers in the
target's build directory. Start with an empty directory when removing or
renaming a tool. Desktop CI requires a workload for every command, checks
both MCP catalogs and exercises CPU video encoding with FFmpeg.
Run `make check-sdk-parity` with the source archive and all four SDK archives in `RELEASE_DIR`
(default `build`). The full manifest and signing targets run this check
with `WITH_SDK=1`. It verifies binary names, formats, architectures and
the bundled MCP manifest. It compares every SDK source file against the source
archive by path and SHA-256. Keep the native test logs for the same builds.
A successful inventory check alone cannot establish runtime compatibility.

The ARM64 Linux Motion build requires an AArch64 GNU C cross-linker
(`AARCH64_CC`, default `aarch64-linux-gnu-gcc`) and matching glibc development
files. The compiler emits a Sweat object. The linker resolves the dynamic
loader functions for Vulkan. The compiler and other SDK tools retain their
normal build paths.

From a clean checkout of the release snapshot on Linux x86-64, run

```sh
make release-source
make linux-sdk SDK_TARGET=linux-x86_64
make linux-sdk SDK_TARGET=linux-aarch64
make sdk-binaries SDK_TARGET=macos-aarch64
make sdk-binaries SDK_TARGET=windows-x64
```

Run `python3 tests/desktop_smoke.py .` inside each extracted full SDK on its
native host, including both Linux architectures. Use Python 3.11 or newer.

For each desktop, extract the source archive into a fresh directory named
`sweat-1.1.2-<target>`. Add the corresponding
`build/sdk-<target>/bin` directory. On Apple silicon, sign each executable
with `codesign --force --sign -` and create a gzip-compressed tar archive.
Use ZIP for Windows. Extract each archive on the target host and run
`python3 tests/desktop_smoke.py /path/to/extracted-sdk`. Compare the source
files to the reviewed snapshot. Check every Windows executable against the
cross-build and every Mac signature with `codesign --verify`. Put the exact
tested archives alongside the Linux downloads in `build/`. Keep the original
test results and document any platform limits.

## Signing a reviewed build

Use a private build directory and a dedicated OpenSSH signing key outside the
checkout. From the public snapshot commit, after `make check-release`, create
the source archive with Git supporting `archive --mtime` and GNU gzip.
Review all seven archives and compare reproducible outputs with an independent build.
Only the maintainer authorizes signing.

```sh
make release-source
make release-manifest WITH_SOURCE=1 WITH_SDK=1
(cd build && sha256sum -c sweat-1.1.2.sha256)
make sign-release WITH_SOURCE=1 WITH_SDK=1 SIGNING_KEY=/absolute/path/to/release-key
make verify-release WITH_SOURCE=1 WITH_SDK=1 ALLOWED_SIGNERS=/absolute/path/to/trusted-signers
```

The detached signature covers `sweat-1.1.2.sha256`. Verify before
extracting any files. For a downloaded set, supply `RELEASE_DIR=/absolute/path/to/downloads`
to `make verify-release WITH_SOURCE=1 WITH_SDK=1` along with `ALLOWED_SIGNERS`.
The directory must hold all seven archives, the manifest and its signature.
Omitting `WITH_SOURCE=1 WITH_SDK=1` selects the local two-archive Linux rehearsal.

The trusted signers file must come from a trusted channel. Its entry begins
with `taserob namespaces="sweat-release" ssh-ed25519` followed by the public
key data. Compare its fingerprint against the one published separately in
the [download guide](https://sweat.sh/downloads/). The signing namespace is
`sweat-release`. Tag the exact reviewed public commit and publish the seven
archives, the manifest, the signature and the public signer file together.

## Host verification without CI

After building `build/sweat`, run
`python3 tests/test_native_hosts.py --prepare build/host-tests` with a fresh
output directory. Each target gets a manifest, a Python test runner and
three executables. On a matching trusted host, run `python3 check.py`
from that target's directory. Windows users can use `py -3 check.py`.
On macOS the runner ad hoc signs temporary copies using `codesign`.
The runner checks hello output and both arithmetic configurations,
including a deliberate checked overflow with exit status 101.

Save the JSON result with its manifest and note any virtualization.
For a separate emulated result on Linux x86-64, run
`python3 build/host-tests/aarch64-linux/check.py --emulate`.
The smoke programs test emitted code. Full compiler host support needs
native bootstrap, package, runtime and installation checks as well.

## Roadmap

- **Alpha** — Collect installation failures, compiler diagnostics, concurrency
  regressions and workload reproductions. Publish a support matrix for each build.
- **Beta** — Exercise native ARM64, macOS and Windows hosts, pressure-test
  long-running services and obtain independent review of memory and security boundaries.
- **Stable** — Define source and package compatibility, upgrade guidance,
  security maintenance and a tested rollback path before promising stability.

## Release signer for 1.0.0

The Ed25519 fingerprint is
`SHA256:0/s/byNAfhG1kqdyTudyaEuLtjoE9Y3zENEB+6y126s`.
Compare it with a previously trusted copy or a separate distribution channel.
Keep a copy of the public signer file with the verified archives for offline use.
