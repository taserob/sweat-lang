# Preparing a release

The sole maintainer, [@taserob](https://github.com/taserob), reviews the
results and decides whether to distribute a preview. These steps run
locally. No command below tags, uploads or changes repository visibility.

Development stays in the private repository. Publish one reviewed source
snapshot per release to [sweat-lang](https://github.com/taserob/sweat-lang).
Use a separate Git repository for the snapshots. Start with a root commit
and base later snapshots on the preceding public release. Never merge a
development branch into the public repository or mirror its tags.

Alpha 1.0 (`v1.0.0`) is the versioning baseline. This checklist covers
`1.3.3`, tag `v1.3.3`. Verify the tag, manifest and signature against
the [public releases](https://github.com/taserob/sweat-lang/releases).
The Alpha label indicates that language and library compatibility may change.
For each subsequent release, increment the version and publish a new tag,
manifest and signature. Keep previously signed archives intact.

## Between releases

Minor releases ship on Thursdays. Keep changes on development branches and
collect them under **Unreleased** in [the changelog](../CHANGELOG.md) until the
Thursday release window. Keep published downloads and versioned documentation
available during development. Update websites and generated references only
after the matching signed release is live. Record the commit when comparing
local builds that report the same version.

For language changes, check the spec and grammar, regenerate the agent
dictionary, run the compiler and affected package tests, then compare
uncached build times and stripped output sizes with the previous release.
Record which targets actually ran. Review compatibility and open issues
together before choosing a version and freezing a release candidate.

### Comparing public interfaces

After regenerating and checking the dictionary, save the full public release
list and compare against the highest published stable version strictly below
the target. This excludes drafts, prereleases, unpublished tags and the target
itself on a rerun. The bootstrap seed can be older. In a trusted public
snapshot checkout, confirm the previous commit against the signed release
evidence. Pass that full ID as `BASELINE_COMMIT`. Keep the JSON and comparison
report with the release logs.

```sh
gh api --paginate --slurp repos/taserob/sweat-lang/releases > "$LOGS/releases.json"
python3 tests/release_api.py --public "$PUBLIC" --releases "$LOGS/releases.json" \
  --commit "$BASELINE_COMMIT" --compiler ./build/sweat-stage2 > "$LOGS/api.json"
```

The offline comparison defaults to `compiler/sweat.json`'s version. Use
`--target X.Y.Z` for a pre-bump rehearsal. A missing baseline or a tag resolving
to a different commit stops the comparison. Review all reported changes.
Removed standard library signatures, changed data shapes, removed package
manifests, breaking `api-check` results and changed public contracts fail
the check. This covers dictionary declarations and `api-check --contracts`
under default features. Check target-specific APIs, native ABI and runtime
behavior separately.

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
   The release check builds the Linux x86-64 and ARM64 *preview* archives
   (`sweat-1.3.3-linux-<arch>.tar.gz`: compiler, installer and bundled
   packages only — it does not build the SDK archives). It checks
   CLI, LSP, MCP and debug versions, type-checks each bundled package,
   exercises the installer, and rebuilds each compiler with itself.
   The signature rehearsal uses temporary copies and disposable keys.
   For one host, use `make check-preview` or
   `make check-preview PREVIEW_ARCH=aarch64`.
5. In `build/`, run `sha256sum -c sweat-1.3.3-linux.sha256`.
   That unsigned rehearsal manifest, written by `check-release`, covers
   only the two preview tarballs; the signed seven-archive manifest is
   created later (see *Signing a reviewed build*). Compare each preview
   archive's `SOURCE.sha256` against the corresponding checkout with
   `sha256sum -c /path/to/SOURCE.sha256` from the repository root. It
   records the Makefile, compiler manifest, compiler sources and installer.
6. Record target coverage. Linux ARM64 under QEMU is emulated. Cross-building
   macOS and Windows examples does not establish native runtime support.

```sh
python3 tests/test_concurrency.py --compiler build/sweat-stage2 --repeat 10 --instrumented --aarch64
python3 tests/test_fibers.py --compiler build/sweat-stage2 --stress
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
target's build directory. For Linux it additionally checks the ELF
program headers of every command: the target architecture, `ET_DYN` (PIE),
an executable `PT_LOAD`, exactly one non-executable `PT_GNU_STACK` and
no writable-executable segment. `smotion` and `sgpu` must each have exactly
one `PT_INTERP`, a `PT_GNU_RELRO` segment and `BIND_NOW`. All other commands
must have no `PT_INTERP` or `PT_DYNAMIC` segment. The dedicated
regressions for these checks are in `tests/test_sdk_linux_elf.py`.
For an isolated dry run, `python3 tests/sdk_parity.py --built linux-x86_64
--built-dir /path/to/bin` applies the same checks outside `build/`.
Start each target from an empty `build/sdk-<target>` directory (remove
it first; `sdk-binaries` does not clean stale or partial sets), in
particular when removing or renaming a tool. Desktop CI requires a
workload for every command, checks both MCP catalogs and exercises CPU
video encoding with FFmpeg.
Run `make check-sdk-parity` with the source archive and all four SDK archives in `RELEASE_DIR`
(default `build`). The full manifest and signing targets run this check
with `WITH_SDK=1`. It verifies binary names, formats, architectures
(including the Linux ELF checks above, streamed from the archives
without extracting them), and the bundled MCP manifest. It compares
every SDK source file against the source archive by path and SHA-256.
On each native Linux runner, CI extracts both archives and compares
`bin/sweat` and `bin/sweat-install` byte for byte before running the SDK
tests. Retain those exact previews and SDKs with the native test logs.
A successful inventory check alone cannot establish runtime compatibility.

The ARM64 Linux builds of `smotion` and `sgpu` require an AArch64 GNU C cross-linker
(`AARCH64_CC`, default `aarch64-linux-gnu-gcc`) and matching glibc development
files (on Debian/Ubuntu: `gcc-aarch64-linux-gnu` and
`libc6-dev-arm64-cross`). The compiler emits a Sweat object. The linker
resolves the dynamic loader functions for Vulkan. The x86-64 builds use
the system C compiler at `/usr/bin/cc` via `--link-c`. Link both tools
with `-z relro -z now` on either Linux architecture. To reproduce the
archives byte for byte, match the CI linker and glibc development files.

Ubuntu 26.04 can select an `amd64v3` development package based on the
build machine's CPU. The resulting `Scrt1.o` can prevent `sgpu` and
`smotion` from starting on older x86-64 machines. For the x86-64 SDK,
use baseline `amd64` startup files. CI extracts `Scrt1.o` from a
checksum-pinned Ubuntu package and sets GCC's search paths for just that
build. Check `readelf -n` for `x86 ISA needed: x86-64-baseline` and run
both extracted tools under `qemu-x86_64 -cpu qemu64` in addition to the
native smoke test. The host's `amd64v3` loader can fault before either
tool starts. The [Linux x86-64 SDK step](../.github/workflows/ci.yml)
uses the matching baseline `libc6` package for the emulated runs only.

From a clean checkout of the release snapshot on Linux x86-64 (the
source archive is made from `HEAD` and `make release-source` refuses a
dirty tree), start every target from an empty build directory, then run

```sh
rm -rf build/sdk-linux-x86_64 build/sdk-linux-aarch64 \
       build/sdk-macos-aarch64 build/sdk-windows-x64
make release-source
make linux-sdk SDK_TARGET=linux-x86_64
make linux-sdk SDK_TARGET=linux-aarch64
make sdk-package SDK_TARGET=windows-x64
make sdk-binaries SDK_TARGET=macos-aarch64
```

`linux-sdk` is the Linux shortcut for `sdk-package`. Both depend on a
freshly made source archive, so the explicit `make release-source` above
is a checkpoint, not an extra prerequisite: each packaging run
re-archives the source (identical output) before packing.
`sdk-package` also produces the Windows ZIP directly; do not pack that
archive by hand. Extract every SDK and run
`python3 tests/desktop_smoke.py .` inside each extracted full SDK on its
native host, including both Linux architectures. Use Python 3.11 or newer.

The macOS binaries from `sdk-binaries` (or from a draft
`make sdk-package SDK_TARGET=macos-aarch64`) are unsigned: extract the
source archive into a fresh directory named `sweat-1.3.3-macos-aarch64`,
add `build/sdk-macos-aarch64/bin`, sign each executable on Apple silicon
with `codesign --force --sign -`, verify each signature with
`codesign --verify`, and only then create the final tarball, with the
same normalizing flags `sdk-package` uses:

```sh
cd <staging-parent>   # containing the signed sweat-1.3.3-macos-aarch64/ tree
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
  --mode='u+rwX,go+rX,go-w' -cf sweat-1.3.3-macos-aarch64.tar sweat-1.3.3-macos-aarch64
gzip -n -9 sweat-1.3.3-macos-aarch64.tar
# move sweat-1.3.3-macos-aarch64.tar.gz into build/ under exactly this name
```

Extract each final archive on its target host and run
`python3 tests/desktop_smoke.py /path/to/extracted-sdk`. Compare the source
files to the reviewed snapshot. Check every Windows executable against
`build/sdk-windows-x64/bin` (exact hashes) and every Mac signature with
`codesign --verify`. Put the exact tested archives alongside the Linux
downloads in `build/`. Keep the original test results and document any
platform limits.

## Signing a reviewed build

Use a private build directory and a dedicated OpenSSH signing key outside the
checkout. From the public snapshot commit, after `make check-release`, create
the source archive with Git supporting `archive --mtime` and GNU gzip.
Review all seven archives and compare reproducible outputs with an independent build.
Only the maintainer authorizes signing.

The signed manifest covers exactly seven archives, all in `build/`:
`sweat-1.3.3-linux-x86_64.tar.gz` and `sweat-1.3.3-linux-aarch64.tar.gz`
(the previews left by `make check-release` in the same build directory —
re-run it in this directory if they are absent),
`sweat-1.3.3-source.tar.gz`, `sweat-1.3.3-linux-x86_64-sdk.tar.gz`,
`sweat-1.3.3-linux-aarch64-sdk.tar.gz`, the repacked signed
`sweat-1.3.3-macos-aarch64.tar.gz`, and `sweat-1.3.3-windows-x64.zip`.
`make release-manifest WITH_SOURCE=1 WITH_SDK=1` first runs
`make check-sdk-parity WITH_SDK=1`. All seven archives must be present.
Each Linux preview must contain exactly the compiler and installer from
the matching SDK in its `bin/` directory. The parity checks run again
before signing and after signature and checksum verification.
There is no Linux-only signed manifest: omitting
both flags when generating a manifest selects the local two-preview
rehearsal (`sweat-1.3.3-linux.sha256`). Signing and verification require both flags.
Only `tests/test_release.py` should set `REHEARSAL=1` to exercise
smaller manifests with disposable keys.
After building both previews and all SDKs, run
`python3 tests/test_release.py --with-sdk` to rehearse signing all seven
archives with disposable keys in an isolated directory.

```sh
make release-source
make release-manifest WITH_SOURCE=1 WITH_SDK=1
(cd build && sha256sum -c sweat-1.3.3.sha256)
make sign-release WITH_SOURCE=1 WITH_SDK=1 SIGNING_KEY=/absolute/path/to/release-key
make verify-release WITH_SOURCE=1 WITH_SDK=1 ALLOWED_SIGNERS=/absolute/path/to/trusted-signers
```

The detached signature covers `sweat-1.3.3.sha256`. Verify before
extracting any files. For a downloaded set, supply `RELEASE_DIR=/absolute/path/to/downloads`
to `make verify-release WITH_SOURCE=1 WITH_SDK=1` along with `ALLOWED_SIGNERS`.
The directory must hold all seven archives, the manifest and its signature.

The trusted signers file must come from a trusted channel. Its entry begins
with `taserob namespaces="sweat-release" ssh-ed25519` followed by the public
key data. Compare its fingerprint against the one published separately in
the [download guide](https://sweat.sh/downloads/). The signing namespace is
`sweat-release`. Tag the exact reviewed public commit and publish the seven
archives, the manifest, the signature and the public signer file together.

### Additional signatures and Windows verification

Keep the seven reviewed archives above intact. When signing on a Windows
host with a code-signing certificate, use a separate copy of the Windows SDK
to sign all 71 executables with SHA-256 Authenticode and RFC 3161 timestamps,
compare the signed payloads with the original binaries, verify the certificate
and timestamp on every command, and repeat the native Windows SDK tests on
`sweat-1.3.3-windows-x64-authenticode.zip`. Linux-only release passes ship
the OpenSSH-signed `sweat-1.3.3-windows-x64.zip` directly without an
Authenticode bundle.

Publish a detached OpenSSH signature for each archive and a
`sweat-1.3.3-signatures.zip` bundle with signed file inventories and
individual signatures. Sign the public snapshot commit and annotated tag.
Create `sweat-1.3.3-all.sha256` last, covering every download except that
manifest, its own signature, and `sweat-allowed-signers.txt`. Verify it
against an independently trusted release key before using its contents:

```sh
ssh-keygen -Y verify -f sweat-allowed-signers.txt -I taserob \
  -n sweat-release -s sweat-1.3.3-all.sha256.sig < sweat-1.3.3-all.sha256
sha256sum -c --strict sweat-1.3.3-all.sha256
```

The checksum command expects the full download set. For a single archive,
compare its SHA-256 with its exact filename in the verified manifest. See
the [download guide](https://sweat.sh/downloads/#verify) for platform commands.

## Host verification without CI

After building `build/sweat`, run
`python3 tests/test_native_hosts.py --prepare build/host-tests` with a fresh
output directory. Each target gets a manifest, a Python test runner and
four executables. On a matching trusted host, run `python3 check.py`
from that target's directory. Windows users can use `py -3 check.py`.
On macOS the runner ad hoc signs temporary copies using `codesign`.
The runner checks hello output, platform parity and both arithmetic
configurations, including a deliberate checked overflow with exit status 101.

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

## Release signer for 1.2.0

Releases up to 1.1.5 were signed with the 1.0.0 key above. From 1.2.0 the
release signer is a new Ed25519 key with fingerprint
`SHA256:PpMDRPTLBk6+nAyxM82Jb1jMdWUsKseZWVqk8Dmb0LM`.
Each release directory bundles the `sweat-allowed-signers.txt` that matches
its own archives; verify 1.2.0 and later against this fingerprint.
