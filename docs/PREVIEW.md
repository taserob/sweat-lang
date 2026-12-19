# Sweat Alpha 1.1 (1.1.2)

[Download and verify the signed archives](https://sweat.sh/downloads/).
The [release source](https://github.com/taserob/sweat-lang/releases/tag/v1.1.2)
includes the compiler, developer tools, examples and test harnesses.

For macOS ARM64 and Windows x64 use the
[desktop guide](https://github.com/taserob/sweat-lang/blob/v1.1.2/docs/DESKTOP.md).

## Linux

Choose the Linux archive that matches `uname -m` (`x86_64` or `aarch64`).
It includes the self-hosted compiler, standard library, CLI, offline API
reference and [27 packages](packages/README.md). Linux x86-64 is the
primary host. ARM64 testing used QEMU.

From the extracted directory, use a fresh project directory and run

```sh
./bin/sweat --version
./bin/sweat init reports --template cli
./bin/sweat check reports
./bin/sweat test reports
./bin/sweat build reports --release --strip -o reports-cli
./reports-cli
```

The sample runs a concurrent sum of squares and prints `333383335000`.

To try [deterministic model tests](packages/simulation/README.md), run
`./bin/sweat test --simulate examples/sim-counter --exhaustive`.
Both worker threads should finish all six schedules. Add `--plant-bug`
to reproduce a lost increment and obtain a replay token.

## Render a Motion project

The [Motion CLI](apps/smotion/README.md), shaders, TASE texture and
[example compositions](packages/sweat-motion/COMPOSING.md) ship as source
and assets. From the extracted directory on a Vulkan host with a system C
linker, glslc, FFmpeg, rsvg-convert and pango-view, run

```sh
./bin/sweat build apps/smotion --release --link-c -o smotion
./smotion render --scene-file examples/sweat-motion/orbit.json --out orbit.mp4
```

Set `SWEAT_MOTION_DIR` to the absolute path of `packages/sweat-motion`
when running the CLI from another directory.

## Install or remove

To try the compiler for one shell session, use `export PATH="$PWD/bin:$PATH"`.
For a persistent link, put the extracted folder in a permanent location
you control, then run these commands from that folder as your own user.

```sh
./bin/sweat-install install
./bin/sweat-install status
export PATH="$HOME/.local/bin:$PATH"
sweat --version
```

The installer creates a link at `$HOME/.local/bin/sweat`. It leaves
existing files and other installations alone. Pass `--prefix /absolute/path`
to use a different prefix on each command. To switch versions, run
`./bin/sweat-install remove` from the current folder and install from the
new folder. Keep the previous folder to roll back using the same steps.
Keep projects and their path dependencies together when moving them.

Read `docs/llms.txt` for syntax and commands, `docs/llms-full.txt` for the
complete API reference and `docs/dictionary.json` for structured data.
The [human guide](https://sweat.sh/docs/) may track a newer revision.

## Local security checks

On Linux x86-64, run `sweat security ./my-package --json` to check a
trusted package with inline tests. This runs tests repeatedly, with the
memory sanitizer and with the race detector. An empty suite fails.
Use `sweat build ./my-package --release --hardened` for stack guards
and stack probing on ordinary compiled functions.

To check a trusted, terminating application, run
`sweat security --app ./my-app --json`. It runs main three times,
once hardened and once each under Memcheck and Helgrind. Install Valgrind
separately at `/usr/bin/valgrind` or pass `--valgrind /absolute/path`.
The diagnostic allocator has a cumulative 512 MiB payload arena.
Use small, repeatable inputs. The tools can miss errors in other executions.

## Compatibility

| Platform | Coverage in this release |
|---|---|
| Linux x86-64 | Primary compiler host. Native tests and offline bootstrap. |
| Linux ARM64 | Experimental compiler host. Rebuild and installer tested under QEMU. |
| iOS 15+ on ARM64 | Device and Apple silicon simulator objects via `--emit-obj`. Use Xcode to link and sign. See the [iOS guide](https://github.com/taserob/sweat-lang/blob/v1.1.2/docs/IOS.md). |
| macOS ARM64 and Windows x64 | Experimental native compiler hosts. Use the full SDK for your platform. |
| UEFI x64 and WebAssembly | Cross-compilation targets with platform-specific runtime limits. Check each library and system call on the intended target. |

Preview syntax, library APIs, package formats and the native ABI can change.
Keep a copy of the compiler and the corresponding source revision with
your project. Rebuild dependencies when changing compiler versions.

This preview is for evaluation. See SECURITY.md for reporting instructions,
CHANGELOG.md for changes and LICENSE for the license.
