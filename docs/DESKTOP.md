# Sweat on macOS and Windows

Choose the [SDK for your processor](https://sweat.sh/downloads/). Verify the
release signature and the archive digest before extracting it. Start in the
extracted folder. Keep `bin`, the offline documentation, the source and the
packages together. You can add the absolute path of `bin` to your PATH.

## Apple silicon

Use the macOS ARM64 archive. The compiler expects the system `codesign`
utility. It signs the programs it builds locally. The SDK executables have
ad hoc signatures. Apple has not notarized this preview.

```sh
./bin/sweat --version
./bin/sweat init reports --template cli
./bin/sweat check reports
./bin/sweat test reports
./bin/sweat build reports --release --strip -o reports-cli
./reports-cli 3
```

## Windows x64

Choose `sweat-1.3.2-windows-x64-authenticode.zip` and follow the
[verification guide](https://sweat.sh/downloads/#verify) before extracting.
All 71 executables have timestamped Authenticode signatures. The Sweat
certificate is self-signed. Windows can report an untrusted root or unknown
publisher. Verify the OpenSSH release signature and leave your system trust
settings unchanged.

The original `sweat-1.3.2-windows-x64.zip` contains the reproducible binaries
before Authenticode signing. It has a detached OpenSSH signature. Both ZIPs
use the same folder name. Extract them separately and start PowerShell in
the folder you want to use.

```powershell
.\bin\sweat.exe --version
.\bin\sweat.exe init reports --template cli
.\bin\sweat.exe check reports
.\bin\sweat.exe test reports
.\bin\sweat.exe build reports --release --strip -o reports-cli.exe
.\reports-cli.exe 3
```

Both examples sum the squares of 1, 2 and 3 and print `14`. For a smaller
example, run `sweat run examples/hello` with the SDK on PATH. Use a new
project directory for each `init`.

## Linux ELF executables

Cross-build with `--target x86_64-linux` or `--target aarch64-linux`. The
layout rules below are the same on every build host; running the result
needs the target machine or an emulator such as QEMU. By default a Linux
executable is a zero-libc static PIE: `ET_DYN` at base vaddr 0, no
`PT_INTERP` or `PT_DYNAMIC`, one or more executable `PT_LOAD` segments, and one
non-executable `PT_GNU_STACK` (`PF_R|PF_W`). Stripped `examples/hello`
is 840 B on x86-64 and 792 B on AArch64, packed into that single
executable load. Larger x86-64 images can place groups of whole functions
in separate executable loads with unmapped pages between them.

Ordinary read-only data never shares a virtual page with executable code
when the program has writable storage. `.rodata` then gets its own
`PF_R`-only `PT_LOAD` after the `PF_R|PF_X` load, and writable data/BSS a
`PF_R|PF_W` load. In the default PIE writer the file can stay packed
directly after `.text` while the virtual address leaves a one-page gap;
when packing would map an extra page instead, file and virtual addresses
are page-aligned together. Programs routed through the section image
writer (module-level `var` data, with no `--link-base` flag) get the
same separation with file and virtual addresses both page-aligned.
Inspect any result with `readelf -h -lW` where GNU binutils is available:
segment flags are only `R E`, `R`, or `R W`, plus the `RW` stack.

Explicit placement overrides that default:

- `--link-base 0` is an explicit placement, not the default. With
  module-level data the image is still `ET_DYN`, but `.rodata` is packed
  into the executable load and there is no separate `PF_R` load. A plain
  program with no placed data still takes the default PIE writer, so
  hello above is unchanged.
- A nonzero `--link-base` must be 4096-byte aligned; hex is accepted
  (for example `--link-base 0x400000`). The result is an `ET_EXEC` at
  that base, again with `.rodata` in the executable load.
- `@section` data or code, and a custom entry symbol such as `_start`,
  also keep the packed layout.
- `--freestanding` and `--kernel` never get the separate read-only load:
  one `PF_R|PF_X` load, one `PF_R|PF_W` load, and the non-executable
  stack. Without a nonzero base they are `ET_DYN` at 0; `--kernel`
  implies `--no-simd` and `--no-red-zone`, and `--kernel --link-base
  0x100000` is an `ET_EXEC` at `0x100000`.

## Tools and compatibility

The [SDK command index](../tools/README.md#sdk-command-index) lists all 71
executables on each of the four hosts. All SDKs include the full release source.

Desktop test timeouts stop the individual test process. A test that starts
additional programs must clean them up. Windows builds workspace members in
sequence. macOS ARM64 and Windows x64 support the BLAKE3 two-tier incremental
build cache and `check --incremental` / `test --affected`. Check the
specific libraries your program needs on your target host.

### SDK parity

The [standalone MCP server](../tools/sweat-mcp/README.md#set-up-the-standalone-server)
exposes 69 tools and five resources. Call `sweat_onboarding` with `{}` for
local setup checks. The deprecated compiler server exposes ten legacy tools.
Use `sweat_tools` with `available_only=true` to check your installation.
The compiler runs `sweat test --doc` and `sweat bench` locally on both
desktop hosts. Use `sweat bench . --json --save-baseline timing.json`
to record a baseline for your project.

The OS still determines which system services are available. `spack` builds
Linux images with the offline builder on desktop. Isolated execution with
Bubblewrap requires Linux. `smotion` can generate scenes without an encoder.
For CPU video rendering and inspection, install FFmpeg and ffprobe on PATH.
GPU rendering requires a compatible Vulkan loader and device. Check hardware
support separately before relying on GPU output.

On Windows, `sweat-install` requires permission to create symbolic links
(for example through Developer Mode). The process tools report accessible
processes and use a dash for unavailable state. `sfree` reports physical
memory totals, usage and availability. macOS availability is estimated from
free and inactive pages. Windows reports available physical memory. The Linux
swap and cache breakdown is specific to procfs. `sprof` uses per-child
accounting on macOS and Windows. Windows reports wall time, CPU time and
peak working set. Unsupported fault, block and switch fields remain zero.
The optional shell hooks in `sprof` require a POSIX shell.

To repeat the desktop checks, use Python 3.11+ from the extracted directory.
Run `python3 tests/desktop_smoke.py` on macOS or
`py -3 tests/desktop_smoke.py` on Windows. The script runs the compiler,
checks both MCP catalogs, exercises every installed command in a temporary
folder and rebuilds the compiler. Install FFmpeg and ffprobe to include the
CPU video round trip. CI requires both programs. Unicode table generators
are tested for missing input. Full regeneration needs the Unicode data files.
