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

Extract the ZIP before starting PowerShell. The executables have no
Authenticode publisher signature.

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

## Tools and compatibility

The [SDK command index](../tools/README.md#sdk-command-index) lists all 53
executables on each of the four hosts. All SDKs include the full release source.

Desktop test timeouts stop the individual test process. A test that starts
additional programs must clean them up. Windows builds workspace members in
sequence. macOS ARM64 and Windows x64 support the BLAKE3 two-tier incremental
build cache and `check --incremental` / `test --affected`. Check the
specific libraries your program needs on your target host.

### SDK parity in 1.1

The standalone MCP server exposes 51 tools and the compiler exposes ten.
Use `sweat_tools` with `available_only=true` to check your installation.
The 1.1 compiler runs `sweat test --doc` and `sweat bench` locally on both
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
