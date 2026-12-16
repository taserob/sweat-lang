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

Each desktop SDK includes 29 executables. The [SDK command index](../tools/README.md#sdk-command-index)
lists the programs available on each host. All SDKs include the full release
source. Linux-specific services, drivers and system calls require a Linux host.

Use the absolute path of `bin/sweat-mcp` or `bin/sweat-mcp.exe` for the eight
reference and discovery tools. Use `sweat mcp` for the ten built-in compiler
queries. The standalone server's live compiler, packaging and media workflows
require Linux. See the [MCP guide](../tools/sweat-mcp/README.md).

This preview targets local compiler workflows. Use Linux for `sweat bench`,
`sweat test --doc`, the complete test suite and the bootstrap Makefile.
Desktop test timeouts stop the individual test process. A test that starts
additional programs must clean them up. Windows builds workspace members in
sequence. Desktop builds bypass the Linux incremental cache. Check the
specific libraries your program needs on your target host.

To repeat the desktop checks, use Python 3.11+ from the extracted directory.
Run `python3 tests/desktop_smoke.py` on macOS or
`py -3 tests/desktop_smoke.py` on Windows. The script runs the compiler,
builds and runs programs in a temporary folder and rebuilds the compiler.
