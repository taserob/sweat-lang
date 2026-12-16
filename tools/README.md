# Native Sweat developer tools

## SDK command index

The [1.0.0 release](https://github.com/taserob/sweat-lang/releases/tag/v1.0.0)
has **53 distinct commands** across its SDKs. Pick a [download](https://sweat.sh/downloads/)
for your host and check the [benchmark workloads](https://sweat.sh/benchmarks/).
The counts include the compiler, applications and developer tools. Windows
executables have an additional `.exe` suffix.

| SDK | Executables | Contents |
|---|---:|---|
| Linux x86-64 | 53 | All commands below |
| Linux ARM64 | 52 | All except `smotion` |
| macOS ARM64 and Windows x64 | 29 each | `sweat`, the 22 portable applications and six developer tools (`gen-agent-dict`, `sweat-mcp`, `gen-studio`, `swt_to_stdlib`, `gen-unicode`, `gen-tables`) |

The [standalone MCP server](sweat-mcp/README.md) offers eight dictionary
and discovery tools on macOS and Windows. Linux includes additional
compiler, OCI and motion workflows for 42 tools in total. Use `sweat_tools` with
`available_only=true` to see which SDK commands the server can find.
Use `sweat_verify` on Linux for [multi-target builds](sweat-mcp/README.md#verify-several-targets-in-one-call).

### Compiler and portable applications

| Command | Purpose |
|---|---|
| [sweat](../README.md) | Build, check, test, format and inspect Sweat programs. |
| [sawk](../apps/README.md#sawk) | Select fields and aggregate records with pattern rules. |
| [sb3sum](../apps/sb3sum/) | Calculate and verify BLAKE3 checksums. |
| [scmp](../apps/scmp/) | Find the first different byte in two files. |
| [scomm](../apps/scomm/) | Separate shared and unique lines in sorted files. |
| [scsv](../apps/scsv/) | Query CSV records, including quoted fields. |
| [scut](../apps/scut/) | Select delimited fields from each line. |
| [sdiff](../apps/sdiff/) | Show line differences between files. |
| [sgrep](../apps/sgrep/) | Search lines with literal or regular expression patterns. |
| [sgzip](../apps/sgzip/) | Compress and decompress gzip streams. |
| [shead](../apps/shead/) | Read the start of a file or stream. |
| [sjq](../apps/README.md#sjq) | Filter and transform JSON values. |
| [spaste](../apps/spaste/) | Join corresponding lines of input files. |
| [spv](../apps/spv/) | Monitor data transfer through a pipe. |
| [ssed](../apps/ssed/) | Substitute text in a stream. |
| [ssha256sum](../apps/ssha256sum/) | Calculate and verify SHA-256 checksums. |
| [ssort](../apps/ssort/) | Sort lines, spilling large inputs to disk. |
| [stee](../apps/stee/) | Copy a stream to files and standard output. |
| [stranslate](../apps/stranslate/) | Translate or delete bytes. |
| [suniq](../apps/suniq/) | Select or count adjacent duplicate lines. |
| [swc](../apps/README.md#swc-and-scat) | Count lines, words and bytes. |
| [syq](../apps/syq/) | Query YAML documents and emit JSON. |
| [szstd](../apps/szstd/) | Compress and decompress Zstandard streams. |

### Additional Linux applications

| Command | Purpose |
|---|---|
| [sapi](../apps/sapi/) | Compare public package signatures against a baseline. |
| [scat](../apps/README.md#swc-and-scat) | Concatenate binary files and streams. |
| [scurl](../apps/scurl/) | Make HTTP requests and stream responses. |
| [sdu](../apps/README.md#sdu) | Measure directory and file disk usage. |
| [sfd](../apps/README.md#sfd) | Find paths by name, type, size or age. |
| [sfree](../apps/sfree/) | Summarize memory usage. |
| [sget](../apps/sget/) | Download files and resume transfers. |
| [sls](../apps/sls/) | List directory contents. |
| [smotion](../apps/smotion/) | Preview and render motion scenes and analyze media on x86-64 Linux. |
| [spack](../apps/spack/) | Build Linux OCI images from executables or Dockerfiles. |
| [sprof](../apps/sprof/) | Profile commands and compare timing, memory and I/O. |
| [sps](../apps/sps/) | List running processes. |
| [sstat](../apps/sstat/) | Inspect file metadata. |
| [stail](../apps/stail/) | Read the end of a stream or follow a log. |
| [star](../apps/star/) | Create, list and extract tar archives. |
| [stime](../apps/stime/) | Measure command execution time. |
| [stimeout](../apps/stimeout/) | Enforce a time limit on a command. |
| [stopmon](../apps/stopmon/) | Sample process CPU and memory use. |
| [stree](../apps/stree/) | Display a directory hierarchy. |
| [swatch](../apps/swatch/) | Rerun a command at intervals. |
| [sxargs](../apps/sxargs/) | Pass input records to commands with bounded parallelism. |

### Developer tools

Run `make dev-tools` from the repository root. The build uses the stage 2
compiler with `--release --strip --forbid-unsafe` for every tool below.
The tools run on Linux without a Python interpreter. Run `make check-dev-tools`
to check the generated files, ELF headers and native tests. The test
harness uses Python and binutils.

| Executable under `build/` | What it does |
|---|---|
| [gen-agent-dict](agent-dict/) | Extracts APIs, `///` docs, and 75 diagnostics from compiler source, combines them with [guide text](agent-dict/guide.json), and writes `docs/agent/` (supports `--root`). |
| [sweat-mcp](sweat-mcp/) | Serves four resources and 42 MCP tools on Linux or eight on macOS and Windows. See the [server guide](sweat-mcp/README.md). |
| [sweat-audit](sweat_audit/) | [Reviews source and dependency boundaries](../docs/SAFETY_AUDIT.md) in a file, package or workspace (supports `std.vulkan`, multi-arg `@forbid`, file-level `@forbid(unsafe)`, and `--anchor-symbols` baselines). |
| [sweat-install](sweat-install.swt) | Toolchain manager (`install`, `update`, `use <label>`, `list`, `status`, `remove`, `--version`, `--prefix=DIR`) managing compiler and companion tool symlinks. |
| [gen-studio](gen-studio/) | Embeds the offline Studio browser report (including `--diff` and live heap views) in the compiler and computes its script hash. |
| [swt_to_stdlib](swt_to_stdlib.swt) | Embeds a Sweat module as source literals, lists embedded modules (`--list`), or extracts a specific module (`--extract --module`). |
| [spirv-to-sweat](spirv_to_sweat.swt) | Converts validated SPIR-V to Sweat module data (`--compact`, `--validate`, `--ui`, `--triangle`). See the [shader fixtures](../tests/fixtures/shaders/README.md) for rebuilding and comparison. |
| [gen-unicode](gen_unicode_tables.swt) | Builds offline standard library Unicode tables from pinned Unicode 16.0.0/17.0.0 UCD files (or custom drafts via `--allow-unverified`). |
| [gen-tables](../apps/sgrep/tools/gen_tables.swt) | Rebuilds the `sgrep` Unicode tables from the Unicode 16.0.0 database. |

## Refresh the agent reference

```sh
make agent-dict
build/gen-agent-dict --check
build/gen-agent-dict --source std.tls
build/gen-agent-dict --sync-website ../sweat.sh
build/gen-agent-dict --sync-website ../sweat.sh --check
```

`--check` leaves files untouched and exits with a failure on a mismatch.
`--stdout` emits the generated dictionary JSON without writing a file.
Edit [the catalog](agent-dict/src/catalog.swt) for module descriptions,
[guide.json](agent-dict/guide.json) for examples and usage, and
[mcp.json](agent-dict/mcp.json) for the server manifest. The generator
fills in module signatures, diagnostic entries, keywords, counts and
the grammar digest.

## Use the dictionary server

Build with `make sweat-mcp` and follow the [setup and tool reference](sweat-mcp/README.md).
On Linux, leave `SWEAT_MCP_EXEC` unset unless you trust the project. Set it to `1`
to run tests, programs, benchmarks, Dockerfile builds and motion previews.
The server finds the dictionary relative to its executable. It can invoke
the adjacent `gen-agent-dict --stdout` if the dictionary is absent.
Set `SWEAT_BIN` to select a trusted compiler. Run it in a trusted checkout.
File edits from `sweat_fix` and `sweat_format` use the working directory
as the default root. Set `SWEAT_MCP_ROOT` to restrict edits to a different
directory. This setting does not sandbox the compiler or limit reads.
`sweat_fix` previews changes unless `apply` is enabled.

`sweat_check`, `sweat_inspect` and `sweat_fix` accept a comma-separated
`features` string and the boolean `no_default_features`. For a read-only
formatting check, set `check` to `true` with either a path or inline code.
The server rejects duplicate JSON keys and limits requests to 8 MiB and
65,536 JSON nodes. It allows up to 262,144 nodes in the dictionary.

## Check Unicode data offline

Use a local extracted Unicode Character Database. The standard library
and `sgrep` use separate encodings. Check the input lists in the linked
sources before choosing a database directory.

```sh
build/gen-unicode --ucd "$UCD" --out /tmp/unicode_tables.swt
build/gen-unicode --ucd "$UCD" --out /tmp/unicode_tables.swt --check
build/gen-tables --ucd "$UCD" --check
```
