# Sweat MCP servers

Choose the stdio server for your task. Both catalogs ship on all four Sweat 1.1 SDK hosts.

| Server | Host | Tools | Purpose |
|---|---|---:|---|
| `sweat-mcp` | All SDK hosts | 52 | Dictionary, SDK discovery, compiler workflows, model checking, OCI images and motion |
| [`sweat mcp`](#built-in-compiler-server) *(deprecated)* | All SDK hosts | 10 | Legacy compiler-only subset; use `sweat-mcp` or `sweat query` |

The standalone server also provides five reference resources on every host.
Use `sweat_tools` to check local availability. Workflows requiring `spack` or
`smotion` return an error when the corresponding binary is absent.
Compiler subcommands retain their [host limitations](../../docs/DESKTOP.md).
Windows stops the immediate child on timeout. Unix hosts terminate the
invocation's process group.

## Set up the standalone server

With a [Sweat SDK](https://sweat.sh/downloads/), keep the extracted
directory together with `bin/` beside `docs/`. Set the client command to
the absolute path of `bin/sweat-mcp` or `bin/sweat-mcp.exe` on Windows.
Start in a trusted project. Set `SWEAT_DOCS_DIR` to override the `docs`
directory containing `agent/dictionary.json`.

### Linux source builds and workflows

From the [source release](https://github.com/taserob/sweat-lang/releases/tag/v1.1.5),
run `make sweat-mcp` and use this configuration from the repository root.
To build the optional companions, use `make spack` on Linux and
`make smotion` on x86-64 Linux.

```json
{
  "mcpServers": {
    "sweat": {
      "command": "build/sweat-mcp",
      "args": []
    }
  }
}
```

- **Discover installed commands.** Call `sweat_tools` with
  `{"available_only":true}`, then `sweat_tool_help` with
  `{"name":"spack"}` for a command's usage. The [53 SDK commands](../README.md#sdk-command-index)
  include utilities without dedicated MCP operations. The server exposes
  specific operations and help, with no general shell interface.
- **Start with a preview.** `sweat_fix` previews edits unless `apply` is
  true. For path-based `sweat_format`, specify `check:true` to avoid
  writing files. A build without `output` discards its temporary binary.
- **Keep execution off by default.** Only set `SWEAT_MCP_EXEC=1` in the
  server environment for trusted projects. This enables program execution,
  test execution, benchmarks, Dockerfile builds and motion previews.
  Listing tests with `list:true` works without this setting.
- **Choose a working directory.** `SWEAT_MCP_ROOT` defaults to that directory
  and restricts edits, build destinations and SDK operation paths.
  Relative paths resolve from the working directory. Compiler reads may
  reach outside the root. Run the server only with trusted tools and inputs.
- **Choose a compiler.** Set `SWEAT_BIN` to a trusted executable or keep
  `sweat` beside the server. In a source build, the server prefers the
  adjacent `sweat-stage2`.

## Check a project and package its binary

These are consecutive MCP `tools/call` parameter objects for the source
checkout. Use new output paths and an existing parent directory. Inspect
the diagnostics and resolve any errors before building.

```json
[
  {"name":"sweat_check","arguments":{"path":"examples/hello"}},
  {"name":"sweat_lint","arguments":{"path":"examples/hello"}},
  {"name":"sweat_build","arguments":{"path":"examples/hello","release":true,"strip":true,"output":"build/hello-mcp"}},
  {"name":"sweat_spack_pack","arguments":{"path":"build/hello-mcp","output":"build/hello-mcp.oci","tag":"hello:local"}},
  {"name":"sweat_spack_inspect","arguments":{"path":"build/hello-mcp.oci"}}
]
```

## Verify several targets in one call

Call `sweat_verify` with a file or package inside the project
root. Omit `targets` to build for both Linux architectures and WebAssembly,
starting with the host architecture. To select specific targets, supply
between one and eight distinct [target names](#project-workflows).

```json
{
  "name": "sweat_verify",
  "arguments": {
    "path": "examples/hello",
    "targets": ["x86_64-linux", "aarch64-linux", "macos-aarch64", "windows-x64"]
  }
}
```

Each target gets a stripped release build with caching disabled.
The server selects the desktop runtime for macOS and Windows and emits
objects for iOS. It discards the outputs without running them. Read
`ok`, `passed` and `failed` in the reply, then inspect `results` for
each target's byte count or diagnostics. Compilation errors appear in
the results so you can compare all targets after one call. Invalid target
lists produce a tool error. Use `sweat_build` to retain an artifact.

## Tool reference

Use MCP `tools/list` for the full input schemas. The
[manifest](../../docs/agent/mcp.json) lists standalone operations in `tools`,
built-in queries in `compiler_tools` and the five resource
URIs in `resources`.

### Language and SDK discovery on every host

| Tool | Use |
|---|---|
| `sweat_guide` | Get a primer or request a `topic` such as `pitfalls` or `workspaces`. |
| `sweat_list_modules` | Find standard library modules, optionally by `category`. |
| `sweat_module` | Get exact public signatures by module `name`. |
| `sweat_search` | Search symbols, recipes, diagnostics and CLI entries with `query`. |
| `sweat_explain` | Look up a diagnostic `code`, or use `list` for the index. |
| `sweat_recipe` | Request a runnable example by `name`, or use `list`. |
| `sweat_tools` | Search the SDK command catalog with `query` and filter with `available_only`. |
| `sweat_tool_help` | Get a command summary by `name`. The server returns live usage for most commands. |

### Project workflows

Supply `path` for a file or package unless indicated. When supported,
`features` is a comma-separated string and `no_default_features` is a boolean.

| Tool | Use |
|---|---|
| `sweat_doctor` | Check the host toolchain and cache. Takes no arguments. |
| `sweat_init` | Create a new project directory with the `hello`, `cli`, `lib`, `service`, `api-sqlite`, `cli-stream` or `verified-model` template. |
| `sweat_tree` | Inspect the dependency tree. |
| `sweat_check` | Check types, borrows and effects. Accepts inline `source` or `path`, with optional `verify_contracts`. |
| `sweat_diagnostics` | Request structured compiler diagnostics for a path. |
| `sweat_lint` | Check lint policy, optionally with `deny_warnings` and `strict_security` (`L2220`–`L2222`). |
| `sweat_fix` | Preview compiler fixes, then set `apply:true` to write them. |
| `sweat_format` | Format inline `source` or a path. Use `check:true` for verification. |
| `sweat_build` | Build temporarily or save to a new `output`. Options include `release`, `strip`, `target` and `emit_obj`. |
| `sweat_verify` | Compile for multiple targets and compare sizes and diagnostics without executing code. |
| `sweat_test` | Discover tests with `list:true` on a package or file, or run tests with optional `filter`, `check_leaks` and `max_allocs`. |
| `sweat_simulate` | Run a simulation model (`mode`: `simulate`, `bfs` or `trace`) and return structured JSON reports (`max_states`, `max_depth`, `jobs`, `check_deadlock`, `trace_file`, `strict_state`, `plant_bug`, `save_trace`, `html`). |
| `sweat_gate` | One-shot verification scorecard: `check` + `lint` (with optional `strict_security`) + `safety-audit` + `test --check-leaks` (when `SWEAT_MCP_EXEC=1`, else discovery) + optional `race`/`sanitize`/`simulate_mode` + stripped release build (`max_bytes` ceiling) + optional static stack-depth ceiling (`max_stack_bytes`) + optional multi-target `verify`. |
| `sweat_bit_audit` | Bit-complete audit: exact struct/enum layouts with padding waste %, stripped-release ELF security (`pie`/`zero_interp`/`zero_rwx`/`nx_stack`) and 4 KiB page accounting parsed from the built binary, `--opt-notes` optimizer proof hit/miss counts, static stack depth, bloat top-10 and safety trust boundaries in one JSON scorecard (`max_bytes`/`max_stack_bytes` ceilings; `forbid_unsafe` default true). Builds into a deleted temp dir, never executes the artifact, and remains available under `SWEAT_MCP_READ_ONLY=1`. |
| `sweat_run` | Build and run a program, optionally in `release` mode. |
| `sweat_bench` | Run benchmarks, optionally with `filter`. |
| `sweat_api_check` | Extract a public API snapshot as JSON. |
| `sweat_safety_audit` | Report explicit trust boundaries, optionally in `strict` mode. |
| `sweat_doc` | Generate Markdown API documentation in memory. |

Set `verify_contracts:true` on `sweat_check` or `sweat_gate` to verify contracts
during the compiler check. This option bypasses the ordinary check cache
and works without `SWEAT_MCP_EXEC`. For a whole workspace, pass
`workspace:true` and its root `path` to `sweat_check`. Shared findings
appear once. A workspace with no contracts returns zero counts and an
empty clause list. A type error prevents a complete report.
`sweat_check` returns `contracts` with per-clause results and available
counterexamples. The gate summarizes `proved`, `refuted` and `residual` counts
in `stages.check.contracts`. A refutation produces `E1910` and stops the gate.
Residual clauses remain unproved and do not fail the check.

Set `max_allocs` on `sweat_test` or `sweat_gate` to limit heap allocations
per native unit test. Use `max_allocs:0` to require allocation-free tests.
This requires `SWEAT_MCP_EXEC=1` and the built-in allocator. Omit the limit
when listing tests. A failed test reports `reason: "allocation_limit"` and
the first disallowed `allocation_attempt`. The gate reports the limit in
`stages.test.maxAllocs`. The test and sanitizer stages use that limit; the
gate rejects combining it with `race`, matching the CLI. Leak checks remain
independent.

Set `max_stack_bytes` on `sweat_gate` to run `sweat stack-depth` after the
release build and enforce a static worst-case call-stack ceiling in bytes
(1..67108864). The gate passes the same feature selection to the analyzer,
which models the host release target. The result appears in
`stages.stackDepth` with `ok`, `maxStackBytes` and `limit`; a failed ceiling
adds a `stack depth check failed` entry to `failures`.

Set `mode` on `sweat_simulate` or `simulate_mode` on `sweat_gate` to match the
model. Use `simulate` for a `Model` and either `bfs` or `trace` for a `StateModel`.
Both tools preserve counterexamples and incomplete runs as JSON reports.
If the program emits plain text or reports a different operation, the server
returns a diagnostic and skips publishing any HTML or trace files.

For faster repeated builds, leave `incremental` enabled. The server uses the
local compiler cache when available. Set `incremental:false` for a fresh build.
When cross-compiling, pass a canonical `target` to `sweat_build`.

| Target | Options |
|---|---|
| `x86_64-linux`, `aarch64-linux` | Also supported by `sweat_asm` and `sweat_bloat`. |
| `macos-aarch64`, `windows-x64` | Set `desktop_runtime:true` for the desktop runtime. This option also applies to `sweat_check` and `sweat_lint`. |
| `ios-arm64`, `ios-simulator-arm64` | Set `emit_obj:true` for an object to link with the Apple SDK. |
| `uefi-x64`, `wasm32` | Use the target's entry point and runtime requirements. |

### Code inspection

For `sweat_effect_set`, `sweat_failure_points`, `sweat_callers`,
`sweat_callees` and `sweat_impact`, supply the function name as `symbol`.
Use `module.function` to select one module when several define the same name.

For a smaller impact report, pass a positive integer `limit` to `sweat_impact`
or run `sweat query impact PATH SYMBOL --limit N`. This returns at most N rows
in breadth-first order. Each row has a `distance` counting resolved calls
from a matching function (zero), including implicit cleanup calls. A top-level
`truncated` flag indicates whether additional rows exist. The limit bounds
the report, and the compiler still indexes the call graph. Omit the limit
for the original fields and declaration order.

| Tool | Use |
|---|---|
| `sweat_inspect` | Read modules, types, symbols, effects and concrete struct layouts with byte offsets, sizes, alignment and padding. |
| `sweat_outline` | List declarations in a file or package. |
| `sweat_hash` | Compute SHA-512 hashes, optionally for one `symbol`. |
| `sweat_effect_set` | Find effects of a function named by `symbol`. |
| `sweat_failure_points` | Locate failure sites in a function. |
| `sweat_callers` | Find callers of a function. |
| `sweat_callees` | Find functions called by a function. |
| `sweat_impls` | List implementation blocks, optionally filtered by `symbol`. |
| `sweat_expand` | Inspect generated code, optionally for an `item`. |
| `sweat_asm` | Read disassembly, optionally for a `symbol`. Use `strip=true` to see the code selected by `build --strip`. |
| `sweat_bloat` | Analyze binary size, optionally grouped with `by_module`. |

### OCI images and motion

Use `path` for input and `output` for a new destination. Check for
[spack](../../apps/spack/README.md) or [smotion](../../apps/smotion/README.md)
with `sweat_tools` first. For OCI output choose a layout directory or
a `.tar` file. Use the directory form for inspection. Set `platform` to
`linux/amd64` or `linux/arm64` to match the binary you built.

For previews, choose `backend` of `vulkan` or `cpu`. The CPU preview omits
scene layers. To locate built-in shaders from outside the source tree, set
`SWEAT_MOTION_DIR` to the full path of `packages/sweat-motion`. Media tools
need the corresponding codecs and rendering support on the host.

| Tool | Use |
|---|---|
| `sweat_spack_inspect` | Verify an OCI image and return its runtime configuration. |
| `sweat_spack_pack` | Package a compiled executable as an OCI image with optional `tag` and `platform`. |
| `sweat_spack_build` | Build an OCI image from a local context directory with the offline Dockerfile runner. |
| `sweat_motion_probe` | Read video dimensions, frame rate, duration and codec. |
| `sweat_motion_inspect` | Measure clipping, contrast and movement in a video. |
| `sweat_motion_beats` | Extract beat times from audio. |
| `sweat_motion_preview` | Render a 960×540, 30 fps `.mp4` from a scene file without a contact sheet. |

## Resources

Read `sweat://guide/llms` for the compact guide, `sweat://guide/full` for
the complete reference, `sweat://dictionary/json` for structured lookup
`sweat://spec/grammar` for the grammar, and `sweat://architecture/bits` for the
bit-complete binary/type/optimizer architecture. The [agent page](https://sweat.sh/agent/)
links to the same reference files over HTTPS.

## Built-in compiler server *(deprecated)*

`sweat mcp` is deprecated and prints a warning to stderr on startup. Use
`sweat-mcp` for MCP integrations (it wraps all 10 tools plus 42 more and
five reference resources) or `sweat query` for direct CLI queries.

For backwards compatibility, set the client command to `sweat` (or
`sweat.exe`) and the argument list to `["mcp"]`. Use paths relative to
the project directory, such as `examples/hello`.
This server provides `sweat/diagnostics`, `sweat/outline`, `sweat/hash`,
`sweat/effect_set`, `sweat/failure_points`, `sweat/callers`, `sweat/callees`,
`sweat/impls`, `sweat/inspect` and `sweat/format`.

## Source navigation and guarded changes

Set `SWEAT_MCP_READ_ONLY=1` before starting the server for an inspection
session. Discovery and dispatch share a reduced catalog. The server omits
write, build and execution workflows, including `sweat_edit`, and disables
incremental check writes. This mode still allows rename previews. It does
not constrain compiler reads to the write root.

| Tool | Input and result |
|---|---|
| `sweat_symbol_at` | Supply `path`, `line` and `character` to retrieve a definition and hover information. |
| `sweat_references` | Use the same position to find occurrences including the declaration. |
| `sweat_rename` | Add `new_name` to preview a project-wide LSP WorkspaceEdit. No files are changed. |
| `sweat_ast` | Supply a file or package path for flat syntax nodes, names and byte ranges. Node slots correspond to [the compiler AST](../../compiler/src/ast.swt). |
| `sweat_impact` | Supply `path` and a function `symbol` to list matching functions, transitive callers and tests with their package and module. Optional `limit` returns the nearest matches first. |
| `sweat_edit` | Supply a `.swt` path, the entire `expected` source and the entire `replacement` source. The default is a preview. Set `apply` to true for an atomic file replacement under `SWEAT_MCP_ROOT`. |
| `sweat_skills` | List the bundled names and version or pass `name` to read a [skill](../../docs/DEVELOPMENT_WORKFLOWS.md#install-agent-skills). |

Positions use zero-based lines and UTF-16 columns. Impact analysis follows
the static call graph and includes all functions matching a bare name.
For example, in a module named `demo` the request below returns references
for the symbol at the indicated position.

```json
{"name":"sweat_references","arguments":{"path":"src/main.swt","line":4,"character":12}}
```

The edit operation checks the source immediately before writing. An exact
match is required, including line endings. On mismatch, reread the file and
review the new diff. This check does not lock out competing writers.
