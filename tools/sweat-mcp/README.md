# Sweat MCP servers

Choose the stdio server for your task. On macOS and Windows, configure
both servers to combine the offline reference with live compiler queries.

| Server | Host | Tools | Purpose |
|---|---|---:|---|
| `sweat-mcp` | Linux | 42 | Dictionary, SDK discovery, compiler workflows, OCI images and motion |
| `sweat-mcp` | macOS and Windows | 8 | Dictionary, SDK discovery and command summaries |
| [`sweat mcp`](#built-in-compiler-server) | All SDK hosts | 10 | Compiler queries and formatting |

The standalone server also provides four reference resources on every host.

## Set up the standalone server

With a [Sweat SDK](https://sweat.sh/downloads/), keep the extracted
directory together with `bin/` beside `docs/`. Set the client command to
the absolute path of `bin/sweat-mcp` or `bin/sweat-mcp.exe` on Windows.
Start in a trusted project. Set `SWEAT_DOCS_DIR` to override the `docs`
directory containing `agent/dictionary.json`.

### Linux source builds and workflows

From the [source release](https://github.com/taserob/sweat-lang/releases/tag/v1.0.0),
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

On Linux, call `sweat_verify` with a file or package inside the project
root. Omit `targets` to build for both Linux architectures and WebAssembly,
starting with the host architecture. To select specific targets, supply
between one and eight distinct [target names](#project-workflows-on-linux).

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
[manifest](../../docs/agent/mcp.json) lists Linux operations in `tools`,
macOS and Windows operations in
`desktop_tools`, built-in queries in `compiler_tools` and the four resource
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
| `sweat_tool_help` | Get a command summary by `name`. Linux returns live usage for most commands. |

### Project workflows on Linux

Supply `path` for a file or package unless indicated. When supported,
`features` is a comma-separated string and `no_default_features` is a boolean.

| Tool | Use |
|---|---|
| `sweat_doctor` | Check the host toolchain and cache. Takes no arguments. |
| `sweat_init` | Create a new project directory with the `hello`, `cli`, `lib` or `service` template. |
| `sweat_tree` | Inspect the dependency tree. |
| `sweat_check` | Check types, borrows and effects. Accepts inline `source` or `path`. |
| `sweat_diagnostics` | Request structured compiler diagnostics for a path. |
| `sweat_lint` | Check lint policy, optionally with `deny_warnings`. |
| `sweat_fix` | Preview compiler fixes, then set `apply:true` to write them. |
| `sweat_format` | Format inline `source` or a path. Use `check:true` for verification. |
| `sweat_build` | Build temporarily or save to a new `output`. Options include `release`, `strip`, `target` and `emit_obj`. |
| `sweat_verify` | Compile for multiple targets and compare sizes and diagnostics without executing code. |
| `sweat_test` | Discover tests with `list:true` on a package or file, or run tests with optional `filter`. |
| `sweat_run` | Build and run a program, optionally in `release` mode. |
| `sweat_bench` | Run benchmarks, optionally with `filter`. |
| `sweat_api_check` | Extract a public API snapshot as JSON. |
| `sweat_safety_audit` | Report explicit trust boundaries, optionally in `strict` mode. |
| `sweat_doc` | Generate Markdown API documentation in memory. |

For faster repeated builds, leave `incremental` enabled. The server uses the
local compiler cache when available. Set `incremental:false` for a fresh build.
When cross-compiling, pass a canonical `target` to `sweat_build`.

| Target | Options |
|---|---|
| `x86_64-linux`, `aarch64-linux` | Also supported by `sweat_asm` and `sweat_bloat`. |
| `macos-aarch64`, `windows-x64` | Set `desktop_runtime:true` for the desktop runtime. This option also applies to `sweat_check` and `sweat_lint`. |
| `ios-arm64`, `ios-simulator-arm64` | Set `emit_obj:true` for an object to link with the Apple SDK. |
| `uefi-x64`, `wasm32` | Use the target's entry point and runtime requirements. |

### Code inspection on Linux

| Tool | Use |
|---|---|
| `sweat_inspect` | Read module, type, symbol and effect metadata. |
| `sweat_outline` | List declarations in a file or package. |
| `sweat_hash` | Compute SHA-512 hashes, optionally for one `symbol`. |
| `sweat_effect_set` | Find effects of a function named by `symbol`. |
| `sweat_failure_points` | Locate failure sites in a function. |
| `sweat_callers` | Find callers of a function. |
| `sweat_callees` | Find functions called by a function. |
| `sweat_impls` | List implementation blocks, optionally filtered by `symbol`. |
| `sweat_expand` | Inspect generated code, optionally for an `item`. |
| `sweat_asm` | Read disassembly, optionally for a `symbol`. |
| `sweat_bloat` | Analyze binary size, optionally grouped with `by_module`. |

### OCI images and motion on Linux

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
and `sweat://spec/grammar` for the grammar. The [agent page](https://sweat.sh/agent/)
links to the same reference files over HTTPS.

## Built-in compiler server

Set the client command to `sweat` (or `sweat.exe`) and the argument list
to `["mcp"]`. Use paths relative to the project directory, such as
`examples/hello`.
This server provides `sweat/diagnostics`, `sweat/outline`, `sweat/hash`,
`sweat/effect_set`, `sweat/failure_points`, `sweat/callers`, `sweat/callees`,
`sweat/impls`, `sweat/inspect` and `sweat/format`. Use the standalone
server for dictionary resources and SDK discovery, plus build workflows
on Linux.
