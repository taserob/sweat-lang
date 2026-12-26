# Sweat MCP servers

Connect the standalone server to a trusted project and call
`sweat_onboarding` with `{}`.
The [signed SDK](https://sweat.sh/downloads/) includes its own reference.

| Server | Host | Tools | Purpose |
|---|---|---:|---|
| `sweat-mcp` | All SDK hosts | 66 | Onboarding, dictionary, source edits, compiler workflows, model checking, lightweight `sgit` worktrees, `sgpu` shaders/renders, `seval` suites, OCI images and motion |
| [`sweat mcp`](#built-in-compiler-server-deprecated) *(deprecated)* | All SDK hosts | 10 | Legacy compiler-only subset; use `sweat-mcp` or `sweat query` |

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

```json
{
  "mcpServers": {
    "sweat": {
      "command": "/absolute/path/to/bin/sweat-mcp",
      "args": []
    }
  }
}
```

To check the SDK without a client, open the extracted directory on Linux
or macOS and use a new project name:

```sh
./bin/sweat-mcp --call sweat_onboarding
./bin/sweat-mcp --call sweat_init '{"path":"agent_demo","template":"cli"}'
./bin/sweat-mcp --call sweat_check '{"path":"agent_demo"}'
./bin/sweat-mcp --call sweat_build '{"path":"agent_demo"}'
./bin/sweat-mcp --call sweat_gate '{"path":"agent_demo"}'
```

On Windows, use `.\bin\sweat-mcp.exe` in PowerShell. Pass JSON on
standard input to preserve its quotes, for example:

```powershell
.\bin\sweat-mcp.exe --call sweat_onboarding
'{"path":"agent_demo","template":"cli"}' | .\bin\sweat-mcp.exe --call sweat_init -
'{"path":"agent_demo"}' | .\bin\sweat-mcp.exe --call sweat_check -
'{"path":"agent_demo"}' | .\bin\sweat-mcp.exe --call sweat_build -
'{"path":"agent_demo"}' | .\bin\sweat-mcp.exe --call sweat_gate -
```

Expect `compiler.available: true`, an empty diagnostics array and a
temporary build with `output: null`. With execution disabled, the gate
reports `stages.test.discovered: 2` and `stages.test.executed: false`.
Run `sweat test agent_demo` with the SDK compiler to execute both tests.

### Linux source builds and workflows

From the root of a trusted Linux x86-64 checkout, try the server without a
client. Choose a new directory name for `reports`:

```sh
make bootstrap sweat-mcp
build/sweat-mcp --call sweat_onboarding
build/sweat-mcp --call sweat_init '{"path":"reports","template":"cli"}'
build/sweat-mcp --call sweat_check '{"path":"reports"}'
build/sweat-mcp --call sweat_build '{"path":"reports"}'
```

`sweat_init` creates `reports/sweat.json` and `reports/src/main.swt`.
The check should return an empty diagnostics array. The build reports
its size and discards the temporary executable. Run
`./build/sweat-stage2 test reports` to execute both tests locally.

Use this configuration with a client running from the repository root.
For another working directory, use an absolute server path. To build the
optional companions, use `make spack` on Linux and `make smotion` on
x86-64 Linux.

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
  `{"name":"spack"}` for a command's usage. The [70 SDK commands](../README.md#sdk-command-index)
  include utilities without dedicated MCP operations. The server exposes
  specific operations and help, with no general shell interface.
- **Isolate parallel edits with `sgit` worktrees.** When `sgit` is
  installed beside `sweat-mcp`, call `sweat_sgit_worktree_create` to
  create a lightweight copy-on-write checkout (Btrfs/XFS `FICLONE`
  reflink, hardlink to a shared read-only base tree, or Linux
  `overlayfs`), inspect with `sweat_sgit_worktree_list` and
  `sweat_sgit_worktree_status` (both available in read-only mode),
  pass `worktree` directly to `sweat_check`, `sweat_lint`,
  `sweat_test`, `sweat_build` or `sweat_gate`, then commit with
  `sweat_sgit_worktree_commit` and remove with `sweat_sgit_worktree_remove`.
- **Inspect shaders, render GPU frames, and run evaluations.** Use
  `sweat_gpu_doctor` and `sweat_gpu_reflect` (read-only) plus
  `sweat_gpu_render` (`SWEAT_MCP_EXEC=1`) when `sgpu` is installed, and
  `sweat_eval_list` / `sweat_eval_compare` (read-only) plus `sweat_eval_run`
  (`SWEAT_MCP_EXEC=1`) when `seval` is installed.
- **Start with a preview.** `sweat_fix` previews edits unless `apply` is
  true. Add `lint:true` to include style fixes. For path-based `sweat_format`, specify `check:true` to avoid
  writing files. A build without `output` discards its temporary binary.
- **Keep execution off by default.** Only set `SWEAT_MCP_EXEC=1` in the
  server environment for trusted projects. This enables program execution,
  test execution, benchmarks, Dockerfile builds and motion previews.
  Listing tests with `list:true` works without this setting.
- **Choose a working directory.** Unset or empty `SWEAT_MCP_ROOT` uses the
  server working directory as the write root. A whitespace-only value, or
  one that does not resolve to an existing directory, is invalid: confined
  writes and builds fail and onboarding reports `ok:false`. The root
  restricts edits, build destinations and SDK operation paths. Relative
  paths resolve from the working directory. Compiler reads may reach
  outside the root. Run the server only with trusted tools and inputs.
- **Choose a compiler.** Any nonempty `SWEAT_BIN` pins one trusted
  executable (use an absolute path) and disables fallback search. If it is
  not an executable file, compiler calls and `sweat` SDK discovery/help are
  unavailable and onboarding reports blocking `compiler_bin_invalid` with
  `compiler:{available:false,name:null,source:"none"}`. Unset or empty it
  to search beside the server (`sweat-stage2`, `sweat-stage3`,
  `sweat-stage1`, then `sweat`) and then on `PATH` (`sweat` only).
  Onboarding never runs the compiler; it reports the metadata check made
  when the server discovered it. Use the inline check in `nextCalls` to
  verify that the compiler actually runs.

## Start here: `sweat_onboarding`

A newly connected agent should make one `sweat_onboarding` call (no
arguments) before anything else:

```json
{"name":"sweat_onboarding","arguments":{}}
```

The reply is a single JSON preflight report computed in-process: the
onboarding call itself spawns no subprocess, reads no file contents to
classify the project (only metadata and link checks for the working
directory, `sweat.json`, `src`, `src/main.swt`, the write root and the
installed SDK binaries beside the server), writes nothing, and returns no
filesystem paths or environment values — only classifications. A
`package_candidate` below is **not** a confirmed package: confirm the
layout first, because onboarding never reads `sweat.json`. It reports:

- `server` — name, version (the same version as the MCP `initialize`
  reply), protocol version (the same constant `initialize` returns),
  visible tool count and resource count.
- `policies` — whether `SWEAT_MCP_READ_ONLY=1` / `SWEAT_MCP_EXEC=1` are in
  effect; `writeRootConfigured` (the raw `SWEAT_MCP_ROOT` string is
  nonempty, so a whitespace-only value counts as configured),
  `writeRootValid`, and `writeRootSource` (`SWEAT_MCP_ROOT`, or
  `working_directory` when unset/empty), plus whether `SWEAT_BIN` is
  nonempty and whether `SWEAT_DOCS_DIR` / `SWEAT_MCP_OUTPUT_LIMIT` are
  nonblank (without exposing their values). Writes are always confined
  to that root.
- `compiler` — whether a compiler was found and how it was selected
  (`SWEAT_BIN`, bundled beside the server, or `PATH`; `none` with a `null`
  name when missing or the pin is invalid), naming only the well-known
  `sweat`/`sweat-stage1`–`sweat-stage3` executables, otherwise `custom`.
- `project` — `{detected, kind, target, workingDirectoryInRoot, eligible}`.
  `kind` is `package_candidate` only when `sweat.json` is a regular,
  non-link file and `src/main.swt` is a regular, non-link file reached
  through a non-link `src`; `unsupported` when a manifest exists (including
  a linked one) but that shape cannot be confirmed — a workspace, library
  package, custom `src` directory, missing entry point, or any linked
  component; and `none` when there is no manifest at all (the directory
  need not be empty). Because no file contents are read, even a workspace
  that happens to contain `src/main.swt` is only a candidate. `target` is
  `"."` only for a candidate whose working directory is inside a valid
  root, otherwise `null`. `eligible` additionally requires an available
  compiler and read-only mode off; execution permission is not required.
- `docs` — which bundled resources (dictionary, primer, full reference,
  grammar, architecture) are present, with their URIs.
- `sdk` — the SDK command catalog size, which commands are installed, and
  the `spack`/`smotion` companion flags that gate the OCI and motion tools
  (the same availability `sweat_tools` reports).
- `workflows` — every visible tool partitioned into `discovery`, `source`
  (`sweat_read`), `compiler`, `build`, `writes`, `execution` and `sdk` categories, derived
  from the catalog's registered command routing (unknown commands land in
  `unclassified`, never in discovery). Each category carries a `state`
  (`available`, `requires_exec`, `hidden_read_only`, `root_invalid`,
  `unavailable`, `partial`, `discovery_only`, …) matching the effective
  policy combination — e.g. read-only hides execution tools even with
  `SWEAT_MCP_EXEC=1`, and a missing compiler makes execution unavailable
  regardless of the exec flag. The execution note spells out the partial
  modes that work without exec (`sweat_test list=true`; `sweat_gate`
  without race/sanitize/simulate/or any `max_*` budget, with test
  discovery). In
  read-only sessions the hidden categories are empty and onboarding itself
  remains available.
- `nextCalls` — exact, verbatim-runnable calls that are safe without
  confirming anything about the working directory, and never include a
  call aimed at it: `sweat_guide` (the primer, or `{topic:"syntax"}` from
  the dictionary when the primer file is missing), `sweat_tools` with
  `available_only:true`, and — only when a compiler is available —
  `sweat_doctor` and an inline-source `sweat_check` smoke test. Each entry
  appears only when its tool is visible in the current catalog.
- `packageCalls` — a separate list to use **only after confirming** that
  `sweat.json` really names an individual package using `src` (for a
  workspace, select a member instead; for a custom source directory, use
  its entry point): `sweat_read` on `src/main.swt` for a candidate inside
  the root, plus — only when `project.eligible` — `sweat_build` on `"."`
  with `incremental:false` (no retained artifact, no cache) and
  `sweat_test` on `"."` with `list:true`. So read-only mode or a missing
  compiler leaves at most the `sweat_read` suggestion, and the list is
  empty for invalid roots, working directories outside the root,
  no-manifest directories, and unsupported layouts.
- `guidance` — at most one entry, separate from any call: `confirm_package`
  whenever `packageCalls` is nonempty; otherwise `empty_workspace` for a
  no-manifest directory inside a valid root with a compiler available and
  `sweat_init` visible (suggesting a named new package; onboarding creates
  nothing); otherwise `unsupported_project` for an unsupported layout
  inside a valid root. Other combinations (outside the root, read-only
  with nothing to confirm, no compiler) yield no guidance — see
  `remediation` instead.
- `remediation` — actionable fixes for whatever is missing or gated:
  `compiler_bin_invalid` (blocking, a nonempty but unusable `SWEAT_BIN`
  pin) versus `compiler_missing` (blocking, no pin and none found), an
  invalid write root (`root_invalid`, blocking) versus a working directory
  outside a valid root (`root_mismatch`, warning), incomplete docs, exec
  disabled, read-only mode, or missing `spack`/`smotion`. Top-level `ok`
  is false only when no compiler is available or the write root is invalid.

## Check a project and package its binary

These are consecutive MCP `tools/call` parameter objects for the source
checkout. Use new output paths and an existing parent directory. Inspect
the diagnostics and resolve any errors before building.

```json
[
  {"name":"sweat_check","arguments":{"path":"examples/hello","structured":true}},
  {"name":"sweat_lint","arguments":{"path":"examples/hello","structured":true}},
  {"name":"sweat_build","arguments":{"path":"examples/hello","release":true,"strip":true,"output":"build/hello-mcp"}},
  {"name":"sweat_spack_pack","arguments":{"path":"build/hello-mcp","output":"build/hello-mcp.oci","tag":"hello:local"}},
  {"name":"sweat_spack_inspect","arguments":{"path":"build/hello-mcp.oci"}}
]
```

With `structured:true`, `sweat_check` and `sweat_lint` return one JSON
object with `ok` and a `diagnostics` array, including source spans and
available fixes. Compiler failures also set the MCP `isError` flag. A clean
result has an empty array. By default, diagnostics use the CLI's JSON lines.

`sweat_build` returns the artifact size in `bytes` before publication or
cleanup. `target` is the requested target or, for a default build, the
native target identified from its header (`null` if unrecognized).
`output` is the saved path or `null` for a temporary build.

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

For a native CLI that calls `std.env.arg_view`, set
`"targets":["x86_64-linux","aarch64-linux"]`. WebAssembly lacks this
intrinsic; including `wasm32` reports `E1401`.

## Check a CLI's output and exit code

In a trusted workspace with `SWEAT_MCP_EXEC=1`, try this call with the
`cli_tests` recipe saved as `pair.swt`:

```json
{"name":"sweat_run","arguments":{"path":"pair.swt","args":["=2"],"structured":true}}
```

The tool returns `{"ok":false,"exit_code":2,"stdout":"","stderr":"missing key\n"}`.
Inspect `ok` for every structured call. A completed `sweat run` reports
its status as data, including a panic (101) or a compilation failure
(1, with diagnostics on stderr). A program can also exit with those codes.
Timeouts, invalid requests and launch failures remain tool errors.

Capture is per stream, drains both pipes concurrently past the caps (so a
chatty child cannot deadlock on a full stderr pipe), and — for structured
`run` — preserves whitespace and stream boundaries. `SWEAT_MCP_OUTPUT_LIMIT`
is honored only where a tool asks for it: a trimmed unsigned value,
empty/unparseable falls back to that call's default (64 KiB for short
replies, 2 MiB for large reports), clamped to 64 KiB–8 MiB. It does not
raise every stream: most calls keep a fixed 64 KiB stderr cap — including
`run`, whose stdout cap is the configured large limit — while
`sweat_bit_audit`'s `--opt-notes` build applies the configured large limit
to both streams. Overflow is discarded; the retained text then ends with
`\n... [truncated]` (any partial UTF-8 character at the cut is dropped),
and invalid UTF-8 replaces the affected stream with
`invalid UTF-8 in compiler output`. The structured `run` JSON carries no
truncated/valid flag, so treat those markers as the only signal. Omit
`structured` for stdout-then-stderr merged, trimmed output and a tool
error on nonzero exit.

Report stages below parse one designated stream and fail closed rather
than pass on a cut-off report: a `--verify-contracts` report, a simulation
report, and the gate's test summary are read from stdout (diagnostics
usually arrive on stderr), as are the audit's stack-depth, bloat and
safety JSON reports; optimizer notes are scanned on both streams of the
audit build. If a needed report is truncated or malformed, the stage
reports failure with the partial text as diagnostics — never treat a
marker-suffixed report as complete evidence.

## Tool reference

Use MCP `tools/list` for the full input schemas. The
[manifest](../../docs/agent/mcp.json) lists standalone operations in `tools`,
built-in queries in `compiler_tools` and the five resource
URIs in `resources`.

### Language and SDK discovery on every host

| Tool | Use |
|---|---|
| `sweat_onboarding` | First-call preflight: version, policies, compiler/SDK availability, accessible workflows, safe `nextCalls`, conditional `packageCalls` (confirm the layout before using them) and remediation. Runs nothing and leaks no paths. |
| `sweat_guide` | Get a primer or request `syntax`, `pitfalls`, `types`, `attributes`, `cli`, `testing`, `workspaces` or `architecture`. `testing` includes a complete CLI with inline tests, also available as `sweat_recipe` with `name:"cli_tests"`. |
| `sweat_list_modules` | Find standard library modules, optionally by `category`. |
| `sweat_module` | Get public signatures by module `name`. Use `compact:true` for a list of names, then `sweat_search` with the `module` filter to look up a function or method. |
| `sweat_search` | Search symbols, recipes, diagnostics and CLI entries with `query`. Try `std.proc.exit`, `Map.get`, `parse integer` or `exit process code`. An exact name ranks first. Multiword queries match every significant word, in any order; use `kind` or `module` to narrow results. Up to 4,096 bytes and 64 words, including parts of dotted names. |
| `sweat_explain` | Look up a diagnostic `code`, or use `list` for the index. |
| `sweat_recipe` | Request a runnable example by `name`, or use `list`. |
| `sweat_tools` | Search the SDK command catalog with `query` and filter with `available_only`. |
| `sweat_tool_help` | Get a command summary by `name`. The server returns live usage for most commands. |

### Project workflows

Use the argument keys advertised by `tools/list`. An unknown key returns
JSON-RPC `-32602` before the handler can change files or run a command.
Supply `path` for a file or package unless indicated. When supported,
`features` is a comma-separated string and `no_default_features` is a boolean.

| Tool | Use |
|---|---|
| `sweat_doctor` | Check the host toolchain and cache. Project information refers to the server working directory. Takes no arguments. |
| `sweat_init` | Create a new project with the `hello`, `cli`, `lib`, `service`, `api-sqlite`, `cli-stream` or `verified-model` template. Keep the reported module declaration in the indicated source file. |
| `sweat_tree` | Inspect the dependency tree. |
| `sweat_check` | Check types, borrows and effects. Accepts inline `source` or `path`, with optional `verify_contracts`. |
| `sweat_diagnostics` | Request structured compiler diagnostics for a path. |
| `sweat_lint` | Check lint policy, optionally with `deny_warnings` and `strict_security` (`L2220`–`L2222`). |
| `sweat_fix` | Preview compiler fixes, then set `apply:true` to write them. Opt in to style fixes with `lint:true` (CLI `sweat fix --lint`). |
| `sweat_format` | Format inline `source` or a path. Use `check:true` for verification. |
| `sweat_build` | Build temporarily or save to a new `output`. Options include `release`, `strip`, `target` and `emit_obj`. `strip` omits DWARF and retains ELF symbols. |
| `sweat_verify` | Compile for multiple targets and compare sizes and diagnostics without executing code. |
| `sweat_test` | Discover tests with `list:true` on a package or file, or run tests with optional `filter`, `check_leaks`, `report_allocs` (Linux), the per-test budgets `max_allocs`, `max_alloc_bytes`, `max_peak_bytes` and `max_copy_bytes`, and `replay` for a bounded `swtr1` failure-report token. |
| `sweat_simulate` | Run a simulation model (`mode`: `simulate`, `bfs` or `trace`) and return structured JSON reports (`max_states`, `max_depth`, `jobs`, `check_deadlock`, `trace_file`, `strict_state`, `plant_bug`, `save_trace`, `html`). |
| `sweat_gate` | One-shot verification scorecard: `check` + `lint` (security lints `L2220`–`L2222` are always counted; `strict_security`/`deny_warnings` deny warnings) + `safety-audit` + `test --check-leaks` (when `SWEAT_MCP_EXEC=1`, else discovery) + optional `race`/`sanitize`/`simulate_mode` + stripped release build (`max_bytes` ceiling) + optional static stack-depth ceiling (`max_stack_bytes`) + optional multi-target `verify`. |
| `sweat_bit_audit` | Bit-complete audit: exact struct/enum layouts with padding waste %, stripped-release ELF security (`pie`/`zero_interp`/`zero_rwx`/`nx_stack`) and 4 KiB page accounting parsed from the built binary, `--opt-notes` optimizer decisions and emitted subscript checks (check `optimizer_proofs.complete`/`truncated`/`skipped` before using the counts), static stack depth, bloat top-10 and safety trust boundaries in one JSON scorecard (`max_bytes`/`max_stack_bytes` ceilings; `forbid_unsafe` default true). Builds into a deleted temp dir, never executes the artifact, and remains available under `SWEAT_MCP_READ_ONLY=1`. |
| `sweat_run` | Build and run a trusted program, optionally in `release` mode. Supply `args` as an array of strings, e.g. `{"path":"report","args":["--top","2","A B"]}`. The server puts them after `--` with no shell, preserving empty strings and flags. Up to 128 arguments, 4,096 bytes each, 32,768 bytes total; NUL is rejected. On Windows the entire command must also fit the native 32 KiB buffer with room for quoting. Set `structured:true` for [exit status and separate streams](#check-a-clis-output-and-exit-code). |
| `sweat_bench` | Run benchmarks, optionally with `filter`. |
| `sweat_api_check` | Extract a public API snapshot as JSON. |
| `sweat_safety_audit` | Report explicit trust boundaries, optionally in `strict` mode. |
| `sweat_audit` | Fail-closed native permission report (`audit --native-review`): transitive capability, package chain, call site, required/declared effects and dynamic-load resolution per finding, checked against `native_grants` and an optional final `link_receipt` (`require_link_receipt:true` fails closed without one). `advisories` is required; all file arguments stay under `SWEAT_MCP_ROOT`. Available under `SWEAT_MCP_READ_ONLY=1`. Evidence only, never authentication. |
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

In `sweat_bit_audit`, `binary.bytes` is the measured release artifact for the
requested features. The `bloat` section comes from separate builds with default
features: `file_bytes`, `text_bytes`, symbols and sections describe the
unstripped build, while `stripped_bytes` measures the build without DWARF.

Read `optimizer_proofs` as evidence with three distinct states, not as
plain counters. `total` counts only applied plus declined optimizer
decisions (`missed` is an alias for `declined`; `by_pass` and up to ten
`declined_notes` break them down), while `bounds_checks` separately counts
emitted native subscript checks (`count`, validated for every record) and
lists up to ten sampled locations (`sites`, with `fn`, `file`, one-based
`line` and `column`; sites can repeat or belong to a fallback). This covers
built-in subscript branches on Linux x86-64 and AArch64; see
[optimizer evidence](../../docs/PERFORMANCE.md#optimizer-evidence) for
exclusions.

- **Skipped** — a library-only package (`src/lib.swt` without
  `src/main.swt`) skips the executable build: `skipped:true`,
  `complete:false`, `truncated:false`, zero counts and
  `bounds_checks:null` (with `binary`/`bloat` skipped for the same reason).
  That means *not measured*, not "zero checks emitted".
- **Complete** — `complete:true` only for a successful audit build whose
  stdout and stderr were neither truncated nor invalid UTF-8 and whose
  every optimizer note parsed and validated, including bounds-check
  evidence beyond the ten sampled sites.
- **Incomplete/truncated** — any truncation sets `truncated:true` and
  `complete:false` with a `optimizer report truncated` failure (raise
  `SWEAT_MCP_OUTPUT_LIMIT` or inspect `--opt-notes` directly); a malformed
  or invalid note on an otherwise successful build leaves
  `truncated:false` but still `complete:false` with an
  `optimizer report contains invalid data` failure. Either way the counts
  cover only the notes retained, and the audit's top-level `ok` is false
  even when the binary itself built and passed its ELF checks.

A failed `sweat_test` returns a tool error with the compiler's test summary.
For direct integer and boolean comparisons, read the optional
`tests[].assert_values` object (`left`, `op`, `right`, all strings) and
the panic location in `output`.

A failing property test that announces its shrunk record (the property
package's `announce_record`) also gets a bounded `tests[].replay` object:
the `swtr1` token plus test identity, schedule fingerprint, generator,
seed and the embedded `swpr1` record. Pass the token back as
`sweat_test` `replay` to re-run only that test in a clean process. It
requires `SWEAT_MCP_EXEC=1`, is rejected with `list:true` (discovery stays
execution-free), and stale schedules or test identities reject before any
test executes; the property package rejects stale generators inside the
replay. Repeat the original `filter`/shuffle selection so the schedule
matches.

On Linux, call `sweat_test` with `{"path":".","report_allocs":true}` to
measure heap allocations before setting a budget. Each measured test
has an `allocations` integer, including zero, plus the reported byte
counters (`alloc_bytes`, and `peak_bytes`/`copy_bytes` when the compiler
reports them). An absent field means the count was unavailable. See
[test allocation reporting](../../docs/TEST_ALLOCATIONS.md) for the scope
of the counter and the normal-return requirement.

To locate the work behind a budget overrun, set `report_alloc_sites:true`
on `sweat_test` or `sweat_gate` in a trusted Linux project with
`SWEAT_MCP_EXEC=1`. Read `alloc_sites` for source locations and costs.
Site zero collects work without a known location. Limits apply to the
whole test or to an operation inside `alloc_scope_begin`/`alloc_scope_end`.
Site reporting cannot run during discovery, race checks or sanitization.

Set `max_allocs` on `sweat_test` or `sweat_gate` to limit heap allocations
per native unit test. Use `max_allocs:0` to require allocation-free tests.
This requires `SWEAT_MCP_EXEC=1` and the built-in allocator. Omit the limit
when listing tests. A failed test reports `reason: "allocation_limit"` and
the first disallowed `allocation_attempt`. The gate reports the limit in
`stages.test.maxAllocs`. The test and sanitizer stages use that limit; the
gate rejects combining it with `race`, matching the CLI. Leak checks remain
independent.

Three byte budgets follow the same shape (0..9223372036854775807, reported
in the gate as `maxAllocBytes`, `maxPeakBytes` and `maxCopyBytes` in
`stages.test` next to `maxAllocs`):

- `max_alloc_bytes` caps the cumulative requested bytes (`alloc_bytes`)
  per native unit test; `max_alloc_bytes:0` forbids requested bytes.
- `max_peak_bytes` caps the peak live allocator payload capacity after
  rounding (`peak_bytes`) per test. It requires native Linux tests.
- `max_copy_bytes` caps the bytes copied by runtime list push/extend on
  relayout (`copy_bytes`) per test. It also requires native Linux tests.

All `max_*` budgets require `SWEAT_MCP_EXEC=1` and are rejected with
`list:true` on `sweat_test`; the gate rejects every budget combined with
`race`, and rejects `max_peak_bytes`/`max_copy_bytes` combined with
`sanitize` (the sanitizer stage still honours `max_allocs` and
`max_alloc_bytes`, matching the CLI). Measured per-test counters are never
dropped: `sweat_test` returns the compiler summary (including
`alloc_bytes`, `peak_bytes` and `copy_bytes` when reported), and the gate
retains them as a slim `metrics` array (`name`, `allocations`,
`alloc_bytes`, `peak_bytes`, `copy_bytes`) in `stages.test` and in the
race/sanitize stages next to their diagnostics.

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
| `x86_64-linux-android`, `aarch64-linux-android` | Build a [static Android worker](../../README.md#mobile-targets) with 16 KiB load pages. |
| `macos-aarch64`, `windows-x64` | Set `desktop_runtime:true` for the desktop runtime. This option also applies to `sweat_check` and `sweat_lint`. |
| `ios-arm64`, `ios-simulator-arm64` | Set `emit_obj:true` for an object to link with the Apple SDK. |
| `uefi-x64`, `wasm32` | Use the target's entry point and runtime requirements. |

### Code inspection

For `sweat_effect_set`, `sweat_failure_points`, `sweat_callers`,
`sweat_callees` and `sweat_impact`, supply the function name as `symbol`.
Use `module.function` to select one module when several define the same name.

Both `sweat_impact` and `sweat query impact` report `matched`,
`truncated` and `complete` alongside `affected`. `matched` means the name
matched at least one reportable user function. `complete` means a match
was found and the report includes every reachable caller in the current
program's indexed call graph. A missing or builtin-only name gives
`matched:false, complete:false`. Check these fields before interpreting
an empty list. The graph cannot identify callers outside the checked program.

For a smaller impact report, pass a positive integer `limit` to `sweat_impact`
or run `sweat query impact PATH SYMBOL --limit N`. This returns at most N rows
in breadth-first order. Each row has a `distance` counting resolved calls
from a matching function (zero), including implicit cleanup calls. A top-level
`truncated` flag indicates whether additional rows exist. The limit bounds
the report, and the compiler still indexes the call graph. Omit the limit
for declaration order without per-row distances.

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
`sweat-mcp` for MCP integrations (66 tools and five reference resources)
or `sweat query` for direct CLI queries.

For backwards compatibility, set the client command to `sweat` (or
`sweat.exe`) and the argument list to `["mcp"]`. Use paths relative to
the project directory, such as `examples/hello`.
This server provides `sweat/diagnostics`, `sweat/outline`, `sweat/hash`,
`sweat/effect_set`, `sweat/failure_points`, `sweat/callers`, `sweat/callees`,
`sweat/impls`, `sweat/inspect` and `sweat/format`.

## Source navigation and guarded changes

Set `SWEAT_MCP_READ_ONLY=1` before starting the server for an inspection
session. Discovery and dispatch share a reduced catalog. This hides writes,
execution and builds except for the temporary build in `sweat_bit_audit`.
The server also hides `sweat_tree`, `sweat_expand`, `sweat_api_check`,
`sweat_asm`, `sweat_bloat`, `sweat_doc` and `sweat_safety_audit`, and
disables incremental check writes. Rename previews remain available.
Compiler reads can reach outside the write root. `sweat_onboarding` reports
the restricted catalog and policies.

| Tool | Input and result |
|---|---|
| `sweat_symbol_at` | Supply `path`, `line` and `character` to retrieve a definition and hover information. |
| `sweat_references` | Use the same position to find occurrences including the declaration. |
| `sweat_rename` | Add `new_name` to preview a project-wide LSP WorkspaceEdit. No files are changed. |
| `sweat_ast` | Supply a file or package path for flat syntax nodes, names and byte ranges. Node slots correspond to [the compiler AST](../../compiler/src/ast.swt). |
| `sweat_impact` | Supply `path` and a function `symbol` to list matching functions, transitive callers and tests with their package and module. Optional `limit` returns the nearest matches first. |
| `sweat_read` | Read a single-link regular UTF-8 `.swt` file of up to 4 MiB from a working directory inside the root. Supply an exact relative path with `/` separators (no absolute path, `~`, `..`, linked components, or surrounding whitespace). Returns the normalized relative `path`, byte count, source `text` and SHA-256 `revision`. |
| `sweat_edit` | Preview a replacement; set `apply:true` to publish. Fragment mode: pass the `revision` from `sweat_read` with the same relative `path` and one unique `expected` fragment; the reply `path` stays relative and carries the new `revision`. Whole-file mode: omit `revision` and supply the entire current file as `expected`; relative or absolute in-root paths are accepted and the reply `path` is absolute with no `revision`. With `compact:true`, either mode reports `bytes` and `changed` instead of echoing the resulting source. |
| `sweat_skills` | List the bundled names and version or pass `name` to read a [skill](../../docs/DEVELOPMENT_WORKFLOWS.md#install-agent-skills). |

Positions use zero-based lines and UTF-16 columns. Impact analysis follows
the static call graph and includes all functions matching a bare name.
For example, in a module named `demo` the request below returns references
for the symbol at the indicated position.

```json
{"name":"sweat_references","arguments":{"path":"src/main.swt","line":4,"character":12}}
```

### Editing a source file

1. Read `src/main.swt` with `sweat_read`. For a fragment edit, reuse the
   reply's normalized relative `path` and its `revision` exactly — no
   absolute path (even under the root), no surrounding whitespace — and
   make `expected` one exact, nonempty fragment, line endings included.
   Overlapping occurrences count, so ambiguous fragments are rejected;
   include more context.
2. Preview with `sweat_edit`. A fragment preview returns the full proposed
   text and the **new** `revision`; apply with the **original** revision
   from the read plus `apply:true`, not the preview's revision.
3. Chain fragment edits from each successful apply's returned `revision`.
   Whole-file edits have no revision to chain: the reply `path` is
   absolute (usable for another whole-file edit, but an absolute path is
   rejected in fragment mode), so reread with `sweat_read` before the next
   fragment edit. On any `source revision changed` error, read again and
   review the diff before retrying.

Publication, and its limits. `sweat_read` and fragment edits require a
single-link source (`nlink == 1`); a hardlinked file is refused because
editing through one name would silently diverge from the others.
Whole-file edits are the exception: they may replace a multi-link file,
and the rename leaves every other link pointing at the unchanged old
inode. Publication creates an exclusive temporary file in the already-open
parent directory, preserves the original permission bits (0000–0777),
rechecks both the temporary and destination entries immediately before
renaming, then renames in one operation. On Linux, clients that take the
advisory flock on the parent directory are serialized across read and
publish (shared for preview/read, exclusive for apply, with a bounded
retry), the replacement file is synced before the rename, and the
directory is synced after it — a directory-sync failure therefore means
the edit has already been applied, even though an error is returned.
Other platforms provide no locking or directory-sync guarantee.

That check-then-rename sequence is not a lock against writers that do not
cooperate: the flock is advisory, and between the final stamp check and
the rename an outside writer can still unlink, replace or relink either
name, or modify the destination in place, and lose that race (likewise, a
transient temporary name is removed only while it still refers to the
file the server created). Use trusted directories and coordinate with
outside writers.
