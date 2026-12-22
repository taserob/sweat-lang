# AGENTS.md — Building with Sweat

This repository contains **Sweat**, an AI-first, human-readable, zero-libc native systems language.

## Agent Reference & Dictionary (Start Here)

- **Compact primer (`llms.txt`):** [docs/agent/llms.txt](docs/agent/llms.txt) (syntax, common pitfalls, `std.*` modules — all zero-libc except `std.vulkan` and `std.ffi`'s `DynLib` (`--link-c`) — CLI workflow)
- **Complete single-file reference:** [docs/agent/llms-full.txt](docs/agent/llms-full.txt) (compiler-extracted stdlib signatures, diagnostic codes, verified recipes)
- **Structured JSON dictionary:** [docs/agent/dictionary.json](docs/agent/dictionary.json)
- **Authoritative EBNF grammar:** [docs/grammar.lark](docs/grammar.lark)
- **Online mirror (for agents outside this repo):** `https://sweat.sh/llms.txt` · `https://sweat.sh/agent/dictionary.json` · `https://sweat.sh/.well-known/mcp.json`

## Sweat MCP Server

On Linux, run `make sweat-mcp` and start the server from the repository root. With the SDK, point your client at the absolute path to `bin/sweat-mcp` or `bin/sweat-mcp.exe` and start it in a trusted project. The [manifest](docs/agent/mcp.json) lists the server tools and resources.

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

- The [standalone server](tools/sweat-mcp/README.md) lists five resources (including `sweat://architecture/bits` for exact binary/type/optimizer/security bit layouts) and 52 tools across SDK hosts (including `sweat_bit_audit` for one-call struct padding, ELF page/security, optimizer proof, stack-depth, bloat, and trust-boundary audits). Companion workflows require installed commands. Use `sweat_tools` with `available_only=true` to discover installed [SDK commands](tools/README.md#sdk-command-index), then `sweat_tool_help` for a command's purpose or usage.
- Start with `sweat_gate` for a single-call scorecard (`check` + `lint --strict-security` + `safety-audit --strict` + `test --check-leaks` + stripped release build + optional `max_bytes`/`targets`/`simulate_mode`), or call `sweat_check`, `sweat_lint`, `sweat_fix` (preview) and `sweat_build` (temporary unless you supply `output`) individually. Use `sweat_verify` to compile for up to eight targets and compare output sizes and diagnostics without running binaries. Use `sweat_format` with `check=true` to avoid editing files. Set `SWEAT_MCP_ROOT` to restrict edit destinations.
- Request `verify_contracts=true` with `sweat_check` or `sweat_gate` for verification counts on a file or package. For a combined workspace report, use `sweat_check` with `workspace=true` at its root.
- Use `sweat_test` with `list=true` to discover tests. Use `max_allocs` in `sweat_test` or `sweat_gate` to cap allocations in each native unit test. Running tests, simulations (`sweat_simulate`), programs, benchmarks, Dockerfile builds and motion previews requires `SWEAT_MCP_EXEC=1` in the server environment. Enable this only for trusted projects.
- The built-in `sweat mcp` subcommand is deprecated (use `sweat-mcp` for MCP or `sweat query` for CLI queries). It still serves 10 `sweat/` tools for backwards compatibility.

- Use `sweat_symbol_at`, `sweat_references` and `sweat_rename` with zero-based line and UTF-16 character numbers. Rename returns a preview. Use `sweat_impact` to find affected callers and tests. Enable `SWEAT_MCP_READ_ONLY=1` for inspection sessions.
- See [development workflows](docs/DEVELOPMENT_WORKFLOWS.md) for offline skills, compiler pins and typed SQL and HTML generation.

## Fast Agent Loop

After `make bootstrap`, use `./build/sweat-stage2` for development. The root `./sweat` is the pinned Sweat seed used to build stage 1.

1. Default to safety in `sweat.json`: `"lints": { "unsafe": "forbid", "unused_must_use": "deny" }`.
2. Type-check, lint & SARIF: `./build/sweat-stage2 check [path] --json` · `./build/sweat-stage2 lint [path]` · `--sarif`
3. Auto-fix missing effects (`io`/`async`), `let`→`var`, `inout`, `let _ =`, and close typos: `./build/sweat-stage2 fix [path]`
4. Inspect module types/effects/symbols/expansions/sizes: `./build/sweat-stage2 inspect [path] --json` · `expand` · `asm` · `bloat`
5. Explain any diagnostic code: `./build/sweat-stage2 explain E0801 --json` · `--list --json`
6. Build, test, watch & doctest: `./build/sweat-stage2 build [path] --release --strip` · `./build/sweat-stage2 test [path] --workspace [-j N] [--doc] [--format junit|tap]` · `watch` · `clean` · `doctor`
7. Set [stack budgets](docs/STACK_DEPTH.md) with `stack-depth --budget NAME=BYTES` and limit [allocations per unit test](docs/TEST_ALLOCATIONS.md) with `test --max-allocs N`. Use [`api-check --contracts`](docs/DEVELOPMENT_WORKFLOWS.md#check-public-contracts) for clause changes.
8. Keep dictionary in sync after stdlib changes: `make agent-dict` (CI runs `make check-dev-tools`).

## Compiler Invariants

- Write the compiler, applications, libraries and [developer tools](tools/README.md) in Sweat. Keep test harnesses and editor integrations under `tests/` and `editors/`. See [bootstrap/README.md](bootstrap/README.md) for seed verification. Run `python3 tests/run_stage0_tests.py` for the compatibility subset.
- Keep `docs/grammar.lark` byte-identical to `SPEC.md` §8 (`python3 tests/check_spec.py`).
- Verify `make clean && make bootstrap` produces identical `stage2 == stage3` SHA-256 and `examples/hello --strip` stays **840 B (x86-64)** / **792 B (AArch64)** with `0 PT_INTERP`, `0 RWX`, NX `PT_GNU_STACK`.
