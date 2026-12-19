# Sweat Wasm32 Browser Playground

Zero-backend browser playground that compiles and runs Sweat directly inside WebAssembly using Sweat's **real, unmodified** compiler frontend and Wasm32 backend (`lexer.swt`, `parser.swt`, `ast.swt`, `diag.swt`, `types.swt`, `sema.swt`, `opt.swt`, `wasm.swt`, `codegen_wasm.swt`).

No forked lexer, parser, typechecker, or Wasm emitter lives in this directory.

## How It Works

Running `python3 tools/playground/build.py` creates a gitignored staging package under `tools/playground/.stage/` containing:

- **22 unmodified core compiler modules** symlinked directly from `compiler/src/`:
  `a64`, `ast`, `baremetal`, `codegen_wasm`, `diag`, `dwarf`, `effects_meta`, `elf`, `elf_obj`, `host`, `lang_ext`, `lexer`, `opt`, `parser`, `realtime`, `sema`, `sys_eff`, `type_ext`, `types`, `version`, `wasm`, `x64`.
- **11 unmodified embedded stdlib source modules** symlinked from `compiler/src/`:
  `stdlib_src`, `stdlib_text`, `stdlib_extra`, `stdlib_collections`, `stdlib_strings`, `stdlib_crypto2`, `stdlib_linux`, `stdlib_pqc_sig`, `stdlib_rt_sched`, `stdlib_server`, `stdlib_tls` (unreachable modules are stripped by Wasm DCE).
- **3 tiny playground modules** in `tools/playground/src/`:
  - `main.swt` — exports the stateless-global Wasm API (`pg_init`, `pg_input_ptr`, `pg_check`, `pg_compile`, `pg_diag_ptr`, `pg_diag_len`, `pg_wasm_ptr`, `pg_wasm_len`, `pg_warn_count`) and lazily loads embedded stdlib modules (`std.core`, `std.io`, `std.math`, `std.strings`, `std.collections`, `std.unicode`, `std.json`, `std.path`, `std.base64`, `std.uuid`, `std.regex`, `std.time`, `std.log`).
  - `sys.swt` — minimal Wasm32 shim for `sweatc.sys` whose `write_file_bytes` captures emitted `.wasm` bytes directly into an in-memory descriptor instead of touching the host filesystem.
  - `ws_ai.swt` — minimal pure shim for the subset of `sweatc.ws_ai` imported by `parser.swt` and `sema.swt` (`CfgEnv`, lint flags, `forbid(unsafe)` check, and `E0401`/`E0801`/`E0660`/`E1802` diagnostic emitters), avoiding host CLI and native backends.
- **Patched `mem.swt` (generated at build time only, never committed)**: replaces the 12 unused host-OS `syscall`/`envp` lines (temp files, `getenv`, output staging) with safe Wasm stubs. Exact line matching ensures the build fails loudly if `compiler/src/mem.swt` drifts.

After `sweat-stage2` emits `sweatc-playground.wasm`, `build.py` expands Wasm sections 5 (`memory`) and 6 (`WG_SP`, `WG_HEAP_CUR`, `WG_HEAP_END`) so the playground compiler has an 8 MiB shadow stack instead of `codegen_wasm.swt`'s default 512 KiB (needed for deep recursive `sema` frames when checking larger stdlib modules like `std.math` and `std.base64`).

The resulting `sweatc-playground.wasm` has **zero Wasm imports**.

## Build

```sh
python3 tools/playground/build.py
```

By default, `build.py` looks for `./build/sweat-stage2` (or `SWEAT` env var / `--compiler`). Pass `-o path/to/out.wasm` to change the destination or `--no-opt` to skip optimizations.

## Serve Locally

```sh
python3 -m http.server 8000 --directory tools/playground
```

Then open <http://localhost:8000/>. Clicking **Check** runs the real lexer, parser, and `sema` to render structured JSON diagnostics. Clicking **Run** compiles to WASI preview1 `.wasm` bytes right in the browser, instantiates the generated binary with a lightweight JS WASI shim, and displays captured stdout, stderr, and exit code.

## Test

```sh
python3 tests/test_playground.py
```

Builds `sweatc-playground.wasm`, runs it under Node.js (valid check, invalid JSON diagnostic check, compile + execute generated `.wasm` under `node:wasi` for multiple programs including `std.io`, arithmetic, recursion, structs/enums/match, and `std.math`), and verifies repeated compilations reuse a single `PlayState` arena cleanly.

## Exported Wasm API

All parameters and return values are `U32` (`i32`) for frictionless JS interop:

| Export | Purpose |
| --- | --- |
| `pg_init() -> U32` | Allocates a reusable `PlayState` (24 MiB compiler arena + 64 KiB initial input buffer) |
| `pg_input_ptr(state, len) -> U32` | Ensures input buffer capacity `>= len` and returns its linear memory offset |
| `pg_check(state, len) -> U32` | Runs lex/parse/sema; returns `error_count` |
| `pg_compile(state, len) -> U32` | Runs lex/parse/sema/lower/`codegen_wasm`; returns `error_count` (or `9999` if emit failed) |
| `pg_diag_ptr(state) -> U32` / `pg_diag_len(state) -> U32` | UTF-8 JSONL diagnostics slice in linear memory |
| `pg_wasm_ptr(state) -> U32` / `pg_wasm_len(state) -> U32` | Emitted WASI preview1 `.wasm` binary slice in linear memory |
| `pg_warn_count(state) -> U32` | Warning count from the most recent run |
