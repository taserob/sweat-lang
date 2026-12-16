# Sweat for Visual Studio Code

Official Visual Studio Code language support and Language Server Protocol (LSP) client for **Sweat 2.0** (`.swt`).

## Features

- **Syntax Highlighting**: Full Sweat 2.0 TextMate grammar covering keywords (`drops`, `perform`, `handle`, `comptime`, `macro`, `asm!`), effect annotations (`unsafe`, `async`, `io`, `fails`), built-in & standard types, raw (`r"..."`, `r#"..."#`), multiline (`"""..."""`), byte (`b"..."`) and interpolated strings (`"{expr}"` with nested braces), `@derive(...)` attributes, `///` documentation comments, numeric literals (`0x`/`0b`/`0o`), and operators.
- **Diagnostics & Quick Fixes**: Live typechecker diagnostics via `sweat lsp` with auto-applicable `textDocument/codeAction` quick-fixes (canonical effect ordering `E0804`, missing `inout` `E1049`, variant dot prefix `L2212`, missing effects, typos, unused `@must_use`).
- **Navigation, Analysis & Refactoring**:
  - Cross-file and cross-package **Go to Definition**, **Go to Type Definition**, and **Go to Implementation**
  - **Workspace Symbols** (`Ctrl+T` / `Cmd+T`), **Document Symbols**, **Document Highlights**, **Folding Ranges**, and **Call Hierarchy**
  - Project-wide **Find All References** and **Rename Symbol** (with `prepareRename` validation)
  - **Hover** signatures with `///` doc comments, **Inlay Type Hints**, **Semantic Tokens**, **Signature Help**, and scope-aware **Auto-Completion**
  - **Formatting** via canonical Sweat formatter (`sweat fmt`)
- **Manifest Schema, Snippets & Tasks**:
  - Built-in JSON Schema validation and completions for `sweat.json`
  - Built-in code snippets (`fn`, `pubfn`, `struct`, `enum`, `trait`, `impl`, `match`, `test`, `bench`, `effect`, `scope`, `forbid`)
  - `$sweat` problem matcher and `sweat` task definitions (`build`, `test`, `check`, `lint`, `fmt`, `bench`, `doc`, `watch`, `doctor`)

## Configuration

| Setting | Default | Description |
| --- | --- | --- |
| `sweat.serverPath` | `"sweat"` | Path to the Sweat compiler binary (`sweat lsp`). |
| `sweat.serverArgs` | `["lsp"]` | Arguments passed to the Sweat executable. |
| `sweat.inlayHints.enable` | `true` | Enable inferred type inlay hints for `let` and `var` bindings (updates live). |
| `sweat.semanticTokens.enable` | `true` | Enable semantic syntax highlighting (updates live). |
| `sweat.trace.server` | `"off"` | Trace LSP JSON-RPC messages (`"off"`, `"messages"`, `"verbose"`). |

## Debugging with GDB or LLDB

Compile with `-g` (`sweat build . -g -o build/app`) and load the Sweat pretty-printers:

- **GDB (`cppdbg`)**: add `"setupCommands": [{ "text": "source ${workspaceFolder}/editors/gdb/sweat_printers.py" }]`
- **LLDB (`lldb` / CodeLLDB)**: add `"initCommands": ["command script import ${workspaceFolder}/editors/lldb/sweat_lldb.py"]`

## Building & Packaging

```bash
cd editors/vscode
npm ci
npm run compile
npx @vscode/vsce package
```

To restart the language server at any time, run **Sweat: Restart Language Server** from the Command Palette.
