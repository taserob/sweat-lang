# tree-sitter-sweat

Tree-sitter grammar and editor queries (`highlights.scm`, `locals.scm`, `folds.scm`, `indents.scm`) for **Sweat** (`.swt`), paired with the native `sweat lsp` language server.

## Generating the Parser

Tested with Tree-sitter CLI **0.26.9** (generated parser ABI 15).
Generate the parser before pointing an editor at a fresh checkout. The
grammar depends on the checked-in `src/scanner.c` for statement boundaries,
contextual keywords and multiline literals. Tree-sitter generates
`src/parser.c` and the headers locally. Editors compile both C files.
The Sweat compiler uses its own parser.

```bash
cd editors/tree-sitter-sweat
npx tree-sitter-cli@0.26.9 generate
npx tree-sitter-cli@0.26.9 test
```

## Neovim (`nvim-treesitter` + `nvim-lspconfig`)

```lua
-- Register .swt filetype
vim.filetype.add({ extension = { swt = "sweat" } })

-- Tree-sitter grammar
local parser_config = require("nvim-treesitter.parsers").get_parser_configs()
parser_config.sweat = {
  install_info = {
    url = "/path/to/sweat/editors/tree-sitter-sweat",
    files = { "src/parser.c", "src/scanner.c" },
  },
  filetype = "sweat",
}

-- Native LSP (Neovim 0.11+ vim.lsp.config or lspconfig)
vim.lsp.config("sweat", {
  cmd = { "sweat", "lsp" },
  filetypes = { "sweat" },
  root_markers = { "sweat.json", ".git" },
})
vim.lsp.enable("sweat")
```

## Helix (`~/.config/helix/languages.toml`)

```toml
[[language]]
name = "sweat"
scope = "source.sweat"
file-types = ["swt"]
roots = ["sweat.json"]
comment-token = "//"
indent = { tab-width = 2, unit = "  " }
language-servers = ["sweat-lsp"]
formatter = { command = "sweat", args = ["fmt", "--stdin"] }

[language-server.sweat-lsp]
command = "sweat"
args = ["lsp"]

[[grammar]]
name = "sweat"
source = { path = "/path/to/sweat/editors/tree-sitter-sweat" }
```

## Zed (`~/.config/zed/settings.json`)

```json
{
  "lsp": {
    "sweat": {
      "binary": {
        "path": "sweat",
        "arguments": ["lsp"]
      }
    }
  },
  "languages": {
    "Sweat": {
      "tab_size": 2,
      "formatter": {
        "external": {
          "command": "sweat",
          "arguments": ["fmt", "--stdin"]
        }
      }
    }
  }
}
```
