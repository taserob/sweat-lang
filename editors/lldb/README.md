# Sweat Pretty-Printers for LLDB

Provides LLDB summary and synthetic children formatters for Sweat 2.0 binaries compiled with `-g`:

- `String` (UTF-8 preview)
- `Bytes` (hex + ASCII preview and byte indexing)
- `List<T>`, `Map<K, V>`, `Set<T>`, `Deque<T>`, `BinaryHeap<T>` (`MinHeap`/`MaxHeap`)
- `Option<T>`, `Result<T, E>`
- `Box<T>`, `Weak<T>` (strong/weak reference counts and value/expired state)
- User-defined Sweat tagged enums (displays `<Enum>.<Variant>` and active payload fields only)

## Interactive LLDB Usage

```lldb
(lldb) command script import editors/lldb/sweat_lldb.py
(lldb) breakpoint set --file src/main.swt --line 12
(lldb) run
(lldb) frame variable
```

## Automatic Loading (`~/.lldbinit`)

```lldb
command script import /path/to/sweat/editors/lldb/sweat_lldb.py
```

## VS Code (CodeLLDB)

```json
{
  "type": "lldb",
  "request": "launch",
  "name": "Debug Sweat",
  "program": "${workspaceFolder}/build/app",
  "initCommands": [
    "command script import ${workspaceFolder}/editors/lldb/sweat_lldb.py"
  ]
}
```
