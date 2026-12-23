# Choose which functions a WebAssembly host can call

By default Sweat keeps every `export` function. If a host uses only some
of them, name those functions in the build. Save this example as `math.swt`:

```sweat
use std.time (monotonic_ns)

export "C" fn next(x: Int) -> Int { x + 1 }
export "C" fn advance(x: Int) -> Int { next(next(x)) }
export "C" fn clock() io -> U64 { monotonic_ns() }
```

```sh
sweat build math.swt --target wasm32 --release --wasm-exports advance -o math.wasm
```

Check the result with Node:

```js
const bytes = require("node:fs").readFileSync("math.wasm");
const mod = new WebAssembly.Module(bytes);
console.log(WebAssembly.Module.imports(mod)); // []
const { exports: api } = new WebAssembly.Instance(mod);
console.log(Object.keys(api)); // [ 'memory', 'advance' ]
console.log(api.advance(40n)); // 42n
```

The compiler follows calls from `advance` to `next`. The host cannot
call `next` directly. Nothing needs `clock`, so its WASI clock import
disappears too. Use `--wasm-exports advance,next` to expose both functions.

- Give 1 to 128 distinct external function names separated by commas,
  with no spaces. Unknown, empty and duplicate names fail the build.
- `memory` and the WASI `_start` for `main` remain available automatically.
  Code reached through `main` can keep imports alive. Use a library
  without `main` if the host owns startup.
- Selection applies to a single file or package. It bypasses the build
  cache. All source still undergoes semantic checking. The compiler keeps
  its usual rules for indirect calls, cleanup, effects and arithmetic.
- This reduces the public API. The host still has access to linear memory.
  Store secrets outside the module and review all imports before running it.

The [backend test](../tests/test_wasm_exports.py) compares a library with
five exports against the same library exposing only two. It checks the
retained closure, signed overflow trap, value conversion, WASI startup,
import list and failed builds with an existing output file.
