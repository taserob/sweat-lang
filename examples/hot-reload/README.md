# Hot code reload

A host program that keeps its game state while you edit and rebuild the game logic. There is no libc and no `dlopen`.

- `game.swt` is the reloadable module. It exports `update`, `render` and `sweat_hot_layout`.
- `host.swt` owns `State`, loads the module with `std.hotreload.Reloader`, and calls `poll()` once per frame.

```sh
mkdir -p build/hot-reload
./build/sweat-stage2 build examples/hot-reload/game.swt --dylib -o build/hot-reload/libgame.so
./build/sweat-stage2 build examples/hot-reload/host.swt -o build/hot-reload/host
./build/hot-reload/host build/hot-reload/libgame.so 600 100   # module, frames, ms per frame
```

While the host runs, change `SPEED` or the `println` text in `game.swt`, then run the first build command again. The next frame prints `host: reloaded generation 2` and continues from the same `frame`, `pos` and `score`.

If you change `State` in `game.swt` (for example `score: Int` to `score: I32`), the rebuilt module's `sweat_hot_layout()` no longer matches the host's `@layout_hash(State)`. The host prints `host: reload rejected: ... state layout hash mismatch` and keeps running the old code. Restart the host to apply a layout change.

## Rules for reloadable modules

- Keep persistent state in host memory and pass it in, for example `inout s: State`. Use plain-data `@repr(C)` structs.
- Module-level `var`/`static` data and `extern` imports are rejected (`E1401`).
- Heap values that a module allocates are not freed on unload. Do not keep them across calls.
- A panic in a module exits the host with code 101.
- `--dylib` output contains no `PT_INTERP`, `DT_NEEDED` or relocations, and has no RWX segment. The loader keeps W^X: segments are mapped RW, relocated, then switched to R, RX or RW.
- Load only trusted, locally built files, because module code runs with the host's privileges.
