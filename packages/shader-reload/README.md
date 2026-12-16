# Signed shader reload for vk-triangle

Use this opt-in development mode to edit the triangle while it renders. The
default renderer only uses its embedded shaders. The publisher and watcher
are native Sweat and use Linux file descriptors, inotify and Ed25519.

## Try a live edit

Build from the repository root on x86-64 Linux. Use a Vulkan 1.3 Wayland
session with the Khronos validation layer, SPIRV-Tools at
`/usr/bin/spirv-val`, and `glslc` for source edits. The private directory
needs a local filesystem supporting unnamed temporary files.

```sh
./build/sweat-stage2 build packages/shader-reload/pack --release -o build/shader-pack
./build/sweat-stage2 build examples/vk-triangle --release --link-c -o build/vk-triangle
session=$(mktemp -d /tmp/sweat-shaders.XXXXXXXX)
public=$(build/shader-pack keygen "$session/seed")
src=tests/fixtures/shaders/vk-triangle
build/shader-pack sign "$session/seed" "$src/triangle.vert.spv" "$src/triangle.frag.spv" "$session/live" --revision 1
build/vk-triangle --validate --gpu-timing --watch-shaders "$session/live" "$public" --min-revision 1 &
```

In the same shell, change the color order in a copy and publish again.

```sh
sed 's/vec4(color,/vec4(color.bgr,/' "$src/triangle.frag" > "$session/edit.frag"
glslc "$session/edit.frag" -o "$session/edit.spv"
build/shader-pack sign "$session/seed" "$src/triangle.vert.spv" "$session/edit.spv" "$session/live" --revision 2
```

The terminal prints a new signature prefix when the replacement becomes
active. Publish both stages together each time. If the first bundle is
absent or fails validation, rendering continues with the embedded pair.

## Prevent rollback and replay

Publish each build with a unique, increasing `--revision N` per signing
key. The signer accepts canonical decimal integers from 1 through
18446744073709551615. Choose the number from a trusted build counter.
The signing tool never infers a revision from the bundle being replaced.

Start the renderer with `--min-revision N` from trusted launch settings.
The first accepted revision must be at least N. Every later revision must
exceed the last one installed, including when the shader bytes differ.
An invalid signature, rejected layout or failed pipeline build leaves the
current revision unchanged. You can republish a failed candidate to retry.
To restore an older shader deliberately, sign it with a fresh revision.

The renderer remembers its last installed revision in memory. **Across
restarts, advance the trusted minimum** to the latest allowed build. For
example, after installing revision 2, set `--min-revision 2` to allow
reloading build 2 on startup and block build 1. Set it to 3 to require a
newer build. A stale minimum permits replay of older builds at or above
that minimum after restart. Keep this setting separate from the watched
directory. The floor applies to external bundles only, so the embedded
triangle remains available if no external candidate qualifies.

### Migrating from version 1

Without either flag, the signer and renderer use the original v1 format,
which permits replay. To migrate, use the same seed to sign the pair
again with `--revision 1` and restart the renderer with
`--min-revision 1`. The two modes reject each other's bundles, so a v1
publication cannot disable the revision check.

## Trust and limits

- Use a dedicated key for this application and pin the public key through
  trusted launch arguments. Keep the 32-byte seed in a private directory,
  outside source control. Key generation requires a new absolute path and
  never replaces an existing seed. The signer requires owner-only access.
  Use distinct paths for the key, both inputs and the bundle.
- Only sign trusted, reviewed shaders. Shader code runs directly on the
  device. A signature authenticates the publisher. It cannot guarantee
  termination, correct indexing or portability to a particular GPU. Rotate
  the launch key to revoke earlier publications. Do not use this workflow
  for uploaded shaders.
- Each stage is limited to 256 KiB and an ID bound of 65,536. The packer
  feeds a sealed snapshot to `spirv-val --target-env vulkan1.3` and signs
  the same bytes. Publication uses a single atomic rename. Reads reject
  symlinks, nonregular files, changed snapshots and oversized bundles.
- The watcher verifies the signature and applies a restricted interface
  check before module creation. Each stage has a single `main` entry.
  Use the example's `gl_VertexIndex`, position output, optional vertex push
  constants (two floats at offsets 0 and 4), location 0 `vec3` varying
  and location 0 `vec4` fragment output. Descriptors and optional device
  capabilities are unsupported. The interface check is deliberately
  conservative. Full SPIR-V validation runs during publication.
- Version 1 stores the 16-byte magic `SWEAT-SHADERS-1\0`, a little-endian
  32-bit vertex byte count, the two modules in vertex/fragment order and a
  64-byte Ed25519 signature. The signed message is the magic followed by
  each module's SHA-512 digest in fixed-width lowercase hex.
- Version 2 uses `SWEAT-SHADERS-2\0` and inserts an unsigned 64-bit
  little-endian revision immediately after the vertex byte count. The
  signed message contains the v2 magic, the same eight revision bytes
  and both digest strings in the same order.

## Frame behavior

`Watch.open_versioned(path, public_hex, minimum)` monitors the parent
directory in strict mode. Use `Watch.open(path, public_hex)` for v1. Call
`watch.poll(active_id)` before recording a frame. The initial poll reads
the existing bundle. Subsequent polls perform one nonblocking read into a
reusable 4 KiB buffer and consider at most one candidate per frame. Idle
polls and unrelated events use no Sweat heap allocations. Moving or
deleting the watched directory disables the watcher until restart.

A new `Pair` supplies `vertex_code()`, `fragment_code()`, `id()` and
`revision()` (zero for v1). The example creates replacement modules and
a pipeline, then waits on in-flight frame fences. Call
`watch.accept(pair.id())` immediately before installing the replacement,
once no fallible steps remain. This advances the strict revision check
only for the most recently offered pair. A newer publication invalidates
the previous offer when polled. Keep the active pipeline if any step
fails, including `accept`. Publish again to
retry. Device loss and fence timeouts end the loop. Reload work can stall
a frame, including the driver's compilation time. Host timings include
this work and the draw allocation counter excludes it.

## Tests

```sh
./build/sweat-stage2 test packages/shader-reload --human
python3 tests/test_shader_reload.py
SWEAT_VK_WINDOW=1 python3 tests/test_shader_reload.py
```

The window test installs revisions 8, 9 and 10 while also rejecting a
forged revision, a repeat of 9 and a rollback to 8. It checks 90 presented
frames, draw allocations and validation errors.
The command-line tests check idle allocations, repeated rejection and
recovery, wrong keys, malformed shaders, permissions, FIFOs and symlinks.
The signed fixture tests require the validator.
