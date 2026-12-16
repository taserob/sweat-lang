# Reference shaders

The triangle and Sweat UI ship their shader words in
[shaders.swt](../../../examples/vk-triangle/src/shaders.swt) and
[shaders_spv.swt](../../../packages/sweat-ui/src/shaders_spv.swt).
Both packages build and run without this directory or a shader compiler.
The GLSL and SPIR-V here support development, reproducibility checks and
the [signed reload example](../../../packages/shader-reload/README.md).

## Check the embedded data

From the repository root, build the Sweat generator and compare the
checked-in binaries with the two embedded modules.

```sh
./build/sweat-stage2 build tools/spirv_to_sweat.swt --release --forbid-unsafe -o build/spirv-to-sweat
build/spirv-to-sweat --ui packages/sweat-ui --from-spv --check
build/spirv-to-sweat --triangle examples/vk-triangle --from-spv --check
```

## Rebuild from GLSL

Install `glslangValidator` for Sweat UI, `glslc` for the triangle and
`spirv-val` for both. The generator targets Vulkan 1.0 and enables
`glslc -O` for both triangle stages. The following commands compile and
validate in memory, then check both the binaries and the embedded words.

```sh
build/spirv-to-sweat --ui packages/sweat-ui --check
build/spirv-to-sweat --triangle examples/vk-triangle --check
```

To publish intentional shader changes, omit `--check` and review the
updated fixtures and Sweat modules together. Different compiler versions
can change the binary even when the source is unchanged. The reference
outputs were verified with glslang 16.6.0 and glslc 2026.4.

The Vulkan and Sweat UI test suites use the checked-in binaries by
default. Pass `--check-shaders` to either suite to include GLSL compilation
and validation.
