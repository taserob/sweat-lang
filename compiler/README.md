# Self-Hosted Sweat Compiler (`compiler/src/`)

The compiler is written entirely in Sweat and self-hosts cleanly ([verified Sweat seed](../bootstrap/README.md) → `stage1` → `stage2 == stage3` exact SHA-256 fixpoint).

## Pipeline Map

| Stage | Key Source Files | Responsibility |
|---|---|---|
| **Core & Diagnostics** | `mem.swt`, `diag.swt`, `backtrace.swt` | Arena/ByteBuf/Interner, structured `--json` & underlined `--human` diagnostics, `.sweat_line` PIE backtraces |
| **Frontend** | `lexer.swt`, `ast.swt`, `parser.swt`, `effects_meta.swt` | Lexing, AST (iterative depth-capped parser), `comptime`, reflection & hygienic macros |
| **Type & Effect Checking** | `types.swt`, `sema.swt`, `lang_ext.swt`, `type_ext.swt`, `effects_meta.swt`, `sys_eff.swt`, `ws_ai.swt` | Types, ownership/borrow/alias checking, traits, generics, contracts, algebraic effects, `@forbid(unsafe)`, `@cfg`, workspaces |
| **Optimizer** | `regalloc.swt`, `opt.swt`, `partial_array.swt`, `guard_scan.swt`, `loop_simd.swt`, `fixed_f64.swt` | Poletto-Sarkar linear-scan regalloc (`x86-64` & `AArch64`), SROA, LICM, escape analysis, inlining, SIMD detection, DCE, bounded recursive specialization |
| **Native Backends** | `x64.swt`, `codegen.swt`, `rt_emit.swt`, `a64.swt`, `codegen_a64.swt`, `wasm.swt`, `codegen_wasm.swt` | Native x86-64, AArch64, and Wasm32 codegen & demand-emitted zero-libc runtimes |
| **Executable Formats & Bare-Metal** | `elf.swt`, `elf_obj.swt`, `elf_dylib.swt`, `dwarf.swt`, `macho_pe.swt`, `macho_obj.swt`, `baremetal.swt` | Static PIE ELF64, ELF64 `.o`, zero-libc `--dylib` hot-reload `ET_DYN`, DWARF v4, Mach-O ARM64, PE32+ Win64, UEFI `BOOTX64.EFI`, `--kernel` Ring-0/EL1 |
| **Embedded Standard Library** | `stdlib_src.swt`, `stdlib_pqc_sig.swt`, `stdlib_crypto2.swt`, `stdlib_tls.swt`, `stdlib_server.swt`, `stdlib_linux.swt`, `stdlib_compress.swt`, `stdlib_text.swt`, `stdlib_sqlite.swt`, `stdlib_wayland.swt`, `stdlib_media.swt`, `stdlib_proto.swt`, `stdlib_input.swt`, `stdlib_rt_sched.swt` | [Standard library modules](../docs/agent/llms-full.txt), zero-libc except `std.vulkan` and `std.ffi`'s `DynLib` (`--link-c`) (demand-loaded & DCE'd) |
| **CLI, Tooling & VCS** | `main.swt`, `query.swt`, `fmt.swt`, `pkg_sec.swt`, `pkg_doc.swt`, `cas_vcs.swt`, `wl_scan.swt` | CLI driver, incremental BLAKE3 cache, `fix`/`inspect`/`explain`, formatter, signed package manager, `bindgen`, `wl-scan`, SQLite3 CAS, LSP 3.17, native MCP, REPL |

## Choosing a target

Use `sweat build` with the intended target to check which language features its backend can emit. For example, `./build/sweat-stage2 build examples/hello --target macos-aarch64 -o build/hello-macos` builds a Mach-O executable from Linux. Use `windows-x64` for Windows PE and `uefi-x64` for UEFI.

Native macOS ARM64 and Windows x64 compilers default to the desktop runtime.
From Linux, add `--desktop-runtime` to `--target macos-aarch64` or
`--target windows-x64` to use the same host services as the SDK, including
process creation and filesystem access. The compact cross-target backends
remain the default for these targets from Linux. Ad hoc sign Mac executables
produced on Linux with `codesign --force --sign - ./program` on the Mac before
running them. See [desktop support](../docs/DESKTOP.md).

On Windows x64 the desktop runtime gives `fn_addr` a stable Win64 entry
point for each callback. It supports up to 256 scalar or pointer arguments
and a scalar or `Unit` result. Passing or returning aggregates by value
through these callbacks produces `E1401`. Match the parameter types and
lifetimes to the native API. [Callback tests](../tests/fixtures/win_callbacks.swt)
exercise mixed integer and floating-point arguments in registers and on
the stack.

For iOS, use `--target ios-arm64 --emit-obj` for a device or
`--target ios-simulator-arm64 --emit-obj` for an Apple silicon simulator.
Libraries target iOS 15. A `main` that calls standard library I/O selects
the iOS 17 worker runtime and exports `sweat_mobile_main`. Link the Mach-O
object with the corresponding iOS SDK. See [Linking Sweat into an iOS app](../docs/IOS.md)
for C and Swift examples, runtime dependencies and limitations.

For Android, use `--target aarch64-linux-android` or `--target x86_64-linux-android`
to emit a static PIE with separate 16 KiB load pages. These targets use
`ppoll` for socket readiness. `SWEAT_ANDROID=1` selects the same behavior
on the matching Linux target. See [the Android build commands](../README.md#mobile-targets).

Linux x86-64, AArch64, and Wasm32 all implement algebraic effect operations and handlers. Wasm32 supports tail-resuming operations, abortive clauses, general non-tail or multi-shot continuation capture (including `fails`/`?`/`else`, `match`, `if let`, `loop`/`while`/`for`, recursive calls, multi-perform stages, generic specializations, closures, concrete methods, `dyn Trait` dispatch, nested handlers, and dynamic shadow-stack borrow rebasing), and Wasm SIMD128 (`v128` memory intrinsics and loop vectorization). Both x86-64 and AArch64 support call-site & non-escaping closure inlining, checked-math flag folding, loop hoisting, and CPUID/HWCAP-guarded hardware SIMD & crypto acceleration. Callback types, built-in `io` and `async` effects, and generic effect arguments are checked on all three targets. [Effect & backend regression suite](../tests/test_backends.py)

The macOS AArch64, Windows x64 and UEFI x64 backends support full heap `Box[T]`/`Weak[T]` with atomic RC, `List[T]` iteration and higher-order methods, hardware atomics, OS threading (`pthread` on macOS, `CreateThread` + `SRWLOCK` on Windows), `const` evaluation, tuples, `Option`/`Result` methods, `fails`/`?`/`else`, string interpolation, closures and captures, float/memory/volatile-atomic/`Buf` intrinsics, value-returning `loop`/`break`, operator overloads, `String` equality/concatenation, and pattern matching on characters, strings, tuples and variants. Unknown `extern "C"` calls report `E1401` rather than emitting incomplete stubs. [Target regressions](../tests/test_target_parity.py)

## Array and loop optimizations on x86-64

The compiler can use a scaled index and a constant offset for an array load
or store. It omits the bounds check when the loop and immutable local values
prove the index fits. Unknown indices retain a check. Repeated scalar array
initializers evaluate the operand once, including expressions with effects.

See [vectorized predicates](../docs/LOOP_SIMD.md) and
[fixed-size double-precision loops](../docs/FIXED_F64.md) for eligibility
and fallback behavior. To check optimized code against a baseline, run
`python3 tests/test_index_codegen.py --compiler ./build/sweat-stage2`.

## Checked recursion on x86-64 Linux

When a function borrows a fixed array as its first parameter, the optimizer
can keep its base address in a free callee-saved register. It can also unroll
small zero-based loops of up to eight iterations with consecutive
`continue` guards on zero-valued array cells. The optimizer combines the
tests only when the offsets are safe. The scalar fallback preserves
short-circuit evaluation if an index could be out of range. The compiler checks the
first iteration's emitted code size and stack use before making extra copies.
Each copy has its own `continue` target and shares the original loop exit.

For pure recursive procedures on one `inout` integer array and one 64-bit
integer, [partial_array.swt](src/partial_array.swt) tries arguments 0 through 4
with a budget of 2,048 evaluation steps per argument. Array contents remain
unknown. The compiler can combine permutations and monotone checked updates
when all executed branches and indices are known. It computes every result
before writing to the array. On overflow the original function runs with
unchanged inputs and reports the original failing line. Decisions that depend
on unknown array values stay in the runtime search.

Label benchmarks that use these specialized paths as **partially evaluated**.
Run `python3 tests/test_recursive_arrays.py --compiler ./build/sweat-stage2`
on x86-64 Linux to compare release results and panic locations with `--no-opt`.

## Hot-reloadable modules

`sweat build <file> --dylib -o libgame.so` (x86-64 and AArch64 Linux) emits a position-independent `ET_DYN` with no interpreter, no `DT_NEEDED` and no relocations. Every `export` function appears in `.dynsym`. `std.hotreload` (`stdlib_hotreload.swt`) loads these modules in-process without libc and keeps W^X. Modules cannot have module-level `var`/`static` data or `extern` imports (`E1401`), so state stays in host memory. See SPEC §18.4 and `examples/hot-reload`.

## Compiler Invariants

- Run `make bootstrap` to verify the seed and the self-hosting fixpoint. All stages compile `src/host.swt` directly. The `--stage0` flag checks the language subset in SPEC §21. Run `python3 tests/run_stage0_tests.py` to exercise it.
- Keep `docs/grammar.lark` byte-identical to `SPEC.md` §8 (`python3 tests/check_spec.py`).
- Verify `make clean && make bootstrap` produces identical `stage2 == stage3` SHA-256 and `examples/hello --strip` stays **840 B (x86-64)** / **792 B (AArch64)**.
