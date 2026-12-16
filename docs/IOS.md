# Linking Sweat into an iOS app

The Sweat compiler can cross-compile a library on Linux for an ARM64 iPhone, iPad or Apple silicon simulator. Each build produces a relocatable Mach-O object with a minimum deployment target of iOS 15. The app owns the entry point and links the object using the matching Apple SDK. Xcode handles app packaging, signing, installation and launch.

| Sweat target | Alias | SDK | `LC_BUILD_VERSION` platform | `@cfg(target_env = …)` |
|---|---|---|---|---|
| `ios-arm64` | `arm64-apple-ios` | `iphoneos` | 2 | `"device"` |
| `ios-simulator-arm64` | `arm64-apple-ios-simulator` | `iphonesimulator` | 7 | `"simulator"` |

Both targets select `@cfg(target_arch = "aarch64")`, `@cfg(target_os = "ios")` and `@cfg(unix)`. Use `target_env` to distinguish the simulator from the device. The build cache keeps their outputs separate.

## Build the sample on Linux

From the repository root, bootstrap a compiler with these targets. The pinned seed only builds the compiler.

```sh
make bootstrap
./build/sweat-stage2 check tests/ios/score.swt --target ios-arm64
./build/sweat-stage2 build tests/ios/score.swt --release --emit-obj \
  --target ios-arm64 -o build/score-device.o
./build/sweat-stage2 build tests/ios/score.swt --release --emit-obj \
  --target ios-simulator-arm64 -o build/score-simulator.o
```

[score.swt](../tests/ios/score.swt) exports two C functions. `sweat_score` caps a streak multiplier at three. `sweat_round` stores four results in a Sweat list and calls the host's `host_bonus` with a borrowed byte pointer and length. [score.h](../tests/ios/score.h) declares this interface and [consumer.c](../tests/ios/consumer.c) supplies the callback and checks the results.

## Link on a Mac with Xcode

Copy the two objects and `tests/ios/{score.h,consumer.c}` to one directory. From that directory, link a standalone test executable for each SDK.

```sh
xcrun --sdk iphonesimulator clang -target arm64-apple-ios15.0-simulator \
  -isysroot "$(xcrun --sdk iphonesimulator --show-sdk-path)" \
  consumer.c score-simulator.o -o test-simulator
xcrun --sdk iphoneos clang -target arm64-apple-ios15.0 \
  -isysroot "$(xcrun --sdk iphoneos --show-sdk-path)" \
  consumer.c score-device.o -o test-device
```

The consumer returns zero when every check passes. To call it inside an app, compile `consumer.c` with `-Dmain=score_test`, declare `int score_test(void);` in the app's bridging header and call `score_test()` in the simulator.

For direct use from Swift, add `#include "score.h"` to the bridging header. Implement `host_bonus` in the app, or include the renamed consumer above. Set SDK-specific **Other Linker Flags** in the app target. For example, if both objects live beside the Xcode project, use the following in an xcconfig file.

```xcconfig
OTHER_LDFLAGS[sdk=iphoneos*] = $(inherited) "$(SRCROOT)/score-device.o"
OTHER_LDFLAGS[sdk=iphonesimulator*] = $(inherited) "$(SRCROOT)/score-simulator.o"
```

```swift
let score = sweat_score(12, 4)   // 36
let round = sweat_round(12)      // 41 with the sample callback
```

Both objects have the ARM64 CPU type. Keep them separate because the two SDKs use different platforms. Only the ARM64 simulator is supported.

## Interface and runtime

- Use `export "C" fn` for host-callable functions and `extern "C"` for host callbacks. Supply a matching C declaration. For example, Sweat `Int` maps to `int64_t`, `USize` to `size_t`, `I32` to `int32_t`, `F64` to `double` and `RawPtr` to a pointer. The object writer supplies the Darwin symbol prefix.
- Use fixed-signature scalar and pointer interfaces. Keep Sweat strings, lists and other managed values within Sweat. A host must copy borrowed bytes if it needs them beyond the callback. Use a C wrapper for variadic functions and aggregate ABI conversions.
- Omit Sweat `main` when embedding a library. A source program with `main` also emits a C `main` entry point.
- The ARM64 backend emits code directly, with Apple branch and page relocations for imports and addresses. The SDK linker resolves public libSystem functions on demand, including `malloc`, `free`, `write` and `abort`. Checked arithmetic and bounds violations abort the host process. Validate external inputs before calling code that could trap.
- Keep mutable Sweat state on one host thread or serialize calls. Schedule work and provide platform services in the app. Reachable Linux system calls, process argument and exit intrinsics, Linux thread and synchronization helpers, async tasks, multi-shot effects and custom section placement are unsupported. The build reports `E1401` for these dependencies.
- Use `check`, `lint` or `build --emit-obj`. The compiler does not provide iOS app execution, device signing, DWARF output, shared-library linking or freestanding mode for these targets.

## Regression tests

```sh
make test-ios
```

The Python harness reads the Mach-O load commands, symbols and relocations and verifies conditional compilation, cache separation and invalid modes. With Clang and `ld64.lld` it also links the C consumer for both platforms. Use `make test-ios LD64_LLD=/path/to/ld64.lld` if needed. When `qemu-aarch64` or `qemu-aarch64-static` is available, it executes the linked instructions in an ELF test harness with test implementations of the system functions. This verifies the ARM64 calling convention.

The sample also passed inside an app using Apple's libraries on an iPhone 16 simulator with iOS 18.6 and an iPad (A16) simulator with iPadOS 26.2. Xcode 16.4 and 26.3 linked the device object against the iPhoneOS SDK. Physical hardware testing requires a signed app.
