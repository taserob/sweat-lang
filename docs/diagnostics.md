# Sweat diagnostics

Draft 0.2. Normative together with `SPEC.md`. If they disagree, `SPEC.md` wins.

The compiler emits one JSON object per diagnostic when stdout/stderr is not a terminal, when `--json` is set, or when `SWEAT_DIAG=json`. Human text is the default on a terminal. A machine client should pass `--json` and not scrape the human format.

Objects are concatenated as JSON Lines (one JSON value, then `\n`). The process exit code is `0` when no error was emitted, `1` when any error was emitted, and `2` when the compiler itself failed.

## Object schema

```json
{
  "version": 1,
  "severity": "error",
  "code": "E1042",
  "message": "borrow of `xs` would escape this function",
  "primary": {
    "file": "src/hello.swt",
    "start": { "line": 10, "col": 3, "byte": 84 },
    "end": { "line": 10, "col": 5, "byte": 86 }
  },
  "notes": [
    {
      "span": {
        "file": "src/hello.swt",
        "start": { "line": 4, "col": 8, "byte": 20 },
        "end": { "line": 4, "col": 10, "byte": 22 }
      },
      "message": "`xs` is borrowed here"
    }
  ],
  "fixes": [
    {
      "title": "return an owned copy",
      "is_machine_applicable": false,
      "edits": [
        {
          "file": "src/hello.swt",
          "start": { "line": 10, "col": 3, "byte": 84 },
          "end": { "line": 10, "col": 5, "byte": 86 },
          "new_text": "xs.clone()"
        }
      ]
    }
  ]
}
```

Rules:

- `version` is `1` for this draft.
- `severity` is `error`, `warning`, or `info`.
- `code` matches `E` or `L` plus four digits. `E` fails the build. `L` is a warning or an info lint.
- `message` is one sentence, no trailing period required, no ANSI.
- Spans are 1-based line and column, UTF-8 bytes, byte 0 is the start of the file. `end` is exclusive. The compiler reports columns as Unicode scalar counts, and bytes as UTF-8 offsets.
- `notes` and `fixes` are always present. When there is nothing to say, the value is `[]`.
- Edits in one fix must not overlap. They are applied simultaneously, in the order given, to the original text.
- `new_text` is replacement text in canonical spacing for the inserted fragment. It may be empty (a deletion).

## Machine-applicable fixes

`is_machine_applicable: true` means all of the following:

1. The edit is local to the spans in the diagnostic.
2. After the edit, the program typechecks and the effects of every unchanged subexpression stay the same.
3. It is the only fix attached to this diagnostic. If two legal repairs exist, every fix has `is_machine_applicable: false`.
4. It does not delete a side effect, a `fail`, or a panic check.
5. It does not weaken an effect, a `requires`, or a visibility modifier.

Agents apply `true` fixes without asking. They show `false` fixes and wait.

Typical `true` fixes: canonical effect order (`E0804`), inserting a missing `inout` (`E1049`), inserting the leading `.` on a binding whose name is a variant of the scrutinee (`L2212`). `sweat fmt --check` emits one machine-applicable full-file fix. Indentation is not a parse error.

Typical `false` fixes: inserting `?` when an explicit `match` is also legal, deleting a statement, adding `unsafe`.

## Codes

The numeric ranges are stable. Individual codes inside a range are allocated as the compiler is written; this draft reserves the ones below so early diagnostics do not drift.

| Range | Topic |
| --- | --- |
| E0001–E0199 | Lexical errors |
| E0200–E0399 | Parse errors |
| E0400–E0599 | Names and modules |
| E0600–E0799 | Types |
| E0800–E0899 | Effects |
| E0900–E0999 | Exhaustiveness and patterns |
| E1000–E1199 | Memory, borrows, uniqueness |
| E1200–E1299 | Concurrency and `Send` |
| E1300–E1399 | Contracts, examples, tests |
| E1400–E1499 | FFI and ABI |
| E1500–E1599 | Packages and hashes |
| E1600–E1699 | Stage 0 rejections of later features |
| E1900–E1999 | Real-time safety (`@realtime`) |
| E9000–E9099 | Compiler bugs |

Lint range `L2000–L2999`. Reserved in this draft:

| Code | Meaning |
| --- | --- |
| E0001 | Tab, vertical tab, or form feed |
| E0002 | Retired in 0.2. Indentation is not significant. Do not reuse |
| E0003 | Trailing whitespace |
| E0004 | Unknown escape |
| E0005 | Invalid raw string delimiter. Use `#s` for length and `# "abc"` for the length of a string literal |
| E0006 | Ill-formed UTF-8 |
| E0007 | Unclosed string, character literal, or block comment |
| E0200 | Syntax error. An `as` cast where casts cannot appear (a pattern, a field name, a statement start) keeps the original expectation and says casts are expressions only. See "Numeric conversions" below |
| E0201 | Retired in 0.2. There is no block colon. Do not reuse |
| E0202 | Retired in 0.2. Empty blocks are `{}`. Do not reuse |
| E0203 | Doc comment not attached to a module, item, field, variant, `extern` member, or import |
| E0204 | Unbalanced bracket |
| E0205 | `io` or `Self` used as a declaration, field, variant, parameter, binding, or import-alias name |
| E0206 | Malformed tuple index or struct destructuring pattern. Use plain decimal indices (`t.0`, `t.1`), destructure a tuple with `let (a, b) = t`, or read a struct field with `p.x`. |
| E0210 | Comparison chain such as `a < b < c` |
| E0220 | Compound expression other than `if`/`match` used as an argument or nested operand |
| E0401 | Unresolved name |
| E0404 | Import cycle in initialization (none is allowed; constants must be acyclic) |
| E0408 | Import collides with an item in the same module |
| E0410 | Module path does not match the file, conflicts with a directory or uses the reserved `std` root. For package `app`, use `module app.main` in `src/main.swt` and `module app` in `src/lib.swt`. |
| E0601 | Type mismatch. Argument and initializer errors show the expected and actual types when available. Also reported for invalid pack type forms (`effect ...E`, mid-list or duplicate packs, packs under `dyn`, packs on trait `impl` receivers, packs in type aliases, bare packs outside a splice, template splices referencing 0 or >1 packs, or packs exceeding the 32-element cap). |
| E0602 | Lossy `as` cast. Sweat `as` never truncates, wraps, or rounds, so the pair is not exactly representable; range-test the value and convert with `std.rt.to_*` inside the test (those conversions truncate). See "Numeric conversions" below |
| E0608 | Missing return type or parameter type on a function item |
| E0610 | Trait bound not satisfied. For pack bounds (`[...Ts: Trait]` or `where ...Ts: Trait`), names the 1-based tuple element index, concrete type, pack name, and trait bound, with a note stating the pack length. |
| E0630 | Local type is ambiguous; add an ascription (for unconstrained pack type parameters, supply explicit `.[T1, T2]`) |
| E0640 | Ambiguous method |
| E0642 | Impl violates coherence, or a handwritten `Copy` impl |
| E0650 | Unused non-`Unit` value |
| E0651 | Unused `Result`, `Option`, or `Task`. A bare `spawn` statement is not this error |
| E0652 | Invalid `defer` statement (control-flow escape, `async`, nested `defer`, bare `let`/`var`, or `comptime`) |
| E0660 | Assignment target is not a mutable place |
| E0620 | `?` on `Option` but the success type is not `Option` |
| E0621 | `?` on `Result` but the function has no `fails` effect |
| E0622 | `Result` used where both `fails` and `match` would typecheck; fixes are not machine-applicable |
| E0623 | `?` on a type that is neither `Option`, `Result`, nor `Try` |
| E0801 | Effect not in the caller's set |
| E0803 | More than one `fails` clause |
| E0804 | Effects not in canonical order (machine-applicable reorder) |
| E0807 | Blocking `io` called from `async` without `blocking` |
| E0810 | Effect variable has no unique instantiation |
| E0901 | Non-exhaustive `match`. Guarded arms can be skipped. The diagnostic suggests one unguarded pattern, such as `.some(false)`, or reports that coverage analysis reached its depth limit. |
| E0902 | Refutable pattern in `let` or `var` |
| E0904 | Mixed bare `break` and `break` with a value |
| E1040 | `inout` aliasing another argument |
| E1042 | Bound type would escape (return, store, or spawn) |
| E1044 | Use of a moved resource |
| E1046 | `Enter` token used outside `with` |
| E1048 | Second live borrow conflicts with `inout` |
| E1049 | Missing `inout` on an argument or receiver. Machine-applicable |
| E1051 | Unconsumed or discarded `linear` value (`linear struct`/`linear enum`) |
| E1052 | `linear` type cannot implement `Drop` or derive `ZeroizeOnDrop` |
| E1201 | Spawn outside `scope` |
| E1202 | `spawn` operand is not a call or a short closure |
| E1204 | Value is not `Send`, or a node in the transferred graph is still aliased by the parent and is not frozen |
| E1206 | Retired in 0.2. Cancellation is not a `fails` value. Do not reuse |
| E1301 | Const evaluation panicked or exceeded the step limit |
| E1302 | Invalid compile-time operation or input. Check runtime dependencies, overrides, assets, arithmetic and evaluation limits. In `comptime`, only sequences support an index/element pair and only ranges or counts take a positive `by` step |
| E1310 | `old` of a local |
| E1312 | `example` uses `io` or `async` |
| E1401 | Unsupported ABI, target or code generation failure. `extern` uses `"C"`; check the target in the message for unsupported intrinsics such as `std.env.arg_view` on Wasm |
| E1502 | Content hash not in the package index |
| E1601 | Construct is outside the Stage 0 subset |
| E1703 | Borrow of a potentially unaligned packed field, including implicit borrows by `#expr` or indexed iteration. Copy the field to an aligned local first |
| E1901 | `@realtime` function may allocate, free, block, perform `io`/`async`/user effects, or call an `extern` fn not marked `@realtime_assume`. The message names the root, the operation, and the call chain (for example, via cb -> f -> g); a note points at the offending site. Fix (not machine-applicable): mark an audited callee or `extern` fn `@realtime_assume`, or take an owned heap parameter by `ref` |
| E1910 | Contract (`requires` / `ensures`) refuted statically |
| E1911 | Runtime trap (div-by-zero, overflow, shift, or out-of-bounds) proved reachable statically under `--verify-traps` |
| L2201 | `fails` function whose success type is `Result` |
| L2204 | Public function with no doc comment |
| L2210 | `scope` that spawns nothing |
| L2211 | Binding is never read |
| L2212 | Bare pattern binding uses a variant's name. Machine-applicable: insert `.` |
| L2220 | Unbounded file read (`read_to_string` / `read_file`) |
| L2221 | Unbounded / duplicate-key JSON parse (`std.json.parse`) |
| L2222 | Non-atomic file write (`write_string` / `write_bytes`) |
| L2223 | Non-literal SQL string passed to `std.sqlite` |
| L2224 | Constant array index out of bounds |
| L2225 | Potential path traversal: tainted path passed to `std.fs` (use `SafePath`) |
| L2226 | Potential command injection: tainted input passed to `std.proc` |
| L2227 | Potential XSS: tainted string passed to HTML response sink (use `SafeHtml`) |
| L2228 | Potential SSRF: tainted URL or host passed to outbound HTTP/TCP request (use `SafeUrl`) |

Codes not listed here are unallocated. Unallocated codes inside a range may be assigned by later drafts. A code, once shipped in a compiler, is not recycled.

### Numeric conversions: lossless `as` casts and truncating `std.rt` functions

`expr as Type` casts only when every source value is exactly representable in the target (SPEC section 12.7); a lossy pair is `E0602` at the whole cast. For conversions that can lose information, range-test first and convert explicitly with a `std.rt.to_*` function inside the test. Conversions are imported (`use std.rt (to_u8)`) or called qualified (`std.rt.to_u8(expr)`):

| Target type | Conversion | Also |
| --- | --- | --- |
| `Int` / `I64` | `to_int` | `I64` is the same type as `Int`; there is no `to_i64` |
| `I32` | `to_i32` | |
| `U8` / `U16` / `U32` / `U64` | `to_u8` / `to_u16` / `to_u32` / `to_u64` | |
| `USize` / `ISize` | `to_usize` / `to_isize` | |
| `F32` / `F64` | `to_f32` / `to_f64` | `f64_to_int` converts `F64` to `Int` |
| `Char` | `to_char` | invalid code points become U+FFFD (below) |

There is no `to_i8` or `to_i16`: an `as` cast to `I8`/`I16` is identity-only, so only values already of that type (suffixed literals such as `1i8`, arithmetic on `I8`/`I16`) can be cast there.

The integer conversions accept integer, `Bool`, and `Char` sources (anything else is `E0601`); a `F64` source needs `f64_to_int`. They are **unchecked bit conversions**, not range checks, and never panic:

- Narrowing truncates modulo 2^n: `to_u8(300)` is `44`, `to_u16(65537)` is `1`, `to_i32(4294967297i64)` is `1`.
- A negative value converted to an unsigned type wraps modulo 2^n: `to_u8(-1)` is `255`, `to_u64(-1)` is `18446744073709551615`.
- Bits reinterpreted at the same width change meaning: `to_int(18446744073709551615u64)` is `-1`, `to_i32(4294967295i64)` is `-1`.
- Widening follows the source sign: signed sources sign-extend (`to_int(-300i32)` is `-300`, `to_int(-1i8)` is `-1`), unsigned sources zero-extend (`to_int(255u8)` is `255`). `Bool` converts to `0`/`1` and `Char` to its code point.
- `f64_to_int` truncates toward zero (`1.9` to `1`, `-1.9` to `-1`) and saturates at the `Int` bounds (`1.0e30` to `Int` max).
- `to_char` is the exception: it does not truncate. Negative values, surrogates, and values above U+10FFFF become U+FFFD.

For a checked narrowing, test the range first and convert only inside it:

```sweat
module conv

use std.rt (to_u8)

fn byte_checked(v: Int) -> Option[U8] {
  if v >= 0 && v <= 255 { Option.some(to_u8(v)) } else { Option.none }
}
```
