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
| E0005 | `#` is reserved |
| E0006 | Ill-formed UTF-8 |
| E0007 | Unclosed string, character literal, or block comment |
| E0201 | Retired in 0.2. There is no block colon. Do not reuse |
| E0202 | Retired in 0.2. Empty blocks are `{}`. Do not reuse |
| E0203 | Doc comment not attached to a module, item, field, variant, `extern` member, or import |
| E0204 | Unbalanced bracket |
| E0205 | `io` or `Self` used as a declaration, field, variant, parameter, binding, or import-alias name |
| E0206 | Unsupported tuple index (`t.0`) or struct destructuring pattern; destructure with `let (a, b) = t` or read `p.x` |
| E0210 | Comparison chain such as `a < b < c` |
| E0220 | Compound expression used as an argument |
| E0401 | Unresolved name |
| E0404 | Import cycle in initialization (none is allowed; constants must be acyclic) |
| E0408 | Import collides with an item in the same module |
| E0410 | Module path does not match the file |
| E0601 | Type mismatch |
| E0608 | Missing return type or parameter type on a function item |
| E0630 | Local type is ambiguous; add an ascription |
| E0640 | Ambiguous method |
| E0642 | Impl violates coherence, or a handwritten `Copy` impl |
| E0650 | Unused non-`Unit` value |
| E0651 | Unused `Result`, `Option`, or `Task`. A bare `spawn` statement is not this error |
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
| E1201 | Spawn outside `scope` |
| E1202 | `spawn` operand is not a call or a short closure |
| E1204 | Value is not `Send`, or a node in the transferred graph is still aliased by the parent and is not frozen |
| E1206 | Retired in 0.2. Cancellation is not a `fails` value. Do not reuse |
| E1301 | Const evaluation panicked or exceeded the step limit |
| E1310 | `old` of a local |
| E1312 | `example` uses `io` or `async` |
| E1401 | `extern` ABI string is not `"C"` |
| E1502 | Content hash not in the package index |
| E1601 | Construct is outside the Stage 0 subset |
| E1901 | `@realtime` function may allocate, free, block, perform `io`/`async`/user effects, or call an `extern` fn not marked `@realtime_assume`. The message names the root, the operation, and the call chain (for example, via cb -> f -> g); a note points at the offending site. Fix (not machine-applicable): mark an audited callee or `extern` fn `@realtime_assume`, or take an owned heap parameter by `ref` |
| L2201 | `fails` function whose success type is `Result` |
| L2204 | Public function with no doc comment |
| L2210 | `scope` that spawns nothing |
| L2211 | Binding is never read |
| L2212 | Bare pattern binding uses a variant's name. Machine-applicable: insert `.` |

Codes not listed here are unallocated. Unallocated codes inside a range may be assigned by later drafts. A code, once shipped in a compiler, is not recycled.
