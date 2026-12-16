# Sweat Draft 0.2 Specification Audit

Audit of [`SPEC.md`](../SPEC.md), [`docs/grammar.lark`](grammar.lark), [`docs/diagnostics.md`](diagnostics.md), and [`README.md`](../README.md).

## Summary

- **Spec examples:** All **32 / 32** `sweat` code blocks in `SPEC.md` lex cleanly under Section 6 and parse unambiguously under [`docs/grammar.lark`](grammar.lark) (verified with Lark Earley + `ambiguity="explicit"` via [`tests/check_spec.py`](../tests/check_spec.py)).
- **Diagnostic codes:** Every error/lint code referenced in `SPEC.md` is reserved in [`docs/diagnostics.md`](diagnostics.md).
- **Findings:** 12 concrete bugs, ambiguities, or design tensions were found across the spec and grammar (detailed below).
- **Resolution status:** 1.1–1.5 and 3.4 are **fixed**. 2.1–2.4 are **documented**: `SPEC.md` now describes what the compilers do. 3.1 is **documented** and rejected with the new diagnostic `E0206`. 3.2 and 3.3 are **won't fix**, with a note in `SPEC.md` section 8. `tests/check_spec.py` now also runs 13 grammar accept/reject cases for these findings.

---

## 1. Normative Spec vs. Grammar Bugs

### 1.1 `assert` and `with` are missing from the Section 5.3 keyword list
- **Where:** `SPEC.md` Section 5.3 (lines 375–381) vs. `docs/grammar.lark` (`WITH: "with"`, `ASSERT: "assert"`).
- **Issue:** Section 5.3 lists 50 keywords, omitting `assert` and `with`, even though both are unconditional keywords in the grammar (`stmt: ... | ASSERT line_expr SEMI`, `with_expr: WITH line_expr AS pattern block`). (`old` and `result` are also in `grammar.lark`, but are explicitly documented as contextual in Section 6.3.)
- **Fix:** Add `assert` and `with` to Section 5.3.
- **Status: fixed.** Section 5.3 now lists `assert` and `with`.

### 1.2 Doc comments cannot attach to enum variants (contradicts Section 5.1)
- **Where:** `SPEC.md` Section 5.1 (line 363) vs. `docs/grammar.lark` line 43 (`variant`).
- **Issue:** Section 5.1 states *"A run of `DOC` tokens attaches to the next item, field, variant, or import."* However, `variant` is defined as `path_seg (LPAR variant_fields RPAR)? SEMI` with no leading `DOC*`. Writing `/// doc` above an enum variant fails to parse.
- **Related:** `extern_member` also lacks `DOC*` and `vis?`, so `extern "C"` declarations cannot carry doc comments or be `pub`/`pub(pkg)`.
- **Fix:** Change `variant` to `DOC* path_seg (LPAR variant_fields RPAR)? SEMI` (and consider `DOC* vis?` on `extern_member`).
- **Status: fixed.** In the grammar, `variant` is `DOC* IDENT ...` and `extern_member` is `DOC* vis? ...`. The self-hosted parser accepts visibility on extern members and sema honors it, so a `pub` extern member can be used from another module and a private one gives `E0412`. A trailing doc in an `extern` block is `E0203`. `sweat doc` renders variant docs and a new "Extern" section. Section 5.1 and section 18.1 are updated.

### 1.3 Grammar ambiguity on leading `DOC*` in `file` and `snippet`
- **Where:** `docs/grammar.lark` lines 10–14 and 21.
- **Issue:** `file: DOC* module_decl? import_decl* item*` has a leading `DOC*`, while `module_decl`, `import_decl`, and `item` each also begin with `DOC*`.
  - Under Earley (`ambiguity="explicit"`), `/// doc\nmodule m\n` and `/// doc\nfn f() -> Unit {}\n` each produce ambiguous parse trees (attaching `DOC` to `file` vs. to `module_decl`/`item`).
  - Under LALR(1), this produces widespread reduce/reduce conflicts.
  - A file containing only `/// orphan\n` parses as a valid `file`, contradicting Section 5.1 (*"A `DOC` that is not in that position is `E0203`"*).
- **Fix:** Remove the redundant leading `DOC*` from `file` and `snippet`.
- **Status: fixed.** The leading `DOC*` is gone from `file` and `snippet`. A doc-only file is rejected by the grammar and is `E0203` in the compiler.

### 1.4 `path_seg` allows `io` and `Self` in declaration and binding names
- **Where:** `SPEC.md` Section 4.7 (line 288) & Section 5.3 (lines 387–391) vs. `docs/grammar.lark` (`path_seg: IDENT | IO | CAPSELF`).
- **Issue:** Section 4.7 says *"`io` is a keyword, so the error variant is `network`, not `io`."* Section 5.3 says *"A keyword cannot be a name, except `io` and `Self` used as path segments."* Yet almost every declaration rule (`fn_sig`, `struct_item`, `field`, `enum_item`, `variant`, `var_line`, `param`, `cons_pat`) uses `path_seg` instead of `IDENT`. Consequently, `enum E { io }`, `fn Self() -> Unit {}`, and `let Self = 1` all parse as valid syntax.
- **Fix:** Use `IDENT` for binding/declaration names and reserve `path_seg` strictly for `path`, postfix `.path_seg`, and `effect` (or reject `IO`/`CAPSELF` in non-path positions in the parser/resolver).
- **Status: fixed.** The grammar now uses `IDENT` for all declaration, field, variant, parameter, binding, named-argument, and import-alias names. The self-hosted parser reports the new code `E0205` for `io` or `Self` in those positions. The compiler's own `EffRes.io` field was renamed to `has_io`.

### 1.5 `ensures` lexer mode breaks field/method access named `result` or `old`
- **Where:** `SPEC.md` Section 6.3 (line 486) vs. `docs/grammar.lark` (`path_seg`).
- **Issue:** Inside `ensures`, the lexer unconditionally converts `result` and `old` into `RESULT` and `OLD` tokens. Because `post_op` expects `DOT path_seg` (which excludes `RESULT` and `OLD`), an expression like `ensures self.result == 0` fails to parse.
- **Fix:** Either allow `RESULT`/`OLD` after `DOT` in `post_op`, or suppress `ensures` keyword conversion immediately after `DOT`.
- **Status: fixed.** The lexer, and the reference lexer in `tests/check_spec.py`, do not convert an identifier right after `DOT`. Section 6.3 says so.

---

## 2. Semantic & Design Tensions

### 2.1 `unsafe` blocks vs. the `unsafe` effect (blocks safe abstractions)
- **Where:** `SPEC.md` Section 4.9 (lines 327–336), Section 14.9 (line 1386), Section 23 (line 1823).
- **Issue:** Section 14.9 states: *"A function with the `unsafe` effect may contain `unsafe` blocks. An `unsafe` block may: dereference and forge `RawPtr`, call `unsafe` functions..."*
  - If only `unsafe` functions may contain `unsafe` blocks, there is no way for a safe function (such as `std.io.println`, which has effect `io` and no `unsafe`) to encapsulate unsafe operations (`RawPtr`, syscalls) once it becomes an ordinary library function.
  - Meanwhile, Section 4.9's `write_all(...) unsafe io -> ISize` calls `extern` `write(...)` directly without an `unsafe { ... }` block.
- **Fix:** Clarify whether `unsafe { ... }` discharges the `unsafe` effect inside a safe function (standard capability encapsulation, like Rust) while `fn ... unsafe` marks an unsafe-to-call function whose callers need an `unsafe` block or `unsafe` effect.
- **Status: documented.** Test programs confirm the compiler encapsulates like Rust. An `unsafe` block in a safe function is allowed and discharges the effect. Calling an `unsafe` function, an `extern` function, or an `unsafe` intrinsic outside a block or the effect is `E0801`. A function with the `unsafe` effect may use these operations directly, which covers `write_all` in section 4.9. Section 14.9 is rewritten to say this.

### 2.2 Stage 0 `Buf` fields lack `pub` and `Stage 0` has no `impl`
- **Where:** `SPEC.md` Section 21 (lines 1748, 1757–1768).
- **Issue:** `Buf` is returned by `std.rt.buf_alloc`, and its definition in Section 21 declares `ptr`, `len`, `cap` with default (module-private) visibility. Since Stage 0 has no `impl` blocks/methods, user modules (including Stage 1) cannot read `buf.ptr` to pass to `std.rt.load_u8`/`store_u8` unless `Buf`'s fields are `pub` (or accessor intrinsics exist).
- **Stage 0 decision:** In our Stage 0 implementation, `Buf`'s fields (`ptr`, `len`, `cap`) are exposed as `pub` in `std.rt`.
- **Status: documented.** Section 21 now declares `pub resource struct Buf` with `pub` fields, as in the historical Stage 0 checker.

### 2.3 Stage 0 `extern "C"` vs. no libc / standalone `ET_EXEC`
- **Where:** `SPEC.md` Section 20.4 (line 1730) vs. Section 21 (line 1752).
- **Issue:** Section 20.4 requires Stage 0 binaries to *"not link libc and must not call anything but syscalls"*, and Section 21 emits a single static `ET_EXEC` with no dynamic linker or external `ld`. Section 21 also lists `extern "C"` of integer and pointer types as accepted. While `extern "C" { struct ... }` works cleanly for C-layout structs, calling an external `extern "C" fn` has no object/library to link against in Stage 0 unless it resolves to an `export`ed Sweat function in the same build.
- **Stage 0 decision:** Stage 0 accepts `extern "C"` structs and declarations; calling an `extern "C" fn` resolves to a matching `export` symbol if defined in the package, or diagnoses an unresolved/unsupported external symbol.
- **Status: documented.** Section 21 states the rule. The behavior was checked with Stage 0: a matching `export` links and runs, and a missing one is `E1401`.

### 2.4 Stage 0 static `String` inspection
- **Where:** `SPEC.md` Section 21 (line 1770).
- **Issue:** Stage 0 represents string literals as static `(ptr, len)` in `.rodata` and has no methods (`impl`). Without intrinsics to extract the pointer/length (or `std.rt.syscall` accepting string literals), Stage 1 cannot inspect static strings other than passing them to `std.io.println`. Providing `std.rt.str_ptr(s: String) -> RawPtr` and `std.rt.str_len(s: String) -> USize` bridges this cleanly without changing any syntax.
- **Status: documented.** Stage 0 already provides both intrinsics (checked with a test program). Section 21 now lists them.

---

## 3. Minor Grammar & Formatting Notes

1. **No tuple field indexing (`t.0`) and no struct destructuring patterns (`Point(x: x, y: y)`):** Tuples can be created `(1, 2)` and destructured with `let (a, b) = t`, but `t.0` does not parse (`post_op` requires `DOT path_seg`). `()` cannot appear as a pattern (`let () = ...` fails; use `_`).
   - **Status: documented, not implemented.** `t.0` would need tuple-offset support at about 100 field-access sites across the x86-64, AArch64, and Wasm32 backends and the optimizer, because they read struct field tables directly. That is not safe to add alongside the other fixes. The parser now reports `E0206` for `t.0`, `t.0.1`, and `Name(...)` destructuring patterns, with a hint to use `let (a, b) = t` or `p.x`. Section 10.2 documents both restrictions and the `()` pattern.
2. **LALR(1) conflict in `select_arm`:** `select_arm` allows both `pattern EQ line_expr block` and `line_expr block`, which share prefixes (`literal`, `path_seg`, `(...)`) requiring >1 token of lookahead or backtracking in LR/LL parsers.
   - **Status: won't fix.** The grammar is normative for Earley, which parses it unambiguously. The self-hosted parser scans ahead for `EQ` at bracket depth 0 (`select_arm_has_eq`). A note in section 8 explains this. An LR(1) rewrite would make the rule harder to read and would not change the language.
3. **Illustrative terminal regexes in `docs/grammar.lark`:** `INT`, `FLOAT`, `STRING`, `CHAR`, and `BYTES` at the bottom of `docs/grammar.lark` omit hex/binary/suffixes/escapes/raw strings from Section 5.4; the normative Section 6 custom lexer handles these.
   - **Status: won't fix.** The terminals stay illustrative. Section 8 now says so and points to sections 5.4 and 6.
4. **Minor canonical-form drifts in `SPEC.md` examples:**
   - Block #7 (`SPEC.md` line 249): `use std.sync (channel, Channel, Sender, Closed)` — selected names are not sorted (Section 7 line 514).
   - Block #27 (`SPEC.md` line 1483): `fn wait(...)` is 83 columns (exceeds Section 7's 80-column wrap limit).
   - Section 6.4 (`SPEC.md` line 493): prints `io` lowercase instead of `IO` in the token dump (clarified on line 498).
   - **Status: fixed.** Imports are sorted by byte value (`Channel, Closed, Sender, channel`), and section 7 now says that the sort compares bytes and that `sweat fmt` keeps the written order. `wait` is wrapped one parameter per line. The token dump prints `IO`.
