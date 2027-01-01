# Sweat language specification

Alpha 1.1 (1.1.7). The self-hosted compiler lives in [compiler/](compiler/). Language and library APIs may change during the preview. See the [quick start](README.md#quick-start) for a first project.

The language name is Sweat. Source files use `.swt`. The command is `sweat`, the cache directory is `.sweat/`, the manifest is `sweat.json`, and the lockfile is `sweat.lock`. Symbols use the prefix `_SW`.

The license of an implementation, and of this text, is MIT (SPDX `MIT`). The text is [`LICENSE`](LICENSE). "Sweat" and `sweat.sh` are trademarks of Tase Technologies (see [`TRADEMARK.md`](TRADEMARK.md)). Copyright (c) 2026 Tase Technologies.

This document is normative for lexing, semantics, canonical form, and compiler obligations. Concrete syntax over tokens is normative in [`docs/grammar.lark`](docs/grammar.lark), copied in section 8. Diagnostic JSON is normative in [`docs/diagnostics.md`](docs/diagnostics.md). An example in a `sweat` block that does not parse with that grammar is a bug in the draft.

**Must**, **must not**, and **may** constrain a conforming implementation.

## 1. Goals

Sweat has three readers of one source file: a person, an agent writing the next edit, and a compiler that checks the edit and runs it without a garbage collector.

1. A person can read a function cold. The surface is functions, structs, enums, `if`, `match`, and braces.
2. An agent can emit it under a constrained decoder. The token grammar is context-free. Every construct has one canonical formatting. Keywords are short. A newline normally ends a statement.
3. Safe code meets Rust's safety bar without a lifetime surface: no null, no use-after-free, no data race, sum types, exhaustive `match`. A borrow cannot be returned or stored. That is the trade for deleting lifetimes.
4. The compiler does its own work. A debug rebuild recompiles a changed function and relinks. Callers rebuild when that function's interface hash changes, not when only its body changes. Monomorphs are cached. Neither path calls LLVM, Cranelift, GCC, or another language's code generator. This draft does not claim a measured compile time.
5. The core stays small. Libraries and tools carry the features.
6. The binary stays light. No garbage collector and no cycle collector. The scheduler is linked only when a program uses `async`. Reference counts are deleted by the optimizer when they are redundant. Hello world, as a design target, is a static Linux ELF under 1024 bytes that issues syscalls and does not link libc.
7. Tooling is part of the language: JSON diagnostics with edits, a language server, an MCP server, and content hashes for definitions.
8. The compiler hosts itself. A verified Sweat compiler seed compiles Stage 1. Stage 2 is accepted when the binary produced by compiling the compiler with itself matches a second compilation of those same sources byte for byte. The backend emits machine code. The first target is x86-64 Linux ELF. AArch64 Linux is next and is not required for the first self-host.

## 2. Non-goals

- LLVM, Cranelift, GCC, an external assembler, or the system linker.
- A tracing garbage collector, a cycle collector, and any collector that stops threads to scan stacks.
- Lifetimes, lifetime parameters, and higher-rank trait bounds.
- Algebraic effect handlers and resumable effects.
- Syntactic or procedural macros.
- Inheritance and abstract classes.
- Subtyping, except `Never` coercing to any type, a static string literal coercing to `String`, and lossless implicit numeric widening (section 12.7).
- User-defined operators or user-defined precedence.
- Higher-kinded types and generic associated types.
- Unstructured concurrency (`go`, detached tasks) in safe code.
- Catching panics, and catching cancellation.
- Reflection, `eval`, and a mandatory JIT.
- Proving contracts. Contracts are checks and, when the unsound flag is on, optimizer assumptions.
- Undefined behavior in safe code, in debug or release.
- COFF, Mach-O, and non-Linux targets in the first self-hosted compiler.
- Source compatibility with any existing language.

## 3. Small core, large library

"Feature packed" and "the whole language fits in a person's head" conflict. Sweat resolves it by splitting **core** from **library**.

The core is what the grammar and the safety checker know:

- modules, imports, `pub`, `pub(pkg)`
- functions, closures, structs, enums, aliases, constants
- generics, traits, impls, associated types
- `if`, `match`, `while`, `for`, `loop`, `return`, `break`, `continue`
- `let`, `var`, assignment
- effects `unsafe`, `async`, `io`, `fails`
- `ref` and `inout`
- `scope`, `spawn`, `select`, `with`
- `requires`, `ensures`, `example`, `test`, `assert`
- `extern` and `export`
- the operators in the grammar, lowered to a fixed set of traits

`List`, `String`, `Map`, channels, `Mutex`, `Atom`, files, formatting, and JSON are ordinary `std` types. A handful are **lang items**: the compiler lowers `?`, `for`, `+`, and task spawn through their paths (section 23). A program that never mentions `async` does not contain the scheduler.

A new keyword has to pay for itself by making a safety property visible in the parse, or by deleting a worse spelling. `scope` pays for itself because a leaked task is then a parse error. `channel` does not: it is a struct in `std.sync`.

## 4. Tour

These programs parse. Later sections define them. The prelude is in scope (`Option`, `Result`, `Int`, `Bool`, `Unit`, `String`, `List`, `From`, `IoError`). A program with `fn main` is `src/main.swt`, and its module line is `<package>.main`. A program with no `main` is `src/lib.swt`, and its module line is the package name.

### 4.1 Hello world

```sweat
module hello.main

use std.io

fn main() io -> Unit {
  io.println("Hello, world!")
}
```

`println` writes the text, then a newline, to standard output. It retries a short write. A failed write panics. Status 0 follows a normal return. This is also the Stage 0 hello world. Stage 0 compiles `std.io.println` of a string literal as an intrinsic; the source stays the same when the library function replaces the intrinsic.

### 4.2 Structs

```sweat
module geom.main

struct Point {
  pub x: Int
  pub y: Int
}

impl Point {
  fn new(x: Int, y: Int) -> Point {
    Point(x: x, y: y)
  }

  fn translate(inout self, dx: Int, dy: Int) -> Unit {
    self.x = self.x + dx
    self.y = self.y + dy
  }

  fn manhattan(ref self) -> Int {
    let ax = if self.x < 0 {
      -self.x
    } else {
      self.x
    }
    let ay = if self.y < 0 {
      -self.y
    } else {
      self.y
    }
    ax + ay
  }
}

fn main() -> Unit {
  var p = Point.new(1, -2)
  (inout p).translate(3, 4)
  let _ = p.manhattan()
}
```

`let` is immutable. `var` is mutable. `translate` takes `inout self`. The call writes the keyword on the receiver and wraps it: `(inout p).translate(3, 4)`. Postfix `.` binds tighter than a prefix would, so the keyword belongs inside the parentheses, on the place. A free function puts the keyword on the argument: `inc(inout n)`. `ref self` borrows for the call and the call site writes nothing extra: `p.manhattan()`.

### 4.3 Enums and match

```sweat
module shapes

enum Shape {
  circle(r: Int)
  rect(w: Int, h: Int)
}

fn area(s: Shape) -> Int {
  match s {
    .circle(r: r) {
      3 * r * r
    }
    .rect(w: w, h: h) {
      w * h
    }
  }
}
```

A variant pattern starts with `.`. A bare name in a pattern is a binding, or `_`. Constructors outside `match` stay qualified: `Shape.circle(r: 1)`. The match must be exhaustive.

For a variant with named fields, `.rect(h, w)` means `.rect(h: h, w: w)`. Fields bind by name in any order, and each field must appear once. Use `field: pattern` to rename a binding, discard a field, or match a nested pattern, as in `.rect(w, h: _)`. A variant declared with positional fields binds in declaration order and does not accept field labels.

### 4.4 Failures

```sweat
module parse

enum ParseError {
  empty
  bad_digit(c: Char)
}

fn digit(c: Char) fails ParseError -> Int {
  match c {
    '0' {
      0
    }
    '1' {
      1
    }
    _ {
      fail ParseError.bad_digit(c: c)
    }
  }
}

fn leading(s: String) fails ParseError -> Int {
  let c = match s.first() {
    .some(c) {
      c
    }
    .none {
      fail ParseError.empty
    }
  }
  digit(c)?
}
```

The type after `->` is the success value. `fails ParseError` is the failure channel. A call to `digit` has type `Result[Int, ParseError]`. `return` returns success. `fail` raises. `?` unwraps a `Result` or an `Option`. Nothing unwraps without `?`. `s.first()` returns the first Unicode scalar as `Option[Char]`. Empty input returns `Option.none`. A malformed leading UTF-8 sequence yields U+FFFD.

### 4.5 Generics

```sweat
module boxes

trait Eq {
  fn eq(ref self, other: Self) -> Bool
}

struct Box[T] {
  pub value: T
}

impl[T: Eq] Eq for Box[T] {
  fn eq(ref self, other: Box[T]) -> Bool {
    self.value.eq(other.value)
  }
}

fn all_eq[T: Eq](ref xs: List[T], item: T) -> Bool {
  var i = 0
  while i < xs.len() {
    if !xs.at(i).eq(item) {
      return false
    }
    i = i + 1
  }
  true
}
```

Type arguments use square brackets, never angle brackets, so `<` stays a comparison. Explicit type application is a dot before the brackets: `List.empty.[Int]()`. Indexing stays `xs[i]`. Ordinary `fn` items specify parameter types; omitting the result type means `Unit`. A one-line short function such as `square x = x*x` defaults both omitted types to `Int`. Local types can be inferred. `!` binds tighter than `==` and looser than a call chain, so `!xs.at(i).eq(item)` means `!(xs.at(i).eq(item))`.

### 4.6 Closures

```sweat
module clos

fn add_all(xs: List[Int], n: Int) -> List[Int] {
  xs.map(fn(x) x + n)
}

fn read_all(paths: List[String]) io fails IoError -> List[String] {
  paths.map(fn(path) io fails IoError -> String {
    io.read(path)?
  })
}
```

`map` takes a non-escaping function. `n` is `Copy` and is captured by copy. A short closure is a whole right-hand side or a whole argument. Its body is one line expression. It is not an atom: `(fn(x) x) + n` does not parse. A closure that needs a written effect, or more than one line, uses a block. The block is a compound expression and may be an argument.

### 4.7 Concurrency

```sweat
module fetch.main

use std.io
use std.sync (Channel, Closed, Sender, channel)

enum AppError {
  network(e: IoError)
  closed
}

impl From[IoError] for AppError {
  fn from(e: IoError) -> AppError {
    AppError.network(e: e)
  }
}

impl From[Closed] for AppError {
  fn from(_e: Closed) -> AppError {
    AppError.closed
  }
}

fn fetch(url: String) async io fails IoError -> String {
  io.get(url)?
}

fn worker(tx: Sender[String], url: String) async io fails AppError -> Unit {
  let body = fetch(url)?
  tx.send(body)?
}

fn main() async io fails AppError -> Unit {
  let ch: Channel[String] = channel(1)
  scope {
    let tx = ch.sender()
    spawn worker(tx, "https://example.invalid")
    let body = ch.recv()?
    io.println(body)
  }
}
```

`io` is a keyword, so the error variant is `network`, not `io`. `std.io` is still a legal path: `io` is also a path segment. `scope` on the way out of a successful body waits for its children. It does not cancel them. A bare `spawn` statement hands the `Task` to the scope. That is a use. `channel(1)` is bounded, capacity 1. The element type comes from the `let` ascription. `sender()` is an explicit clone of the sending end. Cancellation is not an error value and has no `From` impl. A name that starts with `_` may be unused.

### 4.8 Contracts and tests

```sweat
module num

fn abs(x: Int) -> Int {
  requires x != Int.min
  ensures result >= 0
  example abs(0) == 0
  example abs(-3) == 3
  if x < 0 {
    -x
  } else {
    x
  }
}

test "abs of negative" {
  assert abs(-1) == 1
}
```

`requires` runs on every call, in debug and in release. `ensures` runs in debug and in `sweat test`. A pure `example` is executed at compile time. `test` sees private items of its module and runs only under `sweat test`. Inside `ensures`, `result` and `old` are keywords. Elsewhere they are ordinary names.

### 4.9 C FFI

```sweat
module cbytes

extern "C" {
  fn write(fd: I32, buf: RawPtr, count: USize) -> ISize
  struct Timespec {
    sec: Int
    nsec: Int
  }
}

fn write_all(fd: I32, buf: RawPtr, count: USize) unsafe io -> ISize {
  write(fd, buf, count)
}

export "add" fn add(a: Int, b: Int) -> Int {
  a + b
}
```

An `extern` function is unsafe to call and is not implicitly `io`. The wrapper states `io` because this call performs I/O. A finished wrapper loops on short writes; this one only shows the spelling. Safe callers use `std.io`, which hides `RawPtr`.

### 4.10 Explicit inout

```sweat
module bump

fn inc(inout x: Int) -> Unit {
  x = x + 1
}

fn bump() -> Unit {
  var n = 1
  inc(inout n)
}
```

## 5. Lexical structure

Source is UTF-8 without a BOM. The lexer normalizes CR LF and a lone CR to LF before any other rule. A file that is not valid UTF-8 is `E0006`.

A horizontal tab, vertical tab, or form feed anywhere in the file is `E0001`. A string that needs a tab character uses the escape `\t`. Trailing space or tab before a newline, outside a string or character literal, is `E0003`. Indentation is spaces. The parser does not read indentation. Canonical indent is two spaces, and `sweat fmt` writes it.

### 5.1 Comments

- `//` starts a comment that ends at LF. The LF stays, so it can end a line.
- `/*` starts a comment that ends at the matching `*/` and may nest. An unclosed comment is `E0007`.
- `///` starts a doc comment and runs to LF, not including the LF. Each such line is one `DOC` token. A run of `DOC` tokens attaches to the next module declaration, item, field, enum variant, `extern` member, or import. A `DOC` that is not in that position is `E0203`. A file that holds only doc comments is `E0203` too.

Comments other than doc comments are not tokens. A comment-only line does not emit `SEMI`. A doc-only line does not emit `SEMI`.

### 5.2 Identifiers

An identifier matches `[A-Za-z_][A-Za-z0-9_]*`. Identifiers are ASCII on purpose: model tokenizers split non-ASCII identifiers unpredictably, and the Stage 0 lexer stays trivial. String and comment contents may be any Unicode scalar.

A binding whose name is `_` is a wildcard and binds nothing. A binding whose name starts with `_` may be unread. Any other unread binding is warning `L2211`.

### 5.3 Keywords

```
as assert async break const continue default defer dyn effect else ensures
enum example export extern fail fails fn for if impl in inout io let
loop match module pass pkg pub ref requires resource return scope select
self Self spawn struct test trait type unsafe use var where while with
true false
```

`pass` is reserved and has no production. A leftover `pass` is a parse error, not a binding. Empty blocks are `{}`. `as` is a hard keyword with three uses: the import alias, the `with` separator, and the lossless cast postfix (section 12.7).

`pkg` is a keyword. It appears in `pub(pkg)`.

`io` is a keyword and a path segment, so `std.io` and the effect `io` are both written `io`. No other keyword is a path segment. `Self` is a path segment. `self` is only the method receiver.

`old` and `result` are keywords only while the lexer is inside an `ensures` condition (section 6.3). Everywhere else they are ordinary identifiers. `sum`, `product`, `count`, `max`, `min`, `find`, `argmax`, `argmin`, `streak`, `chain`, `all`, `any`, `exclusive`, `before`, `after`, and `by` are contextual (sections 12 and 12.4) and remain legal binding, field, and function names.

There is no raw-identifier escape. A keyword cannot be a name. `io` and `Self` are path segments, never names: a declaration, field, variant, parameter, binding, or import alias named `io` or `Self` is `E0205`. The grammar writes every such name as `IDENT` and keeps `path_seg` for paths, postfix `.name`, and effects. There is no `move` keyword.

`scope`, `dyn`, and `pkg` are contextual keywords: the lexer always tokenizes the three words as keywords, but the parser accepts them as ordinary names in every position where a name is unambiguous -- bindings and pattern variables, parameters (including closure parameters), struct and enum fields (including extern struct fields), functions and methods, type and variant names, module and import names, named results, and effects -- and after `.` in a field access or place and before `:` in a named argument, a named pattern field, or a `@field_type` key. Three keyword meanings still win in their own positions: `scope` directly followed by `{` is a scope block (statement or right-hand side; as an argument it keeps the `E0220` extraction rule), `dyn` directly followed by a trait path or `fn` in type position is a dynamic type (a bare `dyn` followed by neither is the type named `dyn`), and `pkg` directly inside `pub(...)` is package visibility (`pub(pkg) pkg: Int` is a package-visible field named `pkg`). No other keyword gains a name spelling by this paragraph; in particular `else` is not a field name, and `match`, `if`, and `loop` still cannot be binding, parameter, function, or type names (`E0200`).

### 5.4 Literals

**Integers.** Decimal, `0x` hex, or `0b` binary. Underscores may separate digits without changing the value. A single underscore may precede an explicit integer suffix, as in `0xdfff_u32`. An underscore immediately after a base prefix or at the end of a literal is invalid. A suffix selects the type: `i8 i16 i32 i64 u8 u16 u32 u64 usize isize`. Unsuffixed integers take the expected integer type, or `Int` if there is none. `Int` is signed 64-bit. `I64` is the same type. The formatter does not rewrite one spelling into the other. Canonical form in examples is `Int`, with no underscores, a lowercase prefix and suffix, and no leading zeros on a decimal except the number 0. A suffix is omitted when the type is `Int`.

**Floats.** Digits, a dot, and at least one digit, optionally an exponent `e` / `E` with an optional sign. A dot followed by a second dot is the start of `..`, not a float. A dot followed by a non-digit is a field access, not a float. Suffix `f32` or `f64`; default `F64`. Canonical floats are decimal, with a digit on both sides of the dot, using `e` not `E` when an exponent is required to be exact. A value that is not exactly representable in decimal in a short spelling keeps the user's digits; the formatter must not "prettify" `0.1` into another numeral.

**Characters.** `'a'`, with escapes `\n \r \t \\ \' \0` and `\u{hex}` of 1 to 6 hex digits naming a Unicode scalar that is not a surrogate. An unknown escape is `E0004`. An unclosed literal is `E0007`.

**Strings.** `"..."` with escapes `\n \r \t \\ \" \0` and the same `\u{...}` form. A raw string is one or more `#`, then `"`, then bytes, then `"`, then the same number of `#`. Raw strings have no escapes. The canonical raw string uses the smallest hash count that does not collide with its contents. A byte string is `b` followed by either form of string; its type is `Bytes`.

In non-raw strings, `\xNN` consumes exactly two hexadecimal digits. A byte string accepts `00` through `FF` and inserts one byte, so `b"\xff"` has length one. Ordinary and triple-quoted strings accept `00` through `7F` only. Use `\u{...}` for other Unicode scalars. A malformed or out-of-range hex escape is `E0004`. Character literals do not support `\xNN`.

**Unit and booleans.** `()` is the unit value. `true` and `false` are keywords.

**Hashes in source.** A content hash is a string literal of 64 lowercase hex digits in `use "<hex>" as name`. A `#` character that opens a raw string (section 5.4, Strings) stays part of that literal; a standalone `#` that does not open a raw string is the prefix length operator (section 12.3), token `HASH`. A run of `#` characters that does not open a raw string is `E0005`; a `#` run followed by `"` opens a raw string, and if the closing quote and hashes never come the literal is unclosed (`E0007`).

### 5.5 Operators and delimiters

```
( ) { } [ ] , . : = -> ?
+ - * / %
== != < <= > >=
&& || ! & | ^ << >>
+= -= *= /= %= :=
.. ..=
```

The token `:=` is a mutable binding operator in statement position: `name := expr` is a local binding equivalent to `var name = expr` with an inferred type. It is legal only in a block or short function body, not at top level, and it cannot take a type annotation; `name: T := expr`, `let name := expr`, and `var name := expr` do not parse. Parallel forms `a, b = e1, e2`, `a, b := e1, e2`, and `var a, b = e1, e2` take two or more comma-separated targets/names and an equal number of right-hand expressions, evaluating all right-hand expressions left to right before writing or binding targets left to right (so `a, b = b, a` and `arr[i], arr[j] = arr[j], arr[i]` swap cleanly; mismatched arity is `E0200`). The compound assignment operators `min=` and `max=` (section 12) are the identifiers `min`/`max` immediately adjacent to `=`; `place min= rhs` writes `min(place, rhs)` back to `place`. A spaced `min =` is an ordinary assignment to a variable named `min`. Neither `min`, `max`, the `for` step word `by`, nor the `for` prefix words `simd`/`par` (section 12) is a keyword: all remain legal identifiers everywhere else.

The readable boolean operators `and`, `or`, and `not` are contextual aliases for `&&`, `||`, and `!` at identical precedences (`not` binds at prefix unary precedence, `and` at `&&`, `or` at `||`), and the inclusive range operator `a to b` is a contextual alias for `a..=b` (section 12.2). None of `and`, `or`, `not`, or `to` is a reserved keyword: they remain ordinary identifiers everywhere outside their exact operator positions (`let or = ...`, `fn f(from: String, to: String)`, `msg.to`, `foo(or)`, `x.not`, `not = 1`, `@cfg(not(...))`).

The character `;` produces `TYPESEMI`. It separates statements on one line, struct fields, trait method signatures, and the two parts of `[T; N]` or `[value; N]`. Extern struct fields and associated types remain newline-terminated. A leading `;`, an empty `;;`, or a `;` after `module`, an import, a contract, or a braced top-level item is invalid.

At statement depth a newline, end of file, or closing `}` still inserts `SEMI` after `;`. A simple statement accepts `SEMI`, `TYPESEMI`, or `TYPESEMI SEMI`. A compound statement or a binding ending in a compound, an `else` block, or a `comptime` block or branch ends at `}`. In a normal block it may take one `;` only when another statement follows on the same line. A `return` or `fail` with such a right-hand side takes no `;`. The same restriction applies to a standalone `else` block or `comptime` block or branch. Section 6.2 gives the rules for short functions.

`+` is not a prefix. `-`, `!`, and contextual `not` are prefixes. Comparisons do not chain: `a < b < c` does not parse (`E0210`). `spawn` is a prefix and binds tighter than `+`, so `spawn a + b` is `(spawn a) + b`. The conditional expression `cond ? then : else` (section 12.5) adds no token beyond `?` and `:`; the containment forms `x in lo..hi`, `x in lo..=hi`, `x in lo to hi`, `x in [e0, ...]`, `x in "..."`, and `x in b"..."` (section 12.6) put the existing `in` keyword at comparison precedence.

Two adjacent `+` tokens or two adjacent `-` tokens after an expression may form a statement-only postfix update, `x++` or `x--`, when the pair ends a statement (or is a bare control body before `else`). The two operator tokens must be physically adjacent on one line. `x--y` remains `x - (-y)` when the token after the pair can begin an operand, so legacy subtraction spellings are unchanged. Section 12 gives the semantics and boundaries.

## 6. Lexing and statement terminators

The lexer inserts `SEMI` automatically. An explicit `;` produces the distinct token `TYPESEMI`. The scan uses one integer for the depth of `()` and `[]`, and a stack of the depths at which `{` was opened. It does not call the parser. The parser's grammar over those tokens is context-free (section 8). `{}` do not change the parenthesis depth. Indentation is not a token.

### 6.1 Brackets and braces

- `(` and `[` increment parenthesis depth. `)` and `]` decrement it. A negative depth is `E0204`.
- `{` pushes the current parenthesis depth. `}` pops it, after the semicolon rule below.
- A newline inside a string or character literal is part of the literal. Canonical formatted strings do not contain raw newlines unless the literal is raw.
- A newline inside a block comment is not a line ending for `SEMI`.

### 6.2 Where `SEMI` is inserted

The file itself is treated as a block opened at parenthesis depth 0.

At a newline, at end of file, and immediately before `}`:

- If the current line has produced a token other than `DOC`, and
- the parenthesis depth equals the depth recorded for the current brace block, and
- the last token is not `{`, `}`, or `SEMI`,

emit `SEMI`.

Consequences:

- A newline after a finished statement emits `SEMI`. `}` on its own line does not need a semicolon before it, because the previous line already ended.
- A one-line block `{ 1 }` also parses: the lexer emits `SEMI` before that `}`.
- `{}` emits no `SEMI`. The last token is `{`.
- A newline inside `()` or `[]` does not emit `SEMI` while the depth is above the enclosing block. Argument lists break across lines.
- A `{` that opens inside parentheses, such as a closure argument, records that deeper parenthesis depth. Statements inside the braces still terminate. The surrounding call stays open.

Blank lines and comment-only lines do not emit `SEMI`. A trailing continuation is the mirror of the leading form below: a binary operator consumed on the current line binds its right operand across the following newline(s), so `a +` at the end of a line continues the expression on the next line at depth 0 as well. An explicit `;` after the operator is never elided, and short-function and macro-template lines keep their one-line rules. Because the operator precedes the newline, a trailing continuation never swallows a following statement: a statement starting with unary `-x` remains its own statement, and `return` followed by a newline still ends the return. The same trailing rule applies after a cast `as`: `x as` at the end of a line binds the cast target type on the following line(s) (section 12.7). A leading continuation works the other way: a synthetic newline `SEMI` immediately before `.seg`, `+` (not `++`), `|`, `&&`, `||`, or `as` (starting a cast, section 12.7) belongs to the expression being parsed, in every expression position and likewise after a closing `}` (where no `SEMI` is inserted); an explicit `;` is never elided, and short-function and macro-template lines keep their one-line rules.

A compound statement (`if`, `match`, `while`, `for`, `loop`, `scope`, `with`, `select`, `unsafe`, and a block closure used as a statement) ends at its closing `}` and has no `SEMI` after it. The grammar is a concatenation of `simple term` and `compound`, not a separator between all statements.

From the function name through the last body token, a short function occupies one physical line. A newline inside the signature, a braced block, a string, or an intervening block comment causes `E0200`. Attributes and documentation may appear on earlier lines. A trailing block comment after the last body token may span lines.

Inside a short function, including its nested blocks, a binding or assignment consumes the longest possible right-hand expression. A following statement may start directly with a token that cannot extend that expression, as in `double x = y:=x y+y`. Use `;` before a token that could continue it. For example, write `y:=x; -y` to avoid subtraction and `y:=x; (y+1)*2` to avoid a call. A braced control statement ends at `}` and may be followed directly by another statement. A final compound or compound-ending binding may take a trailing `;` at the end of a short function. Nested blocks follow the normal trailing-`;` rule.

A local `var name` starts at zero. The same statement boundaries apply as for `var name = 0`. For example, `sum n = var total for i in n total+=i; total` is a short function. Use `;` before a following `-`, `(` or `[`. The forms `var name[N]`, `var name[N]: ElemTy`, and mixed lists `var a, b` / `var table[257], best` (sections 10.3 and 14.2) have the same boundaries: the `[` must touch the name, and no initializer or annotation may follow a list.

A control body may be one simple statement on its header's physical line: after `if`, `else`, `while`, or `for` (including `if let`, `while let`, and `else if` chains), an assignment, statement-only postfix update, `return` with an optional expression, `break` without a value, or `continue`. A bare body has the same scope as `{ stmt }`. Use braces for bindings, expression statements, `assert`, `fail`, or `break value`. The header keyword and all tokens of the simple statement must share one physical line. A newline inside that span, including one inside a block comment, is `E0200`. An unparenthesized `else` closes the enclosing `if`, so a top-level fallback expression in a bare body needs parentheses, as in `if c x = (g() else 7)`.

`while` and `for` also accept a single nested `if`, `while`, or `for` starting on the loop header's physical line, as in `for i in n if i % 2 == 0 sum += i`. The nested control follows its own body and separator rules. A braced inner body can span lines. An `if` or `else` arm needs braces around a nested control, except for the usual `else if` chain.

In a short function (including its nested blocks and `:` bodies below), a completed bare statement may run into the next statement on the same line without `;`, provided the next token cannot continue the preceding expression. That covers a statement-only postfix update (`x++ x`, `x++ x++ x`), a `return expr` (`if x < 0 return -1 x`, where `x` is the following statement), and a bare `if`/`for`/`while` whose body is one bare statement (`if c x = 1 x = 2`, `while i > 0 i-- i`). A following `-`, `(`, `[`, or any other binary/postfix continuation still belongs to the preceding expression and keeps requiring `;` (`x++ -1`, `x++ (y)` are `E0200`), as does a following statement after a plain expression statement, `assert`, `fail`, `break`, or `continue`. Outside a short function this relaxation does not apply: in a normal `fn` block a bare body or postfix update still ends only at a newline, `;`, `}`, or an `else` that closes a bare `if` body.

At the start of a short-function statement in direct source, a gap after a place and its adjacent `--` separates the update from the next statement. For example, `x.0-- x.0` decrements a tuple field and then reads it. `x.0--x.0` and `x.0- -x.0` both subtract a negated operand. A right-hand expression such as `v=x-- y` still consumes the subtraction.

A control in a one-line short function may take a tail-of-scope `:` body instead of braces: `while c: stmt stmt`, `for pat = iter: stmt`, `if c: stmt else: stmt`, and `loop: stmt` run statements on the header's own line to the end of the enclosing scope (the enclosing `}` or the end of the line). Nested `:` bodies run to the end of the outer body, and an if-then `:` body stops before its `else`. A control `:` body is legal only inside a short function. An empty body after `:`, a colon on a later line, or a control `:` body in a normal multiline `fn` is `E0200`. Use `{ ... }` for an empty or multiline body.

An `else` may directly follow the then-body. A trailing block comment may span lines before the separator or `else`; a newline inside that comment does not itself separate statements. Macro expansion uses the existing macro logical-line mapping; direct source is checked against physical lines.

`else` is parsed after the `}` that closed the `if` block. The dangling-else ambiguity does not arise. Both of these parse, and the formatter prints the first:

```sweat
module el

fn f(c: Bool) -> Int {
  if c {
    1
  } else {
    2
  }
}
```

```sweat
module el2

fn f(c: Bool) -> Int {
  if c {
    1
  }
  else {
    2
  }
}
```

### 6.3 `ensures` mode

When the lexer emits `ensures`, identifiers `old` and `result` are keywords until the `SEMI` that ends that condition. Parentheses do not end the mode. An identifier right after `DOT` stays an `IDENT`, so `ensures self.result == 0` reads the field `result`. `requires` and `example` do not enter this mode.

### 6.4 Hello world, as tokens

```text
MODULE hello DOT main SEMI
USE std DOT IO SEMI
FN main LPAR RPAR IO ARROW Unit LBRACE
IO DOT println LPAR "Hello, world!" RPAR SEMI
RBRACE
```

`io` is the token `IO` in both the effect and the path `std.io`.

### 6.5 What may nest inside parentheses

An ordinary `if` (including `else if` chains and `if let`) and a `match` may appear as a call argument, an assignment right-hand side, or a nested operand: their braced bodies end at `}`, so the following `,`, `)`, operator, or statement keeps a single owner. A continuation after the closing `}` binds on that same line; a leading continuation starter (above) also binds on the following line, while other continuations (`(`, `[`, other operators) do not. An explicit `;` on the closing brace's own line terminates a braced right-hand side (`let v = if ... { ... } else { ... };`). `loop`, `scope`, `with`, `select`, `unsafe`, and `handle` remain statements or right-hand sides, not arguments or nested operands. A closure is an argument. Bind any other compound, then pass the name. The diagnostic `E0220` offers that extraction as a fix. It is not machine-applicable, because it introduces a name. Under `--stage0`, `if` and `match` keep the extraction rule above in argument and nested positions.

## 7. Canonical form

`sweat fmt` prints the canonical form. It parses. It does not typecheck. It does not rewrite a function call into a method call, and it does not rewrite `I64` into `Int` or the reverse. Formatting is idempotent. Interface hashes and body hashes are computed on canonical form (section 19.3).

- Line ending LF, no trailing space, final newline at end of file.
- The opening `{` is the last token on the header line.
- The matching `}` is on its own line, except the forms `} else {` and `} else if`, which occupy one line.
- Indent is exactly two spaces per brace level. The parser ignores a different indent; the formatter does not.
- Prefer one statement per line in ordinary blocks. The formatter writes spaces around operators (`x + 1`, `a := x`). A short function stays on one physical line and retains omitted types. The declaration uses spaces around `=` (`square x = x*x`); operators in the body are tight (`x+1`, `a:=x`), and a space separates adjacent statements. An explicit separator within a line is written `; `. The formatter removes a trailing `;` at the end of a line and preserves separators inside a single-line `struct` or `trait` form. A postfix update is written tight to its target (`x++`, `x--`). An unbraced control body stays on its header line; if another statement follows on that line, write `; `. Short functions keep compact spellings for `#s`, loop heads (`for i=n by k`, `par simd for i=n by k`), named results (`->v=`, `->v: Int=`, `->v=1:body`), tail blocks (`while c:body`) and commas in lists (`var table[257],best`). The `=` in `min=` and `max=` always stays attached.
- No blank line inside a block. One blank line between top-level items. No blank line between a signature and its body.
- Imports are sorted by path, one per line, with selected names sorted inside `()`. Both sorts compare bytes, so uppercase names come before lowercase names. The current `sweat fmt` keeps the written import order. Canonical examples are sorted by hand.
- Effects stay between `)` and `->`, in this order: effect variables in the order of their `effect` parameters, then `unsafe`, `async`, `io`, then at most one `fails` type. The formatter reorders. The checker accepts any order so the reorder can be a machine-applicable fix (`E0804`).
- `where` stays after the return type.
- The formatter preserves the written order of struct fields, enum variants, match arms, and named arguments.
- Function calls and positional variants stay positional. The formatter does not invent names.
- `inout` on a free-function argument stays on that argument. `inout` on a method receiver stays in the form `(inout place).method(args)`.
- A variant pattern keeps its leading `.`. A constructor outside `match` keeps its type name.
- Return type `Unit` is written. An empty effect list is omitted.
- Integer and float literals follow section 5.4.
- Lines wrap at column 80. A parameter list that would pass column 80 is one parameter per line with a trailing comma. The same rule applies to call arguments and struct literals. The opening delimiter stays on the header line.

Canonical form does not reorder match arms, struct fields, enum variants, or statements. Those orders are semantic or observable through drop.

## 8. Grammar

[`docs/grammar.lark`](docs/grammar.lark) is copied below so this draft can be reviewed as one document. The two texts must match. `file` is a program. `snippet` exists so a checker can parse a fragment; it is not a second language.

```lark
// Sweat grammar, draft 0.2. Normative syntax.
// Lark EBNF. The lexer in SPEC.md section 6 produces these tokens.
// The lexer inserts SEMI at statement boundaries described in section 6.
// The character ";" is the token TYPESEMI: it separates statements on one line,
// struct fields, and trait method signatures, and separates a type from an
// array length in [T; N].
//
// file is a program. snippet is the entry the spec checker uses for tests.

start: file

file: (attr* module_decl)? import_decl* item*
snippet: (attr* module_decl)? import_decl* (item | stmt)+

module_decl: DOC* MODULE path SEMI
import_decl: DOC* vis? USE import_spec SEMI
import_spec: path AS IDENT
           | path LPAR import_name (COMMA import_name)* COMMA? RPAR
           | path
           | STRING AS IDENT
import_name: path_seg (AS IDENT)?

attr: AT path_seg (LPAR (STRING | attr_arg (COMMA attr_arg)* COMMA?)? RPAR)? SEMI?
attr_arg: path_seg | UNSAFE
item: DOC* attr* (test_item | export_item | extern_item | vis? item_body)
item_body: fn_item
         | comptime_fn_item
         | short_fn_item
         | dispatch_item
         | struct_item
         | error_item
         | enum_item
         | effect_item
         | trait_item
         | impl_item
         | type_item
         | type_function
         | const_item
         | var_item
         | param_item

vis: PUB (LPAR PKG RPAR)?

fn_item: fn_sig fn_body
comptime_fn_item: COMPTIME fn_sig fn_body
fn_sig: FN decl_name type_params? LPAR params? RPAR effects? fn_result_clause?
// Named result (`-> out: Int`, optionally `= init` before or after an
// optional where clause; the before-where form requires the clause so the
// two initializer positions stay unambiguous). Plain `-> Type` is one
// derivation; `IDENT COLON` cannot start a type, so named is distinct.
fn_result_clause: ARROW type where_clause?
                | ARROW decl_name COLON type where_clause? EQ line_expr
                | ARROW decl_name COLON type EQ line_expr where_clause
                | ARROW decl_name COLON type where_clause?
method_sig: fn_sig | FN decl_name type_params? effects? fn_result_clause?
fn_body: LBRACE contract* stmt* RBRACE
short_fn_item: short_fn_sig EQ short_body
             | short_fn_init_sig COLON short_body
short_fn_sig: decl_name LPAR short_params? RPAR short_result?
            | decl_name short_param short_result?
// `ARROW type` also covers the untyped named form `->v` (a one-segment
// path): the checker verifies a following untyped named initializer
// (`->v=init:`) starts lowercase or `_`; uppercase stays a plain type.
short_result: ARROW type | ARROW decl_name COLON type
short_fn_init_sig: decl_name LPAR short_params? RPAR short_init_result
                 | decl_name short_param short_init_result
short_init_result: ARROW decl_name EQ line_expr
                 | ARROW decl_name COLON type EQ line_expr
short_params: short_param (COMMA short_param)* COMMA?
short_param: (REF | INOUT)? IDENT (COLON type)?

// Contextual `dispatch`, `each` and final `_`. Keys are distinct Int
// literals. Each body occupies one line, with one body per successive
// integer in an inclusive range. The first parameter is an Int selector.
dispatch_item: dispatch_head dispatch_local* digit_default? param_view* each_header* (dispatch_case | dispatch_range)* dispatch_fallback RBRACE
digit_default: IDENT IDENT decl_name term
dispatch_head: IDENT decl_name LPAR short_params RPAR (ARROW type)? LBRACE
dispatch_local: VAR (var_elem | var_list | decl_name EQ line_expr) term
// Before `each`, a view uses parameters only and is visible in every arm.
param_view: IDENT decl_name EQ (HASH decl_name | HASH? decl_name view_op (decl_name | INT)) term
dispatch_key: MINUS? INT
dispatch_spec: dispatch_key (DOTDOTEQ dispatch_key)?
dispatch_case: dispatch_key short_body
dispatch_range: dispatch_range_head dispatch_row+ RBRACE
dispatch_range_head: dispatch_key DOTDOTEQ dispatch_key (COMMA dispatch_spec)* LBRACE
                   | dispatch_key (COMMA dispatch_spec)+ LBRACE
dispatch_row: short_body
dispatch_fallback: IDENT short_body
each_header: IDENT decl_name (COMMA each_element)? EQ decl_name term (stream_window | each_view | each_span)*
// Contextual mapped stream window: shifted or table-indexed odd window.
stream_window: IDENT each_window_list EQ stream_window_rhs term
stream_window_rhs: decl_name (view_op (decl_name | INT))?
                 | decl_name LSQB decl_name (view_op (decl_name | INT))? RSQB
// Contextual `view`: one operation, or a fixed-array place with a named index.
each_view: IDENT decl_name EQ decl_name (view_op (decl_name | INT) | LSQB decl_name RSQB) term
view_op: add_op | mul_op | cmp_op | shift_op | AMP | CARET | PIPE
// Contextual `span`: an explicit range over the same extent as `each`/`stream`.
each_span: IDENT decl_name EQ INT (DOTDOT | DOTDOTEQ) HASH? decl_name (MINUS INT)? span_step? term
span_step: IDENT INT
// A bracketed window has 3..31 positions, an odd count. `_` skips a slot.
each_window_list: LSQB decl_name (COMMA decl_name COMMA decl_name)+ RSQB
each_element: decl_name | each_window_list
// Only inside an arm of a group with an `each` or `stream` header. An omitted
// clause supplies the declared index and extent. EACH_DEFAULT is
// a zero-width lookahead marker, like the compiler's each_clause_ahead:
// `:`, `{`, `if`, `for`, a range, a `by` step or a reduction scale.
// After `for` also accept `while`, `return`, `break`, `continue`, a
// field/index place, a compound assignment or a postfix update.
// EACH_SPAN is a declared span name in clause position, unless bound there.
// EACH_END is a name or integer followed by `:`, `{`, `if`, `for`, `by` or a scale.
// EACH_PAIR is `before` or `after` (and in `stream`, `prefix`, `suffix`, `wrap`, `ends`).
// STREAM_* tokens are contextual markers emitted only inside `stream` dispatches.
%declare EACH_DEFAULT EACH_SPAN EACH_END EACH_PAIR
%declare STREAM_TERM STREAM_PACK STREAM_EMPTY STREAM_SCAN STREAM_FIT STREAM_REV STREAM_EDGE STREAM_FLAG STREAM_ABS STREAM_MEMO STREAM_TOGGLE STREAM_LAG
each_range: (INT | IDENT ((PLUS | MINUS) INT)?)? (DOTDOT | DOTDOTEQ | ELLIPSIS) (MINUS INT | EACH_END)?
each_clause: EACH_DEFAULT each_range? for_step?
           | EACH_SPAN
           | STREAM_FIT
           | STREAM_REV (EACH_SPAN | EACH_DEFAULT each_range? for_step?)

test_item: TEST STRING block
export_item: EXPORT STRING? fn_sig fn_body

// Contextual `linear` modifier (the compiler verifies IDENT is spelled `linear`).
struct_item: (RESOURCE | IDENT)? STRUCT IDENT type_params? where_clause? LBRACE struct_member* RBRACE
error_item: IDENT IDENT type_params? where_clause? (LBRACE struct_member* RBRACE | SEMI)
struct_member: DOC* attr* vis? method_sig fn_body
             | struct_field
struct_field: DOC* vis? field_name COLON type (EQ line_expr)? field_sep
field_sep: SEMI | TYPESEMI SEMI? | COMMA SEMI?
field: DOC* vis? field_name COLON type SEMI

enum_item: (RESOURCE | IDENT)? ENUM IDENT type_params? where_clause? LBRACE variant* RBRACE
variant: DOC* IDENT (LPAR variant_fields RPAR)? SEMI
variant_fields: named_fields | type_list
named_fields: field_name COLON type (COMMA field_name COLON type)* COMMA?

trait_item: UNSAFE? TRAIT IDENT type_params? (COLON bounds)? where_clause? LBRACE trait_member* RBRACE
trait_member: DOC* vis? assoc_type
            | DOC* vis? method_sig (term | fn_body)
assoc_type: TYPE IDENT (EQ type)? SEMI

impl_item: UNSAFE? IMPL type_params? impl_head LBRACE impl_member* RBRACE
impl_head: type FOR type where_clause?
         | type where_clause?
impl_member: DOC* vis? assoc_type
           | DOC* vis? method_sig fn_body

// Contextual `shareable` modifier (the compiler verifies IDENT is spelled `shareable`).
effect_item: IDENT? EFFECT IDENT type_params? LBRACE effect_member* RBRACE
effect_member: DOC* method_sig SEMI

type_item: TYPE IDENT type_params? EQ type (WHERE line_expr)? SEMI
type_function: COMPTIME FN IDENT LPAR type_input (COMMA type_input)* COMMA? RPAR ARROW TYPE type_block
type_input: IDENT COLON TYPE
type_block: LBRACE (type | type_if) SEMI? RBRACE
type_if: IF line_expr type_block ELSE (type_block | type_if)
const_item: CONST decl_name COLON type EQ line_expr SEMI
// Top-level mutable global: type annotation required, initializer optional
// (zero-initialized). Untyped `var x` / `var x = 1` at top level is E0200.
var_item: VAR decl_name COLON type (EQ line_expr)? SEMI
          | CONST IDENT COLON type EQ COMPTIME (block | if_expr)
param_item: PARAM decl_name COLON type EQ line_expr (WHERE line_expr)? SEMI

extern_item: EXTERN STRING LBRACE extern_member* RBRACE
extern_member: DOC* vis? FN decl_name LPAR eparams? RPAR ARROW type SEMI
             | DOC* vis? STRUCT IDENT LBRACE field* RBRACE
eparams: eparam (COMMA eparam)* COMMA?
eparam: decl_name COLON type

type_params: LSQB type_param (COMMA type_param)* COMMA? RSQB
type_param: EFFECT decl_name
          | EFFECT
          | ELLIPSIS decl_name (COLON bounds)?
          | decl_name (COLON bounds)?
bounds: bound (PLUS bound)*
bound: path (LSQB generic_args RSQB)?
where_clause: WHERE where_pred (COMMA where_pred)* COMMA?
where_pred: ELLIPSIS decl_name COLON bounds
          | type COLON bounds

params: param (COMMA param)* COMMA?
param: (REF | INOUT)? (SELF | decl_name COLON type)

effects: effect+
effect: UNSAFE | ASYNC | FAILS (errset_type | type) | path_seg
errset_type: LBRACE SEMI? errset_elem (COMMA SEMI? errset_elem)* COMMA? SEMI? RBRACE
errset_elem: errset_type | type

type: ELLIPSIS? type_core ELLIPSIS?
type_core: fn_type | atom_type
         | AT TYPE_OF LPAR line_expr RPAR
         | AT FIELD_TYPE LPAR type COMMA field_key RPAR
         | AT ELEMENT_TYPE LPAR type RPAR
field_key: STRING | field_name
name_query: (FIELD_NAMES | REFL_VARIANTS | REFL_METHODS) LPAR type RPAR
          | REFL_PARAMS LPAR type COMMA field_key RPAR
          | REFL_ATTRIBUTES LPAR type (COMMA field_key)? RPAR
fn_type: FN LPAR type_list? RPAR cleanup_effect? effects? ARROW type
cleanup_effect: DROPS LPAR IO RPAR
atom_type: path (LSQB generic_args RSQB)?
         | LSQB type TYPESEMI line_expr RSQB
         | LPAR type COMMA type (COMMA type)* COMMA? RPAR
         | LPAR type RPAR
         | DYN path (LSQB generic_args RSQB)?
         | DYN fn_type
type_list: type (COMMA type)* COMMA?
generic_args: generic_arg (COMMA generic_arg)* COMMA?
generic_arg: type | ASYNC

path: path_seg (DOT path_seg)*
// `io` is a keyword and a legal path segment, so `std.io` can be written.
// `io` and `Self` are never declaration or binding names: those use IDENT.
path_seg: IDENT | IO | CAPSELF | SCOPE | DYN | PKG | EFFECT

contract: REQUIRES line_expr SEMI
        | ENSURES line_expr SEMI
        | EXAMPLE line_expr SEMI
        | EXAMPLE block

block: LBRACE stmt* RBRACE
stmt: let_line
    | let_closure
    | let_compound
    | let_red_braced
    | let_else
    | let_comptime
    | short_binding_line
    | short_par_binding term
    | short_binding_closure
    | short_binding_compound
    | short_binding_else
    | short_binding_comptime
    | var_line
    | var_red_braced
    | var_list_stmt
    | var_par_init term
    | var_closure
    | var_compound
    | var_else
    | var_comptime
    | RETURN term
    | RETURN line_expr_no_else_block term
    | RETURN closure_line term
    | RETURN compound
    | RETURN red_braced_expr
    | RETURN else_block_expr
    | RETURN comptime_expr
    | FAIL line_expr_no_else_block term
    | FAIL closure_line term
    | FAIL compound
    | FAIL red_braced_expr
    | FAIL else_block_expr
    | FAIL comptime_expr
    | BREAK term
    | BREAK line_expr term
    | CONTINUE term
    | ASSERT line_expr term
    // Contextual `errdefer stmt` runs LIFO only when exiting via `fail` or `?`.
    | DEFER stmt
    | local_import
    | par_assign term
    | line_expr_no_else_block assign_tail? term
    | red_braced_expr TYPESEMI?
    | bare_place assign_op red_braced_expr TYPESEMI?
    | postfix_stmt term
    | else_block_expr
    | comptime_expr
    | closure_line SEMI
    | compound TYPESEMI?

assign_tail: assign_op line_expr | minmax_assign_op line_expr
           | arithmetic_op_eq line_expr (arithmetic_op_eq line_expr)+
// A multi-operator update requires a name or a single subscript of a name.
arithmetic_op_eq: PLUSEQ | MINUSEQ | STAREQ | SLASHEQ | PERCENTEQ | CARETEQ
assign_op: EQ | PLUSEQ | MINUSEQ | STAREQ | SLASHEQ | PERCENTEQ | CARETEQ
// Parallel tuple assignment and parallel mutable declarations (equal arity >= 2).
par_assign: place (COMMA place)+ EQ line_expr (COMMA line_expr)+
short_par_binding: decl_name (COMMA decl_name)+ COLONEQ line_expr_no_else_block (COMMA line_expr_no_else_block)+
var_par_init: VAR decl_name (COMMA decl_name)+ EQ line_expr_no_else_block (COMMA line_expr_no_else_block)+
// `place min= rhs` / `place max= rhs`: IDENT `min`/`max` glued to `=`.
// The checker verifies the value and physical adjacency (like postfix).
minmax_assign_op: IDENT EQ

// Statement-only postfix update. The two operator tokens must be physically
// adjacent; the spec checker enforces that adjacency. `x--y` remains `x - (-y)`.
postfix_stmt: bare_expr postfix_update
postfix_update: PLUS PLUS
              | MINUS MINUS

// Bare single-statement control bodies. `bare_expr` excludes top-level `else`
// fallback; parenthesize a fallback expression. `bare_body` requires a term
// after the statement, so a following statement needs an explicit `;` or
// newline. A bare body may instead be followed directly by `else`.
bare_stmt: bare_assign
         | bare_par_assign
         | bare_place postfix_update
         | stream_insert
         | RETURN bare_expr?
         | BREAK
         | CONTINUE
stream_insert: IDENT add
minmax_place: IDENT LPAR bare_place COMMA bare_place RPAR
bare_assign: bare_place bare_assign_op bare_expr
           | minmax_place bare_assign_op bare_expr
           | bare_place arithmetic_op_eq bare_expr (arithmetic_op_eq bare_expr)+
bare_par_assign: bare_place (COMMA bare_place)+ EQ bare_expr (COMMA bare_expr)+
bare_assign_op: assign_op | minmax_assign_op
bare_place: (decl_name | SELF) (LSQB line_expr RSQB | DOT field_seg)*
bare_expr: cond_expr
bare_body: bare_stmt term

term: SEMI
    | TYPESEMI SEMI?

local_import: USE import_spec term

let_line: LET pattern type_ann? EQ line_expr_no_else_block term
let_closure: LET pattern type_ann? EQ closure_line term
let_compound: LET pattern type_ann? EQ compound TYPESEMI?
let_red_braced: LET pattern type_ann? EQ red_braced_expr TYPESEMI?
// A refutable `pattern` here is the `let ... else` form: the else block
// runs when the pattern does not match and must diverge (E0601); the
// pattern bindings are in scope for the following statements only. A
// plain binding pattern keeps the `else` unwrap reading of let_line. A
// type annotation keeps the unwrap reading, so annotated refutable
// patterns stay E0902. See SPEC section 12.
let_else: LET pattern type_ann? EQ else_block_expr TYPESEMI?
let_comptime: LET pattern type_ann? EQ comptime_expr TYPESEMI?
short_binding_line: IDENT COLONEQ line_expr_no_else_block term
short_binding_closure: IDENT COLONEQ closure_line term
short_binding_compound: IDENT COLONEQ compound TYPESEMI?
short_binding_else: IDENT COLONEQ else_block_expr TYPESEMI?
short_binding_comptime: IDENT COLONEQ comptime_expr TYPESEMI?
var_line: VAR var_elem term
        | VAR decl_name type_ann? EQ line_expr_no_else_block term
// Zero-initialized locals list (`var a, b`, mixed with array shorthand).
// No initializer or annotation may follow the list.
var_list_stmt: VAR var_list term
var_list: var_elem (COMMA var_elem)+
var_elem: IDENT var_array_suffix?
// `var table[257]` / `var table[257]: ElemTy`: bracket must touch the
// name; the checker verifies adjacency of IDENT and `[`.
var_array_suffix: LSQB line_expr RSQB type_ann?
var_closure: VAR decl_name type_ann? EQ closure_line term
var_compound: VAR decl_name type_ann? EQ compound TYPESEMI?
var_red_braced: VAR decl_name type_ann? EQ red_braced_expr TYPESEMI?
var_else: VAR decl_name type_ann? EQ else_block_expr TYPESEMI?
var_comptime: VAR decl_name type_ann? EQ comptime_expr TYPESEMI?
type_ann: COLON type

compound: if_expr
        | match_expr
        | try_catch_expr
        | while_expr
        | for_expr
        | loop_expr
        | scope_expr
        | scoped_all
        | with_expr
        | provide_expr
        | select_expr
        | unsafe_expr
        | closure_block
comptime_expr: COMPTIME if_expr
             | COMPTIME FOR IDENT IN AT name_query block
             | COMPTIME block
else_block_expr: cond_expr ELSE block
line_expr_no_else_block: cond_expr (ELSE line_expr)?

if_expr: IF line_expr if_body
       | IF LET pattern EQ line_expr if_body
if_body: block else_clause?
       | bare_body else_clause?
       | bare_stmt else_clause
else_clause: ELSE if_expr
           | ELSE block
           | ELSE bare_body

match_expr: MATCH line_expr LBRACE arm+ RBRACE
// Contextual `try { ... } catch { arm+ }` (the compiler verifies `try`/`catch`).
try_catch_expr: IDENT block IDENT LBRACE arm+ RBRACE
arm: pattern (IF line_expr)? block

while_expr: WHILE line_expr while_body
          | WHILE LET pattern EQ line_expr while_body
          | WHILE progress_clause while_body
          | WHILE while_down while_body
          | WHILE exact_update term
while_down: search_down add (ANDAND line_expr)?
// Final IDENT is the contextual word `exactly`.
exact_update: decl_name SLASHEQ (decl_name | INT) IDENT
// A mutable Int counter, a live test and a checked step (including
// after the final iteration). The default form requires `each`.
progress_clause: decl_name EQ (bit_or range_tail | line_expr COMMA line_expr) progress_step?
               | progress_default progress_step?
progress_default: EACH_DEFAULT each_range?
progress_step: IDENT INT
while_body: block | bare_body | nested_control
for_expr: for_prefix? FOR for_pattern for_sep (line_expr | INOUT place) for_step? for_body
        | FOR digit_clause for_body
// `bits`, `digits`, `primes`, `quotients`, or `ratio` with optional width.
// A default source is available only after `digits of name`. A binding
// without its own source must be followed directly by `:` or `{` (or a bare
// body in `stream`).
digit_clause: digit_head decl_name (for_sep line_expr | digit_input)?
digit_head: IDENT (LPAR digit_width RPAR | digit_width)?
digit_width: INT
// `sum`, `pack`, or `count`, then a digit head and optional `of`.
digit_reduce: IDENT digit_head digit_input?
            | IDENT (red_seed | digit_width)? exact_marker? division_head digit_input?
exact_marker: IDENT
division_head: IDENT (LPAR digit_width RPAR | digit_width)
digit_input: IDENT prefix
power_reduce: IDENT (INT | decl_name) red_scale?
// Contextual loop prefixes `simd for`, `par for`, and `par simd for`.
// `simd` and `par` are ordinary identifiers, not keywords; the lexer
// emits the SIMD/PAR terminals only for these exact sequences on one
// physical line (the checker verifies the line), and IDENT otherwise.
for_prefix: SIMD | PAR | PAR SIMD
// `for i, x in coll` binds index and element; `(a, b)` stays a tuple pattern.
for_pattern: IDENT COMMA IDENT | pattern
for_sep: IN | EQ
// Contextual `by step`: the checker verifies the IDENT is spelled `by`
// (`by` is not a reserved keyword and is a legal variable name elsewhere).
for_step: IDENT line_expr
for_body: block | bare_body | nested_control
nested_control: if_expr | while_expr | for_expr
loop_expr: LOOP block
scope_expr: SCOPE block
// Contextual `all` in compound position only. The checker limits the
// list to 32 direct calls and verifies the pool and transfer types.
scoped_all: IDENT LPAR decl_name RPAR LBRACE scoped_arm (COMMA SEMI? scoped_arm)+ COMMA? SEMI? RBRACE
scoped_arm: (path_seg | SELF) (DOT field_seg | DOT LSQB generic_args RSQB)* LPAR args? RPAR QMARK?
with_expr: WITH line_expr AS pattern block
// Contextual `provide { layer, ... } { body }` (the compiler verifies IDENT is spelled `provide`).
provide_expr: IDENT LBRACE SEMI? provide_layer (COMMA SEMI? provide_layer)* COMMA? SEMI? RBRACE block
provide_layer: WITH path (LSQB generic_args RSQB)? LBRACE provide_op* RBRACE
             | line_expr
provide_op: FN? decl_name LPAR cparams? RPAR block
unsafe_expr: UNSAFE block
select_expr: SELECT LBRACE select_arm+ RBRACE
select_arm: DEFAULT block
           | pattern EQ line_expr block
           | line_expr block

closure_line: FN LPAR cparams? RPAR line_expr
closure_block: FN LPAR cparams? RPAR closure_head block
closure_head: effects ARROW type
            | ARROW type
            | effects
            |
cparams: cparam (COMMA cparam)* COMMA?
cparam: (REF | INOUT)? IDENT (COLON type)?

// Short signatures and bodies share one line. The grammar cannot see physical
// line spans inside a braced block, string, or block comment; the spec checker
// checks token line numbers. After an expression-RHS binding or assignment, a
// directly following statement must start with a token that cannot continue the
// right-hand side; safe_* restricts that first token.
short_body: short_binding_expr short_self_tail
          | short_final_reduction
          | short_assign short_self_tail
          | stream_table_stmt short_self_tail
          | short_return_req short_return_tail
          | short_req short_req_tail
          | short_bare_compound_stmt short_safe_body
          | short_compound_stmt short_compound_tail
          | short_ret_compound short_no_term_tail
          | short_else_expr short_no_term_tail
          | short_comptime_expr short_no_term_tail
          | postfix_stmt short_postfix_tail
          | closure_line SEMI
short_safe_body: short_binding_expr short_self_tail
               | short_final_reduction
               | short_safe_assign short_self_tail
               | stream_table_stmt short_self_tail
               | short_safe_return_req short_return_tail
               | short_safe_req short_req_tail
               | short_bare_compound_stmt short_safe_body
               | short_compound_stmt_safe short_compound_tail
               | short_ret_compound short_no_term_tail
               | safe_else_expr short_no_term_tail
               | short_comptime_expr short_no_term_tail
               | short_safe_postfix short_postfix_tail
               | closure_line SEMI
// The lexer inserts no line terminator after a closing brace.
short_final_reduction: (RETURN | FAIL)? red_braced_expr
short_self_tail: short_end
               | short_sep short_body
               | short_safe_body
short_return_tail: short_end
                 | short_sep short_body
                 | short_safe_body
short_req_tail: short_end
              | short_sep short_body
short_compound_tail: short_end
                   | short_sep short_body
                   | short_body?
short_no_term_tail: short_body?
short_postfix_tail: short_end
                  | short_sep short_body
                  | short_safe_body
short_safe_postfix: safe_or_expr postfix_update
short_end: SEMI
         | TYPESEMI SEMI
short_sep: TYPESEMI
short_binding_expr: LET pattern type_ann? EQ (short_line_expr | closure_line)
                  | VAR var_elem
                  | VAR var_list
                  | VAR decl_name (COMMA decl_name)+ EQ short_line_expr (COMMA short_line_expr)+
                  | VAR IDENT type_ann? EQ (short_line_expr | closure_line)
                  | IDENT COLONEQ (short_line_expr | closure_line)
                  | decl_name (COMMA decl_name)+ COLONEQ short_line_expr (COMMA short_line_expr)+
short_binding_compound_core: LET pattern type_ann? EQ short_compound_like
                           | VAR IDENT type_ann? EQ short_compound_like
                           | IDENT COLONEQ short_compound_like
short_compound_like: short_compound
                   | short_else_expr
                   | short_comptime_expr
short_compound_stmt: short_compound
                   | short_binding_compound_core
short_compound_stmt_safe: short_compound
                        | short_binding_compound_core
short_assign: line_expr assign_tail
            | place (COMMA place)+ EQ line_expr (COMMA line_expr)+
short_safe_assign: safe_line_expr assign_tail
                 | bare_place (COMMA place)+ EQ line_expr (COMMA line_expr)+
short_return_req: RETURN
                | RETURN short_line_expr
                | RETURN closure_line
short_req: FAIL short_line_expr
         | FAIL closure_line
         | BREAK
         | BREAK line_expr
         | CONTINUE
         | ASSERT line_expr
         | DEFER short_req
         | short_flag
         | short_line_expr
short_safe_return_req: RETURN
                     | RETURN short_line_expr
                     | RETURN closure_line
short_safe_req: FAIL short_line_expr
              | FAIL closure_line
              | BREAK
              | BREAK line_expr
              | CONTINUE
              | ASSERT line_expr
              | DEFER short_safe_req
              | short_flag
              | safe_short_line_expr
stream_table_stmt: IDENT DOTDOT? add
stream_replace: IDENT DOTDOT? add add COMMA add
// Contextual `flag` at statement start, excluding word operators and updates.
short_flag: IDENT safe_short_line_expr
short_line_expr: cond_expr (ELSE line_expr)?
short_else_expr: or_expr ELSE short_block
safe_short_line_expr: safe_cond_expr (ELSE line_expr)?
safe_else_expr: safe_or_expr ELSE short_block
short_ret_compound: RETURN short_compound_like
                  | FAIL short_compound_like


// Semicolon-free bare compounds in short functions: a bare control body
// (bare_stmt, no term) may run into a following statement that starts
// with a safe_* token (see the list alternatives requiring a safe body).
// The term-required forms above remain the only option in normal fns and
// at end of line/`}`/`else`, so the two shapes never both parse.
short_bare_compound_stmt: short_if_bare_expr
                        | short_while_bare_expr
                        | short_for_bare_expr
short_if_bare_expr: IF line_expr short_bare_if_body
                  | IF LET pattern EQ line_expr short_bare_if_body
short_bare_if_body: bare_stmt
                  | bare_stmt ELSE bare_stmt
                  | bare_stmt ELSE short_if_bare_expr
                  | short_block ELSE bare_stmt
                  | short_block ELSE short_if_bare_expr
short_while_bare_expr: WHILE line_expr short_bare_loop_body
                     | WHILE LET pattern EQ line_expr short_bare_loop_body
                     | WHILE progress_clause short_bare_loop_body
                     | WHILE while_down short_bare_loop_body
                     | WHILE exact_update
short_for_bare_expr: for_prefix? FOR for_pattern for_sep (line_expr | INOUT place) for_step? short_bare_loop_body
                   | for_prefix? FOR (each_clause | each_pair) (STREAM_SCAN line_expr)? short_bare_loop_body
                   | for_prefix? FOR INT short_bare_loop_body
                   | FOR digit_clause short_bare_loop_body
short_bare_loop_body: bare_stmt
                    | short_if_bare_expr
                    | short_while_bare_expr
                    | short_for_bare_expr

// Single-line tail-of-scope `:` bodies, short functions only (the checker
// verifies the colon is on the header line and tail-greediness: following
// statements in the enclosing list belong to the colon body, which runs
// to the enclosing `}`/end of line; an if-then colon stops before else).
colon_body: COLON colon_block_stmts
colon_block_stmts: short_binding_expr colon_self_tail
                 | short_assign colon_self_tail
                 | stream_table_stmt colon_self_tail
                 | short_return_req colon_return_tail
                 | short_req colon_req_tail
                 | short_compound_stmt colon_compound_tail
                 | short_bare_compound_stmt colon_bare_tail
                 | short_ret_compound colon_no_term_tail
                 | short_else_expr colon_no_term_tail
                 | short_comptime_expr colon_no_term_tail
                 | postfix_stmt colon_postfix_tail
                 | closure_line SEMI
colon_safe_stmts: short_binding_expr colon_self_tail
                | short_safe_assign colon_self_tail
                | stream_table_stmt colon_self_tail
                | short_safe_return_req colon_return_tail
                | short_safe_req colon_req_tail
                | short_compound_stmt_safe colon_compound_tail
                | short_bare_compound_stmt colon_bare_tail
                | short_ret_compound colon_no_term_tail
                | safe_else_expr colon_no_term_tail
                | short_comptime_expr colon_no_term_tail
                | short_safe_postfix colon_postfix_tail
colon_self_tail: colon_term colon_block_stmts? | colon_safe_stmts |
colon_return_tail: colon_term colon_block_stmts? | colon_safe_stmts |
colon_req_tail: colon_term colon_block_stmts? |
colon_compound_tail: colon_block_stmts? | TYPESEMI colon_block_stmts | TYPESEMI SEMI
colon_no_term_tail: colon_block_stmts? | TYPESEMI colon_block_stmts | TYPESEMI SEMI
colon_postfix_tail: colon_term colon_block_stmts? | colon_safe_stmts |
colon_bare_tail: colon_safe_stmts |
colon_term: TYPESEMI SEMI? | SEMI

// Blocks inside a short function use the same short-body whitespace boundary
// rule after a complete binding or assignment, but the enclosing brace ends
// each statement list instead of the physical line.
short_block: LBRACE short_block_stmts? RBRACE
short_block_stmts: short_binding_expr short_block_self_tail
                 | short_assign short_block_self_tail
                 | stream_table_stmt short_block_self_tail
                 | short_return_req short_block_return_tail
                 | short_req short_block_req_tail
                 | short_bare_compound_stmt short_block_safe_stmts
                 | short_compound_stmt short_block_compound_tail
                 | short_ret_compound short_block_stmts?
                 | short_else_expr short_block_stmts?
                 | short_comptime_expr short_block_stmts?
                 | postfix_stmt short_block_postfix_tail
                 | closure_line SEMI
short_block_safe_stmts: short_binding_expr short_block_self_tail
                      | short_safe_assign short_block_self_tail
                      | stream_table_stmt short_block_self_tail
                      | short_safe_return_req short_block_return_tail
                      | short_safe_req short_block_req_tail
                      | short_bare_compound_stmt short_block_safe_stmts
                      | short_compound_stmt_safe short_block_compound_tail
                      | short_ret_compound short_block_stmts?
                      | safe_else_expr short_block_stmts?
                      | short_comptime_expr short_block_stmts?
                      | short_safe_postfix short_block_postfix_tail
                      | closure_line SEMI
short_block_self_tail: term short_block_stmts?
                     | short_block_safe_stmts
short_block_req_tail: term short_block_stmts?
short_block_compound_tail: short_block_stmts?
                         | short_sep short_block_stmts
short_block_postfix_tail: term short_block_stmts? | short_block_safe_stmts
short_block_return_tail: term short_block_stmts? | short_block_safe_stmts
short_compound: short_if_expr
              | short_match_expr
              | short_while_expr
              | short_for_expr
              | short_loop_expr
              | short_scope_expr
              | scoped_all
              | short_with_expr
              | short_select_expr
              | short_unsafe_expr
              | short_closure_block
short_comptime_expr: COMPTIME short_if_expr
                   | COMPTIME FOR IDENT IN AT name_query short_block
                   | COMPTIME short_block
short_if_expr: IF line_expr short_if_body
             | IF LET pattern EQ line_expr short_if_body
short_if_body: short_block short_else_clause?
             | bare_body short_else_clause?
             | bare_stmt short_else_clause
             | colon_body short_else_clause?
short_else_clause: ELSE short_if_expr
                 | ELSE short_block
                 | ELSE bare_body
                 | ELSE colon_body
short_match_expr: MATCH line_expr LBRACE short_arm+ RBRACE
short_arm: pattern (IF line_expr)? short_block
short_while_expr: WHILE line_expr short_while_body
                | WHILE LET pattern EQ line_expr short_while_body
                | WHILE progress_clause short_while_body
                | WHILE while_down short_while_body
                | WHILE exact_update term
short_while_body: short_block | bare_body | short_nested_control | colon_body
short_for_expr: for_prefix? FOR for_pattern for_sep (line_expr | INOUT place) for_step? short_for_body
              | for_prefix? FOR (each_clause | each_pair) (STREAM_SCAN line_expr)? short_for_body
              | for_prefix? FOR INT short_for_body
              | FOR digit_clause short_for_body
short_for_body: short_block | bare_body | short_nested_control | colon_body
short_nested_control: short_if_expr | short_while_expr | short_for_expr
short_loop_expr: LOOP short_block | LOOP colon_body
short_scope_expr: SCOPE short_block
short_with_expr: WITH line_expr AS pattern short_block
short_unsafe_expr: UNSAFE short_block
short_select_expr: SELECT LBRACE short_select_arm+ RBRACE
short_select_arm: DEFAULT short_block
                | pattern EQ line_expr short_block
                | line_expr short_block
short_closure_block: FN LPAR cparams? RPAR closure_head short_block

line_expr: cond_expr (ELSE (block | line_expr))?
// Ternary conditional (`cond ? then : else`, right-associative through the
// else branch). It sits looser than `||` and is unambiguous against the
// postfix `?`: a postfix `?` is consumed inside `or_expr`, and a ternary
// `?` is recognised only when a same-line `:` follows at the same nesting
// depth (the checker rejects the dual postfix reading of a ternary-shaped
// `?` inside an `all`/`any` colon tail; see check_spec.py).
cond_expr: or_expr (WHEN or_expr)? (QMARK line_expr COLON line_expr)?
or_expr: and_expr ((OROR | OR) and_expr)*
and_expr: cmp_expr ((ANDAND | AND) cmp_expr)*
cmp_expr: range_expr cmp_tail?
        | stream_op_sec
stream_op_sec: cmp_op range_expr (cmp_op range_expr)*
             | IN in_rhs
             | BANG IN in_rhs
cmp_tail: cmp_op range_expr (cmp_op range_expr)*
        | IN in_rhs
        | divides_op range_expr
        | IS pattern
divides_op: IDENT
cmp_op: EQEQ | BANGEQ | LT | LE | GT | GE
// Containment at comparison precedence: `x in lo..hi`, `x in lo..=hi`,
// `x in lo to hi`, `x in [e0, e1, ...]`, `x in "..."`, `x in b"..."`,
// or (in `stream`) `x in slice`.
in_rhs: range_expr | array_lit | STRING | BYTES
range_expr: bit_or range_tail?
          | stream_open_range
          | STREAM_REV slice_range
range_tail: (DOTDOT | DOTDOTEQ | TO) bit_or
          | DOTDOT
stream_open_range: (DOTDOT | DOTDOTEQ) bit_or?
slice_range: bit_or (DOTDOT | DOTDOTEQ) bit_or?
           | (DOTDOT | DOTDOTEQ) bit_or?
bit_or: bit_xor (PIPE bit_xor)*
bit_xor: bit_and (CARET bit_and)*
bit_and: shift (AMP shift)*
shift: add (shift_op add)*
shift_op: LSHIFT | RSHIFT
add: mul (add_op mul)*
add_op: PLUS | MINUS
mul: prefix (mul_op prefix)*
mul_op: STAR | SLASH | PERCENT | PERCENTPERCENT
prefix: (BANG | NOT) prefix
      | MINUS prefix
      | PLUS PLUS bare_place
      | REF prefix
      | SPAWN prefix
      | HASH prefix
      | COMPTIME prefix
      | STREAM_ABS prefix
      | STREAM_FLAG or_expr
      | STREAM_MEMO line_expr
      | STREAM_TOGGLE cmp_expr
      | STREAM_LAG prefix
      | stream_replace
      | power_reduce
      | digit_reduce
      | postfix
postfix: atom post_op*
// `AS type` is the lossless-only cast (section 12.7): postfix, so it
// binds tighter than a prefix operator (`-x as Int` is `-(x as Int)`)
// and later postfix operators still follow it (`x as Int.abs()` casts
// first, then calls `abs`). In a `with` head the separating `as` wins
// over the cast reading: the head is parsed with casts suppressed, so
// a cast there must be parenthesized (`with (x as Int) as p { ... }`).
// Patterns and field names never contain casts (section 12.7).
post_op: LPAR args? RPAR
       | LSQB line_expr RSQB
       | DOT field_seg
       | DOT LSQB generic_args RSQB
       | QMARK
       | AS type
       | postfix_update

atom: reduction_expr | path_seg | extrema_atom
    | if_expr | match_expr | closure_block
    | AT REFLECT LPAR type RPAR
    | AT name_query
    | AT REFL_DUMP LPAR line_expr RPAR
    | AT EMBED_STR LPAR STRING RPAR
    | AT EMBED_BYTES LPAR STRING (COMMA STRING)? RPAR
    | AT FIELD_OFFSET LPAR type COMMA field_key RPAR
    | AT FIELD_READ LPAR line_expr COMMA field_key RPAR
    | AT COMPILE_ERROR LPAR STRING RPAR
    | SELF
    | DOT decl_name
    | tagged_tmpl
    | literal
    | LPAR RPAR
    | LPAR INOUT place RPAR
    | LPAR closure_line RPAR
    | LPAR decl_name COLONEQ line_expr RPAR
    | LPAR bare_place assign_op line_expr RPAR
    | LPAR bare_place minmax_assign_op line_expr RPAR
    | LPAR bare_place arithmetic_op_eq line_expr (arithmetic_op_eq line_expr)+ RPAR
    | LPAR line_expr RPAR
    | LPAR line_expr COMMA line_expr (COMMA line_expr)* COMMA? RPAR
    | array_lit
    | list_comp
    | RESULT
    | OLD LPAR line_expr RPAR
extrema_atom: IDENT INT
// Contextual tagged template literal: IDENT physically adjacent to STRING (no whitespace).
tagged_tmpl: IDENT STRING

literal: INT | FLOAT | STRING | CHAR | BYTES | TRUE | FALSE
array_lit: LSQB (line_expr (COMMA line_expr)* COMMA?)? RSQB
list_comp: LSQB line_expr comp_for comp_clause* RSQB
comp_clause: comp_for | comp_if
comp_for: FOR for_pattern for_sep (line_expr | INOUT place) for_step?
comp_if: IF line_expr
// Contextual keywords: `scope`, `dyn`, and `pkg` are names in
// every unambiguous name position (see SPEC 5.3): `decl_name` below,
// `path_seg`, and `field_name`. They keep keyword meaning only as a
// `scope { }` block, `dyn Trait` in type position, and `pub(pkg)`.
field_seg: path_seg | TUPLE_INDEX | SCOPE | DYN | PKG
field_name: IDENT | SCOPE | DYN | PKG | EFFECT
decl_name: IDENT | SCOPE | DYN | PKG | EFFECT
place: place_atom (LSQB line_expr RSQB | DOT field_seg)*
place_atom: path_seg | SELF | LPAR place RPAR

// Contextual reductions and quantifiers. The checker (check_spec.py)
// recognizes `sum`, `product`, `count`, `min`, `max`, `find`, `streak`,
// `pack`, `chain`, `argmax`, `argmin`, `all` and `any`, allows `(seed)` only for
// `min`, `max`, `find`, `argmax`, `argmin` and `streak` and requires each explicit
// clause pattern to be an identifier, an `i, x` pair, or a parenthesized
// pattern followed by `=`/`in` -- exactly the shapes that can start a
// reduction `for` clause, so every other use of these names (variables,
// functions, calls such as `sum(10)`) keeps its ordinary meaning. Clauses
// chain as nested loops, an optional `if guard` filters iterations, and
// the body is `{ ... }` or a single-line `:` tail (the shared `colon_body`
// statement-list machinery; the colon must share the reduction head's
// physical line). Inside an `all`/`any` colon tail a top-level `?` stops
// the tail so a following ternary binds outside the quantifier.
reduction_expr: red_name red_seed? (red_map | pack_base)? (red_clause | digit_clause | each_clause | each_pair | start_while_clause) (FOR (red_clause | digit_clause | each_clause))* red_guard? red_scale? red_body find_projection?
              | red_name red_seed? live_search red_guard? red_body find_projection?
              | red_name red_live red_guard? red_scale? red_body
              | red_name (red_seed | digit_width)? step_name WHILE line_expr red_body?
              | red_name (red_seed | digit_width)? EACH_DEFAULT (DOTDOT | ELLIPSIS) WHILE line_expr red_body?
              | red_name (red_seed | digit_width)? WHILE line_expr red_body
              | red_name STREAM_TERM cmp_expr
              | red_name bisect_clause red_body
              | red_name bisect_stream_clause red_body
              | red_name window_position red_body
              | red_name red_seed? red_lex red_body
              | red_name red_seed? skip_clause red_body
              | red_name red_seed? split_clause red_body
              | red_name fold_clause red_body
              | red_name EACH_DEFAULT memo_seed? memo_target (FOR (each_clause | each_pair))? memo_op? red_scale? memo_body
              | red_name EACH_DEFAULT slice_range COMMA slice_range (STREAM_EDGE line_expr)? red_body
// Only `at` within a dispatch with `each`/`stream`. A named position must
// match the index of the current window.
window_position: INT | decl_name EQ line_expr
// Only `sum` and `product` take a live counter. `pack` also accepts a scale.
red_live: WHILE (progress_clause | EACH_SPAN progress_step?)
red_scale: IDENT line_expr
pack_base: (DOT IDENT)? (INT | IDENT)
// Only `bisect` takes a single midpoint binding, optionally preceded
// by `last`. An explicit range must have an exclusive upper bound.
bisect_clause: bisect_last? decl_name for_sep line_expr
bisect_stream_clause: EACH_DEFAULT bisect_last? each_range?
bisect_last: IDENT
// Only `find` accepts a projection. Only `find`, `any` and `all` take
// a live search. The descending bound is exclusive.
find_projection: ARROW line_expr
live_search: (step_name for_sep line_expr | INOUT step_name) (WHILE | search_down) line_expr
search_down: IDENT
// A named or implicit `steps` counter can advance with an empty body.
// The name must differ from `_`.
step_name: decl_name
red_name: IDENT
red_seed: LPAR line_expr RPAR
// Only `exclusive` followed by `sum` after a numeric reducer (or stream reducer) is marked.
%declare RED_EXCLUSIVE
red_map: DOT IDENT | RED_EXCLUSIVE IDENT
each_pair: EACH_SPAN? EACH_PAIR
start_while_clause: EACH_DEFAULT (INT | decl_name) WHILE cond_expr
red_lex: EACH_DEFAULT IDENT
skip_clause: EACH_DEFAULT IDENT INT
split_clause: EACH_DEFAULT IDENT (LPAR line_expr RPAR)? prefix
fold_clause: EACH_DEFAULT fold_seed? red_scale?
fold_seed: LPAR line_expr (COMMA line_expr)? RPAR | MINUS? INT (COMMA MINUS? INT)?
memo_seed: MINUS? INT
memo_target: EACH_SPAN EACH_PAIR? | each_range EACH_PAIR? | INT | EACH_PAIR
memo_op: PLUSEQ | MINUSEQ | STAREQ
memo_body: red_body | short_if_bare_expr | short_for_bare_expr | short_while_bare_expr | bare_stmt
red_clause: for_pattern for_sep (line_expr | INOUT place) for_step?
red_guard: IF line_expr
red_body: block | short_block | colon_body
        | STREAM_TERM line_expr
        | STREAM_PACK add
        | STREAM_EMPTY
        | stream_scan_body
stream_scan_body: STREAM_SCAN sums_spec
                | STREAM_SCAN balance_spec
                | STREAM_SCAN rolling_spec
                | STREAM_SCAN diff_spec
                | STREAM_SCAN runs_spec
sums_spec: (INT? IDENT decl_name)? (IDENT INT)? (STREAM_TERM add)? (cmp_op add)?
balance_spec: IDENT or_expr
            | (INT? DOTDOTEQ INT)? prefix (cmp_op add)?
rolling_spec: INT decl_name (cmp_op add)?
diff_spec: (IDENT | INT | STREAM_TERM add)? (cmp_op add)?
runs_spec: or_expr?
// A braced reduction as a whole statement right-hand side: like a compound,
// it ends at `}` and takes no terminator (the checker requires the braced
// body; colon-tail reductions use the ordinary line-expression forms).
red_braced_expr: reduction_expr

// A line expression whose first token cannot continue a previous RHS.
safe_line_expr: safe_cond_expr (ELSE line_expr)?
safe_cond_expr: safe_or_expr (WHEN or_expr)? (QMARK line_expr COLON line_expr)?
safe_or_expr: safe_and_expr ((OROR | OR) and_expr)*
safe_and_expr: safe_cmp_expr ((ANDAND | AND) cmp_expr)*
safe_cmp_expr: safe_range_expr cmp_tail?
safe_range_expr: safe_bit_or range_tail?
               | STREAM_REV slice_range
safe_bit_or: safe_bit_xor (PIPE bit_xor)*
safe_bit_xor: safe_bit_and (CARET bit_and)*
safe_bit_and: safe_shift (AMP shift)*
safe_shift: safe_add (shift_op add)*
safe_add: safe_mul (add_op mul)*
safe_mul: safe_prefix (mul_op prefix)*
safe_prefix: (BANG | NOT) prefix
           | PLUS PLUS bare_place
           | REF prefix
           | SPAWN prefix
           | HASH prefix
           | COMPTIME prefix
           | STREAM_ABS prefix
           | STREAM_FLAG or_expr
           | STREAM_MEMO line_expr
           | STREAM_TOGGLE cmp_expr
           | STREAM_LAG prefix
           | stream_replace
           | power_reduce
           | digit_reduce
           | safe_postfix
safe_postfix: safe_atom post_op*
safe_atom: reduction_expr | path_seg | extrema_atom
         | AT REFLECT LPAR type RPAR
         | AT name_query
         | AT REFL_DUMP LPAR line_expr RPAR
         | AT EMBED_STR LPAR STRING RPAR
         | AT EMBED_BYTES LPAR STRING (COMMA STRING)? RPAR
         | AT FIELD_OFFSET LPAR type COMMA field_key RPAR
         | AT FIELD_READ LPAR line_expr COMMA field_key RPAR
         | AT COMPILE_ERROR LPAR STRING RPAR
         | SELF
         | literal
         | RESULT
         | OLD LPAR line_expr RPAR

args: arg (COMMA arg)* COMMA?
    | DOTDOT arg_expr (COMMA named_arg)+ COMMA?
arg: named_arg | positional_arg
named_arg: field_name COLON arg_expr
positional_arg: INOUT? arg_expr
arg_expr: closure_line | line_expr

pattern: or_pat
or_pat: cons_pat (PIPE cons_pat)*
cons_pat: DOT decl_name (LPAR pat_args? RPAR)?
        | literal
        | MINUS INT
        | decl_name
        | LPAR pattern COMMA pattern (COMMA pattern)* COMMA? RPAR
        | LPAR pattern RPAR
pat_args: pat_arg (COMMA pat_arg)* COMMA?
pat_arg: (field_name COLON)? pattern

MODULE: "module"
USE: "use"
AS: "as"
PUB: "pub"
PKG: "pkg"
FN: "fn"
STRUCT: "struct"
ENUM: "enum"
TRAIT: "trait"
IMPL: "impl"
TYPE: "type"
CONST: "const"
EXTERN: "extern"
EXPORT: "export"
TEST: "test"
UNSAFE: "unsafe"
RESOURCE: "resource"
IF: "if"
ELSE: "else"
MATCH: "match"
WHILE: "while"
FOR: "for"
LOOP: "loop"
IN: "in"
BREAK: "break"
CONTINUE: "continue"
RETURN: "return"
FAIL: "fail"
LET: "let"
VAR: "var"
INOUT: "inout"
REF: "ref"
SPAWN: "spawn"
SCOPE: "scope"
WITH: "with"
SELECT: "select"
DEFAULT: "default"
REQUIRES: "requires"
ENSURES: "ensures"
EXAMPLE: "example"
ASSERT: "assert"
DEFER: "defer"
ASYNC: "async"
IO: "io"
// Contextual after function-type parameters and before a parenthesized cleanup effect.
DROPS: "drops"
FAILS: "fails"
// Contextual name outside effect declarations, effect parameters, and effect rows.
EFFECT: "effect"
DYN: "dyn"
WHERE: "where"
TRUE: "true"
FALSE: "false"
PASS: "pass"
SELF: "self"
CAPSELF: "Self"
RESULT: "result"
OLD: "old"

IDENT: /[A-Za-z_][A-Za-z0-9_]*/
INT: /0|[1-9][0-9_]*/
FLOAT: /[0-9]+\.[0-9]+/
// Only after a field dot. A following dot starts the next projection.
TUPLE_INDEX: /0|[1-9][0-9]*/
STRING: /\"[^"]*\"/
CHAR: /'[^']'/
BYTES: /b\"[^"]*\"/
DOC: /\/\/\/[^\n]*/

SEMI: "SEMI"
TYPESEMI: ";"
ARROW: "->"
EQ: "="
EQEQ: "=="
BANGEQ: "!="
LT: "<"
GT: ">"
LE: "<="
GE: ">="
ANDAND: "&&"
OROR: "||"
BANG: "!"
AMP: "&"
PIPE: "|"
CARET: "^"
LSHIFT: "<<"
RSHIFT: ">>"
PLUS: "+"
MINUS: "-"
STAR: "*"
SLASH: "/"
PERCENT: "%"
PERCENTPERCENT: "%%"
PLUSEQ: "+="
MINUSEQ: "-="
STAREQ: "*="
SLASHEQ: "/="
PERCENTEQ: "%="
CARETEQ: "^="
DOT: "."
DOTDOT: ".."
DOTDOTEQ: "..="
ELLIPSIS: "..."
QMARK: "?"
COLON: ":"
COLONEQ: ":="
COMMA: ","
LPAR: "("
RPAR: ")"
LBRACE: "{"
RBRACE: "}"
LSQB: "["
RSQB: "]"
AT: "@"
HASH: "#"
// Contextual tokens after @, or before a compile-time block or branch.
COMPTIME: "comptime"
// Contextual readable operator tokens: ordinary IDENT everywhere outside
// their exact operator positions (binary `and`/`or`, prefix `not`, and
// binary inclusive range `to`).
AND: "and"
OR: "or"
NOT: "not"
TO: "to"
WHEN: "when"
IS: "is"
// Contextual loop-prefix tokens: only for the exact same-line prefix
// sequences in `for_prefix`; every other `simd`/`par` is an IDENT.
SIMD: "simd"
PAR: "par"
PARAM: "param"
TYPE_OF: "type_of"
FIELD_TYPE: "field_type"
ELEMENT_TYPE: "element_type"
FIELD_OFFSET: "field_offset"
FIELD_NAMES: "field_names"
REFL_VARIANTS: "variants"
REFL_METHODS: "methods"
REFL_PARAMS: "params"
REFL_ATTRIBUTES: "attributes"
REFL_DUMP: "dump"
EMBED_STR: "embed_str"
EMBED_BYTES: "embed_bytes"
FIELD_READ: "field"
COMPILE_ERROR: "compile_error"
REFLECT: "size_of" | "align_of" | "field_count" | "type_name" | "layout_hash" | "len_of"
```

Four notes on reading the grammar:

- `select_arm` has two forms, `pattern EQ line_expr block` and `line_expr block`. They share prefixes such as literals, names, and parenthesized lists, so an LR(1) or LL(1) parser cannot pick one from the next token. Earley parses the grammar as written. The self-hosted parser scans ahead at bracket depth 0: an `EQ` before the next `{`, `}`, or `SEMI` selects the receive form. A rewrite of `select_arm` into LR(1) form would obscure the rule, so the grammar keeps it.
- The terminals `INT`, `FLOAT`, `STRING`, `CHAR`, and `BYTES` are illustrative. They omit hex and binary integers, suffixes, escapes, and raw strings. Section 5.4 and the lexer in section 6 define the real tokens.
- The grammar cannot see physical line spans inside a braced block, string, or block comment, and it does not encode token whitespace. `short_fn_item` therefore accepts some token sequences that the compiler rejects because the body spans multiple lines; the spec checker additionally checks token line numbers for `short_fn_item` and resolves the grammar ambiguity between a same-line statement after a compound and a following top-level short function by line. The grammar accepts `;` and commas between struct fields and `;` after trait method signatures, matching the compiler; extern struct fields and associated types remain newline-terminated. Attribute names and argument shapes are not distinguished by the grammar; the compiler rejects unknown attributes and attributes that require arguments (for example, `@inline` without `(always)` or `(never)`).
- The grammar also cannot encode token adjacency or the physical-line rule for bare control bodies. The spec checker requires the two operator tokens of `postfix_update` to be adjacent on one line. It checks the physical line from each header keyword through the last token of a simple body (excluding the separator) or through the keyword of a nested control. Macro syntax and macro logical-line mapping are not modeled by this grammar or checker; the compiler applies the same rules to macro-expanded logical lines.

## 9. Names, modules, packages

### 9.1 Files

A package has `sweat.json` at its root:

```json
{
  "name": "hello",
  "version": "0.1.0",
  "src": "src"
}
```

`name` is an identifier. `version` is a dotted triple of decimals, for humans. Identity for the compiler is the content hash in `sweat.lock`, not the version. `src` defaults to `src`.

File `src/main.swt` declares `module <name>.main` and, if present, is the binary entry. File `src/lib.swt` declares `module <name>` and is the library root. File `src/a/b.swt` declares `module <name>.a.b`. The declared path must equal that derived path (`E0410`). A file `src/a.swt` cannot coexist with a directory `src/a/`.

There are no relative imports and no glob imports. `use std.io` binds the name `io`. `use std.sync (Channel, Closed, Sender, channel)` binds those names. `use std.io as console` renames the module. `use "<64 hex>" as parse_expr` binds the definition with that body hash, which need not be the current head of any name.

A qualified value, call or type such as `std.math.PI`, `std.fs.is_dir(path)` or `std.tls.TlsConfig` can name a visible item without a `use` declaration. An exception is the trait in `dyn Trait` or a generic bound: use its unqualified name, importing the trait first if needed. The module must be reachable through the standard library, the current package or its declared dependencies. The same visibility checks apply as for imports. A binding in scope at the first component wins over a module path, including a parameter, pattern or local named `std`.

`pub use` re-exports. Imports are not re-exported unless marked `pub`. `pub(pkg) use` re-exports inside the package only.

### 9.2 Visibility

Default visibility is the current module. `pub` is visible to every package. `pub(pkg)` is visible to every module of the current package and invisible outside it.

```sweat
module vis

pub(pkg) fn hidden() -> Int {
  1
}

pub fn shown() -> Int {
  hidden()
}
```

Enum variants have the enum's visibility. Fields have their own `pub` or `pub(pkg)`. Trait methods have the trait's visibility unless a method writes its own.

### 9.3 Resolution

A path `a.b.c` is a module path, a type, a function, or a value, decided after resolution, not by the parser. The parser builds a path out of segments. Dots in an expression are postfix operations, not a single path token. The checker treats a chain of dots as one path when every segment resolves that way.

For a value receiver, `job.run(x)` and `(job.run)(x)` use the same lookup order. Methods take precedence. If no method resolves, the compiler can call a visible `fn` field. It evaluates the receiver once and takes the function value before evaluating the arguments. The call has the field's effects and failure type. To select a field that shares a method's name, bind it first with `let f = job.run`, then call `f(x)`. Function values accept positional arguments by value.

Lookup order at a name: local bindings from inner to outer, then the current module's items, then imports, then the prelude. A shadow is allowed. An import that collides with a local item of the same module is `E0408` rather than a silent shadow, because the import was written to be used.

Inside `match`, a variant is written `.variant`. A bare identifier is always a new binding. A misspelled variant without the dot does not silently select a variant; it binds a name. If that name is the name of a variant of the scrutinee's enum, the compiler warns `L2212`. The machine-applicable fix inserts the dot. Unit variants outside `match` are qualified: `Option.none`.

### 9.4 No top-level statements

A module body is items only. There is no import-time code. Constants are const-evaluated and must not form a cycle (`E0404`). This is what lets the compiler typecheck modules in parallel.

### 9.5 Lockfile

`sweat.lock` maps a dependency name to a 64-hex SHA-256 of that dependency's canonical sources and to a URL. It is committed. This package hash is not a definition's body hash. Two versions of one package are two dependency names:

```json
{
  "deps": {
    "serde": { "hash": "<64 hex>", "url": "https://example.invalid/serde.tar" },
    "serde_old": { "hash": "<64 hex>", "url": "https://example.invalid/serde-old.tar" }
  }
}
```

Inside `hello`, the current package's modules are `hello....`. A dependency `serde` contributes modules `serde....`. The hash, not the URL, is the identity checked by the compiler.

### 9.6 Entry

`fn main` in module `<name>.main` is the binary entry. It has no type parameters and no parameters. Arguments are `std.env.args()`, which is `io` and returns `List[String]`. `main` may carry any effect set. If it `fail`s, the runtime writes the error with `Display` and exits 1. If it returns, the runtime exits 0. A panic exits 101.

## 10. Type system

### 10.1 Primitives

| Type | Meaning |
| --- | --- |
| `Bool` | `true` or `false` |
| `Int` | Signed 64-bit. The same type as `I64` |
| `I8 I16 I32 I64` | Signed integers of that width. `I64` is `Int` |
| `U8 U16 U32 U64` | Unsigned integers |
| `USize ISize` | Pointer-sized |
| `F32 F64` | IEEE-754 |
| `Char` | Unicode scalar. `std.rt.to_char` maps integers outside the Unicode scalar range, including surrogate values, to U+FFFD. |
| `Unit` | The only value of `()` |
| `Never` | No values. Coerces to every type |
| `RawPtr` | An address. Dereference and forging require `unsafe` |
| `String` | UTF-8 text, structural |
| `Bytes` | Bytes, structural |

`Int` is the spelling examples use. `I64` remains available so an `extern` struct can say the width. They are not two types. The formatter, which does not typecheck, leaves whichever spelling the file used. Primitive numeric types widen implicitly at value coercion sites when the conversion is lossless under the lattice in section 12.7 (the same lattice enforced by explicit `expr as Type` casts); narrowing and sign-changing conversions remain explicit (range-test first, then `std.rt.to_*`). For larger values, [packages/numeric](packages/numeric/README.md) provides the bounded `BigInt` library type.

`Int.min` and `Int.max` exist, as do `min` and `max` on every sized integer spelling. They are constants, so `abs` can reject `Int.min` without writing a literal that does not fit.

`Int` has one checked absolute-value method, `x.abs()`: it is `0 - x` when `x < 0` and `x` otherwise, so `Int.min.abs()` traps (the negation is not representable) in debug and release alike, and in `comptime` code it is a compile-time error (`E1301`). No other integer type has an `abs` method (`E0401`); write the branch or widen to `Int` for those. The method is spelled in the standard library, not the parser: reductions such as `sum i=1..#s: d.abs()` need no special-case form.

Integer overflow, division by zero, and a shift whose count is not in `0 .. bitwidth` trap in debug and in release. `wrapping_add` and the other `wrapping_*` methods do not trap. `unsafe` intrinsics `std.rt.unchecked_add` and friends exist for code that has already proved the operation cannot overflow. Silent wrap is not the default. A release build must not change the meaning of `+`.

Indexing a `List` or an array with `xs[i]` traps when `i` is out of range, in debug and in release. `xs.get(i)` returns `Option`. Bounds checks are not a contract. The optimizer may delete one only when it proves the index is in range, including by using a `requires` that is actually checked on that path. It must not delete one because of `--assume-requires`.

`String` has no integer indexing. `s.bytes()` and `s.chars()` are iterators. Byte indexing goes through `Bytes`.

A struct or enum, including one behind `Box`, with a method `fn index(ref self, key: T) -> R` can be indexed as `value[key]`. The method takes exactly two parameters: `ref self` and a by-value or `ref` key; `inout` on the receiver or key is rejected (`E0601`). When built-in array or `List` indexing does not apply and the key is not a range, the compiler lowers `value[key]` to `value.index(key)`. A range key uses slice syntax and does not call `index`. Receiver and key are evaluated once, left to right; the method's visibility, effects, and `fails` type apply. The result is a temporary value, not a place: it cannot be assigned through or passed as `inout` (`E0660`), or explicitly borrowed with `ref` or addressed with `addr_of` (`E0601`); bind it to a local first. An explicit `(inout value)[key]` receiver is also `E0601`.

### 10.2 Products and sums

A struct is a product. An enum is a closed sum. A tuple `(A, B, C)` is an anonymous product of two or more fields. `(A)` is a parenthesized type. `()` is `Unit`.

Read a tuple by destructuring (`let (a, b) = t`), by matching a tuple pattern, or by selecting a field (`t.0`, `t.1`). Field indices start at zero and must be plain decimal digits without leading zeros, separators or suffixes (`E0206`). The compiler checks the index against the tuple's arity (`E0601`). After a field dot, `t.0.1` selects two nested fields. A standalone `0.1` remains a floating-point literal.

A tuple field follows the same assignment and borrowing rules as a struct field. Separate fields can be borrowed together. Moving a resource out through a field expression is `E1044`; destructure the whole tuple to transfer ownership. Struct values have no destructuring pattern: `let Point(x: a, y: b) = p` is `E0206`, so bind the value and read `p.x`. `()` is not a pattern. Bind a `Unit` value to `_`.

The built-in `array.len()` returns the fixed length `N` as a `USize`, with the same operand evaluation and cleanup as `#array` (section 12.3). An explicit `len` implementation on an array alias takes precedence in a method call. `#array` always reads the fixed length.

Fixed arrays `[T; N]` have a const integer length. `N` is a line expression the checker evaluates as a constant. There are no user-defined const-generic parameters in this draft. `[T; N]` is the only place a type depends on a number. An array literal `[e, ...]` has type `[T; N]` when every element has type `T` and `N` is the number of elements. `[]` is illegal without a type ascription: `let xs: [Int; 0] = []`. There are no varargs. A function that wants a sequence takes a `List`, a `Slice`, or an array. This draft does not provide `List.from_array` for every `N`, because that would be a user const-generic. Build a list with `List.empty()` and `push`. A zero-filled fixed array can also be declared directly as `var name[N]` (section 14.2), which is the repeat form `[0; N]` with element type `Int`, or `ElemTy` when written `var name[N]: ElemTy`.

```sweat
module arr

fn zeros() -> [Int; 4] {
  let xs: [Int; 0] = []
  let _ = xs
  [0, 0, 0, 0]
}
```

`std.core.Slice[T]` is an owned view of a list and can be stored in a field. `Str` is a bound type and cannot be stored in a field (section 14).

### 10.3 Generics

The self-hosted compiler resolves type aliases in the declaring module, including forward references. Within a generic declaration, each data or effect parameter name must be unique. An alias can have up to four parameters in total. Data parameters can have inline trait bounds. An `effect E` parameter accepts an effect row. For example, `type Flipped[A, B] = Pair[B, A]` has the layout, fields, and methods of `Pair[B, A]`. Generic functions can infer the parameters that appear in the expanded type. Use explicit arguments for parameters erased by an alias. A generic impl can use an alias that expands to a generic struct or enum. Its parameters can be reordered, repeated, or nested in named types, tuples, arrays with compile-time lengths, and callback signatures with an optional typed failure. Alias-body names resolve in the declaring module. An alias may discard arguments whose types are valid in the impl scope. Each impl parameter must still be inferable from the receiver. Alias bounds remain requirements on the underlying impl, including bounds declared in a different module. For example, `type Action[effect E] = fn(Int) E -> Int` preserves the effect of its callback. `Action[io]`, `Action[async]`, and `Action[Notice]` select individual effects. Forwarding an enclosing effect parameter preserves its entire inferred row, including an empty row. Named effects support up to four data or effect parameters in total. For example, `Outer[effect E]` can use `E` in a callback signature, and `Outer[Outer[io]]` is a distinct effect instance. Operation signatures can refer to the same effect or refer to each other through callbacks. The compiler reports `E0601` if resolving operation signatures requires more than 64 nested, distinct specializations.

A function value must preserve its failure calling convention. A callback declared with `fails E` can be passed where the same failure type is expected. Adding or removing that failure result is a type error, including inside a container or another callback signature. Generic functions and methods can infer a type parameter from a callback's failure type. An indirect call requires the callback's `io`, `async`, and named effects. A pure callback can be passed to a parameter that permits additional effects. The caller of `Thread.start` needs `io` when the submitted callback uses it. Use `Thread.start_io` when the worker owns captures whose destruction may perform I/O. Its `io` contract covers invocation and the final release of the worker environment.

The compiler reports `E0601` for a circular alias, an infinite by-value layout, or an object larger than 2,147,483,647 bytes. Recursive structs and enums can use fixed-size handles such as `Box[T]` and `List[T]`. A fixed array or repeat expression supports from zero through 16,777,216 elements. The length must be an integer constant. For a fixed array type `A`, `@element_type(A)` denotes the element type and `@len_of(A)` yields its length. Both queries are resolved for each generic specialization. An `impl` receiver pattern cannot depend on a type parameter's element type or length.

A fixed array repeat `[value; count]` requires a bitwise `Copy` element, including every field of an aggregate. One exception is a direct built-in `[Option.none; count]` with a known `Option[T]` element type and no `Drop` implementation on the option itself. Each slot starts empty with no live `T`, even when `T` is move-only. A variable holding `none`, a call returning `none`, an ordinary field named `none` and `Option.some(value)` still require a `Copy` type. The exception does not change the rule for mutable globals.

The count is a constant expression. Evaluating the repeat evaluates `value` exactly once, even when the count is zero or the element occupies zero bytes. An early exit or a trap in `value` still takes effect. Each slot receives an independent copy of the result, including any nested fixed arrays or tuples. These rules also apply in `comptime` code.

A mutable top-level `var` requires a bitwise `Copy` type. Linux x86-64, Linux AArch64 and Wasm32 support zero-initialized static storage and typed constant initializers for scalars, fixed arrays, tuples, structs and enums. Writes are visible across functions. The macOS, Windows and UEFI backends report `E1401` on a reachable use of an unsupported mutable static.

```sweat
module gen

fn id[T](x: T) -> T {
  x
}

struct Pair[A, B] {
  pub first: A
  pub second: B
}

fn ints() -> List[Int] {
  List.empty.[Int]()
}
```

An ordinary `fn` item specifies each parameter type except the receiver. Omitting `-> Unit` gives the same signature and the compiler checks the body against `Unit`.

A short function is a top-level item `name(params) [-> Type] = body`, or `name x [-> Type] = body` with one unparenthesized parameter. The signature and body must fit on one physical line. Each parameter may carry `ref` or `inout` and a `: Type` annotation. Omitted parameter and result types each default to `Int` only as described next. A short function may be `pub` and carry attributes and doc comments. It cannot declare type parameters, effects, a `where` clause, or a `self` receiver. The unparenthesized typed form `param Name: Type = expr` declares a compile-time parameter. Write `param(Name: Type) = expr` or `param Name = expr` for a short function named `param`.

A non-`pub` short function with an unannotated parameter is call-site polymorphic: each omitted parameter type becomes a fresh type parameter (at most four), inferred from call sites by the generic machinery and monomorphized per concrete type. For example, `positive x -> Bool = x > 0` can serve both `Int` and `U64` callers. Each requested specialization is checked, including `Int` when other callers use a different type. A short function with no uses is checked with `Int` for omitted parameter types. A `pub` short function keeps the `Int` default for omitted types, and an explicitly annotated parameter is never polymorphic. A call whose argument type cannot satisfy the inferred parameter is `E0601`.

**Numeric predicates.** At the start of an expression statement in a short body (including dispatch arms and reduction bodies), `flag P` yields `1i64` when `P` is true and `0i64` otherwise. For example, `ready n = flag n>0&&all i=n:i<10` evaluates the whole predicate once, with ordinary short-circuiting. `P` must have type `Bool` and the result has type `Int`, even in a context expecting another integer type. The statement has the usual tail-value rules; it does not cause an early return.

`flag` is contextual. Its operand must start a safe line expression; `(`, `[` and `-` continue an ordinary identifier, as do `and`, `or`, `to`, `min=` and `max=`. Thus `flag(x)` is a call, an existing `flag!(x)` macro keeps its meaning, and `v=flag x` still assigns `flag` to `v` and yields `x`. Use `P?1:0` inside a larger expression or when `P` starts with a grouping parenthesis.

**Dispatch declarations.** A module-level `dispatch` declares one function with a common signature and one short body per integer key. Use it for operations on the same input, such as statistics on a series of samples:

```sweat
module samples

pub dispatch measure(kind, ref data: [Int; 8]) -> total {
  var peak
  view half = #data / 2
  each i, [before, value, after] = data
  span inside = 1..#data - 1
  each j, other = data
  0..=2 {
    sum:value
    count 1..:value>before
    count inside:before<value&&value>after
  }
  3 for by 2:total+=value
  4 max:peak max=value peak-value
  5 sum inside:(before+after-2*value).abs()
  6 sum if i<half:value
  7 count for ..i:other>value
  8 sum for i+1..:(other-value).abs()
  _ -1
}
```

The first parameter is an `Int` passed by value. All omitted parameter types and the omitted result type mean `Int`, including in private groups. Other parameters can have explicit types and `ref` or `inout` modes. The signature and `{` occupy one line. Put each key and its body on a separate line. Keys are distinct unsuffixed `Int` literals, with an optional minus; `0`, `-0` and `0x0` denote the same key. A final `_` arm handles all remaining values. Missing fallback is `E0901`; malformed or duplicate keys are `E0200`. Ordinary uses of the words `dispatch` and `each` remain identifiers.

For consecutive keys, `lo..=hi {` on its own line starts a group of **different** bodies in ascending key order. The first body handles `lo`, the next `lo + 1`, and so on through `hi`. In the example, `measure(1, data)` counts increases. Each body occupies one line. Blank lines and comments do not count. The bounds must be ascending or equal, the number of bodies must match the inclusive range exactly, and no key may appear twice across ranges or individual arms (`E0200`).

Calls evaluate arguments once, then select one arm. Each arm has the statement and separator rules of a short function. An explicit result type follows `->`; a lowercase result name such as `-> total` declares a fresh `Int` initialized to zero. A final value expression or `return expr` supplies the result directly. A bare `return` or falling through a statement such as an assignment, `for`, `while` or conditional update returns the named result. Each arm has its own locals.

A `var` before the arms supplies a fresh local to each body that uses it: `var peak`, `var best = -1`, `var counts[16]`, or `var remaining = n` for an `Int` parameter `n`. These initializers must be an unsuffixed `Int` literal (optionally negative), a zero-filled `Int` array of positive literal length or an `Int` parameter. A literal must fit in `Int` even when no arm uses the local. Initializers cannot call code or depend on another local. The parameters, named result and common locals have distinct names. Use assignment to change a common binding in an arm.

After the common locals and **before** `each`, up to 31 parameter views can name expressions for use anywhere in an arm. Examples are `view size = #data`, `view half = #data / 2` and `view tag = key & 15`. The expression is a parameter length or one arithmetic, bitwise, shift or comparison operation. Its left operand is a parameter or its length; its right operand is a parameter or an integer literal. A view is read-only, has a distinct name other than `_` and cannot depend on a local or another view. Each use evaluates the expression there, with ordinary typing, short-circuiting and checked traps. In particular, a change to an `inout` parameter is visible at the next use. No evaluation happens at declaration or on entry to the arm.

An optional `each` after the locals supplies a default clause for `for`, counter `while` and reductions (section 12.4). `each i = n` supplies `i=n`; `each i, x = s` supplies `i=#s` with `x` denoting `s[i]`. The bracketed form above also provides `data[i-1]` and `data[i+1]`. The source is a parameter. Inside the iteration each alias expands **at its use**, including inside a guard or nested loop. Short circuits and early exits can therefore protect neighboring reads; an unguarded out-of-bounds access traps as usual. Assignments through an alias have the same requirements as the indexed place.

With a default clause, `for` can take a single `if`, `while`, `for`, `return`, `break` or `continue` directly on its header line. Its body can also begin with an unambiguous update: `for total += x`, `for hits++`, `for bins[i] = x`. Explicit clauses, spans and `by` steps retain priority. Write `for {last = x}` for a simple assignment because `for last = x` introduces a binding. An implicit counter `while` still needs `:` or braces when its range is omitted.

Declare up to eight `each` headers in order from outermost to innermost. Every implicit clause enters one level for its body, including subsequent clauses and filters of a reduction. Explicit loop bindings leave the level unchanged. Sibling loops start at the same level. For example, `measure(7, data)` visits each index `i` and counts the earlier elements greater than `data[i]`. Key 8 visits each pair once by starting `j` just after `i`. The index, element and view names are local to the iteration. Rebinding an active name or source, nesting more implicit clauses than declared levels, or using the same name for two headers or a common binding is `E0200`. Each level declares its own views and spans.

A bracketed window has an odd number of positions from 3 through 31. Its middle position is the current element. For example, `each i, [left, _, x, _, right] = s` names `s[i-2]`, `s[i]` and `s[i+2]`. Each `_` leaves one position unnamed. Declaring a window does not trim the iteration or read any elements. Use `sum 2..-2:left-2*x+right` to visit only the positions with both neighbors.

**Positioning a window.** `at 2:left+x+right` evaluates the body once with `i` initialized to `2`. For a computed position, write `at i=offset+1 { x+right }`. The index must match the current `each` header and cannot be `_`. Evaluate the initializer once in the outer scope and bind a mutable `Int` for the body. Each access uses the current index, even after an assignment to it. Positioning alone never reads the extent or any element. For example, `at 0:if #s<3 return 0 right` guards the read at index two. Nested implicit clauses use the next header. The body is a block or a nonempty single-line `:` tail with the delimiters of section 12.4. Its value is the value of the expression; `break` and `continue` still target the enclosing loop. `at` is contextual before an integer literal or an index followed by `=` in a dispatch with `each`; `at(n)` is an ordinary call.

An `each` header can be followed by up to 31 `view` declarations. A view expands at **every use** in an implicit iteration, so a write to the input between uses is visible. Its type, evaluation order and checked traps are those of the explicit operation at that location. View names must be distinct from `_`, the other iteration names and the common bindings. `view` is contextual.

An arithmetic or comparison view is read-only. Its left operand is the index or a named element. Its right operand is another such name or an integer literal. Use one arithmetic, bitwise, shift or comparison operator. Calls, other views and unrelated names cannot be operands. For example, after `each i, [prev, x, next] = s`, `view first = i == 0` and `view change = x - prev` let an arm use `count:first||change>0`. The first iteration skips the subtraction and its `prev` read.

An indexed view names a place in a common fixed array or a parameter with an explicit `[T; N]` type. Its subscript must be the iteration index, an element name or an earlier arithmetic, bitwise or shift view. For example, with `var counts[10]`, `each i, x = s`, `view digit = x - 48` and `view bucket = counts[digit]`, the statement `if x in 48..=57 bucket++` checks the byte before indexing. Each `bucket++` evaluates the index once. A later read of `bucket` uses the current byte and current counts. All ordinary bounds, mutability and borrowing rules apply; a `ref` array cannot be written through a view. Indexing through another indexed view or capturing an arm-local array is `E0200`.

For `for` and reductions the bounds are evaluated once per loop entry. `1..` starts at one, `..-2` ends two positions early and `1..-1` does both. `..=` includes the endpoint: `product 2..=:i` with `each i = n` multiplies `2` through `n`. On a collection the inclusive default endpoint is its **length**; indexing there traps, so use `1..=-1` to include the last element. An end below the start gives no iterations, as does an equal exclusive end. An unsigned subtraction can underflow. The usual `by` step follows the optional range. Explicit clauses retain their own bindings, and `for by=n` still declares an index named `by`.

An omitted start means zero. An explicit start is an integer literal or a name, optionally adding or subtracting a literal from the name. A name or literal after the dots replaces the default upper bound when followed by `:`, `{`, `if`, `for` or `by`. This keeps the assignment in `for 1.. total++` as the body. In `..i`, `i+1..` and `1..=limit`, all written operands have ordinary lexical scope and checked arithmetic. A minus immediately after the dots always trims the default extent by a literal. A counter `while` reevaluates its upper bound at each test (section 12).

To reuse a range, put up to 31 `span` declarations after `each` and its optional views. In `measure`, `sum inside:...` visits indices 1 through 6. A span supplies the whole range and optional stride for `for` or a reduction clause at that level. For example, `span pairs = 0..#data by 2` gives `for pairs:total+=value*after` the same behavior as `for by 2:total+=value*after`, including a bounds trap on an unpaired last element. The start is a nonnegative integer literal. The endpoint is `#data` for an element header, or `n` for `each i = n`, optionally minus a nonnegative integer literal. The step must be a positive integer literal. Both `..` and `..=` work. Each loop evaluates its bounds on entry, with ordinary checked arithmetic, even when another loop has changed the source. Declaring a span evaluates nothing. A span name must differ from `_`, `by`, other header names and common bindings. It denotes a range only in clause position; an explicit binding such as `for pairs=n` still takes precedence. `span` is contextual.

**Named result parameters.** A function signature may name its result: `fn f(x: Int) -> out: Int { ... }`, short `f x->out=...`, and typed short `f(x)->out: Int=...`. The named variable is in scope for the whole body (contracts see it), a bare `return` returns it, an explicit `return expr` returns `expr` instead, and when the body falls off the end the variable is the implicit tail value. Without an initializer the variable starts at the zero of its type (`0` for integers, `0.0` for floats, `false`, `'\0'`); a zero-initialized named result must therefore have an integer, float, `Bool`, or `Char` type, or `E0601`. With an initializer the result starts at that value and any type is allowed: long form `fn f(x: Int) -> out: Int = 1 { ... }` (the initializer may also follow an optional `where` clause), typed short form `f x->out: Int=1:body`, and untyped short form `f x->out=1:body`, where the untyped name must start lowercase or `_` (an uppercase word there is a plain return type). The short untyped initializer is recognized by lookahead: after `->name=` a `:` at depth zero on the same line, before any statement-opening token (`{`, `for`, `while`, `if`, `loop`, `match`, `else`, `return`, `var`, `let`, `:=`, `=`), selects `->name=init:body`; otherwise that `=` is the short-body separator and the result is zero-initialized, as in `q n->v=x:=n while ...`, `f x->v=for i=1..=x:v+=i` (the `for` owns its colon), and `f x->v=1:if c v++` (initializer `1`, body the `if`). The initializer is checked like a `var` initializer in its own scope (it may not read the result variable itself) and a type mismatch is `E0601`; an initializer on a declaration with no body (a trait or effect signature) is `E0601`. Named results work on methods, generic functions, and `comptime fn`s; a closure inside the body gets a fresh context, so a bare `return` in the closure does not return the outer named result.

A local `let` or `var` may omit the type. The mutable local binding `name := expr` is equivalent to `var name = expr` with an inferred type. It cannot carry a type annotation or appear at top level. The formatter leaves inferred local types omitted.

The local declaration `var name` is shorthand for `var name = 0`. It creates a mutable `Int` and initializes it to zero each time execution reaches the declaration, including on each loop iteration. `let`, `:=` and typed local `var` declarations require an explicit initial value. Top-level `var` declarations keep their separate type and storage rules.

Expected types flow inward from a function result, a typed binding or assignment, and concrete parameter types, including through typed constructor fields and tuple elements. An expected `List[T]` accepts a list literal, including `[]`. A literal such as `[1, 2]` without this context denotes a fixed array. Write `let xs: List[Int] = List.empty()` or `List.empty.[Int]()` when no other expression supplies the element type (`E0630`).

`Option.none`, `List.empty()` and the missing side of `Result.ok(v)` or `Result.err(e)` can take type arguments from that context or from sibling values in a conditional, `match`, loop `break` values or an array literal. For example, `List.from([1])` supplies a list type to `List.empty()` in another arm. A bare `[1]` cannot supply that type. The join includes all contributing values. It can resolve separate components of a tuple from different arms. All arms then use the same layout, subject to the ordinary object size limit. A real `Unit` payload is a concrete type. Conflicting concrete payloads are an error. An `unwrap_or` fallback can supply the missing success type directly, as in `Result.err("absent").unwrap_or(0)`. Later uses of an unannotated binding do not retroactively determine the initializer's type. Annotate intermediate values when a generic call or a chain of methods has insufficient context.

An explicit array element type supplies context to each element. In an inferred numeric array, preceding elements supply the context for unsuffixed arithmetic. Widening the stored result later preserves the arithmetic already performed. For example, `[1u8, 128 << 1, 3u16]` stores `0` at index 1: the shift uses `U8` before its result widens to `U16`. With an explicit `[U16; 3]` annotation the same literal stores `256`. Compile-time evaluation follows the same rules.

In a nested array literal, a preceding row with a complete type supplies that type to later rows. In `[[1u8, 128 << 1, 3u16], [1u8, 128 << 1, 3u16]]` the first row establishes `[U16; 3]`. The shifts produce `0` in the first row and `256` in the second. Where several numeric types in a join can each represent all contributing types and there is no expected type, the first such type in source order wins.

Generics are monomorphized. The debug pipeline monomorphizes and then uses the fast path. It does not type-erase to get compile speed. Each monomorph is cached by its body hash, so `List[Int]` is compiled once per package graph. Trait methods are statically dispatched through the unique impl. Dynamic dispatch is explicit: `dyn Trait` or `dyn fn(...) -> ...`.

`dyn Trait` pairs a shared borrow of a concrete object with its vtable. Dynamic methods require `ref self` and cannot be generic. A dynamic view never takes ownership of the object. The borrow restrictions in section 14.5 apply through containers of such views. `dyn fn(A) e -> B` is an escaping closure (section 14.6).

**Pack type parameters (Phase 1).** A generic struct, enum, or function may declare at most one trailing pack type parameter `...Ts` (optionally bounded, `[...Ts: Component]` or `where ...Ts: Component`). Internally a pack parameter is represented as a single data parameter substituted with a tuple type of length 0 through 32; exceeding 32 elements is `E0601`. A pack may be spliced into a tuple type `(A, ...Ts)` (or `(...Ts)`), a generic argument list `Query[A, ...Ts]`, or a function parameter list `fn(A, ...Ts) -> R`. A template-element splice writes a type expression followed by trailing `...`, such as `(List[Ts]...)` or `(Column[Ts]...)`, and expands once per element of the single pack parameter it mentions (referencing zero or more than one pack parameter is `E0601`). Bounds on a pack parameter are checked element-by-element; a failing element reports `E0610` naming its 1-based tuple index, concrete type, pack name, and trait bound, with a note stating the pack length. Type inference matches fixed prefix/suffix patterns and gathers the remaining concrete types into the pack tuple; an unconstrained pack reports `E0630` with an explicit `.[T1, T2]` hint. Sweat does **not** add value varargs: functions still accept ordinary tuple parameters such as `(...Ts)`. Phase 1 forbids effect parameter packs (`effect ...E`), packs under `dyn`, packs on trait `impl` receivers (coherence), packs in type aliases, and bare packs outside a splice (`E0601`).

### 10.4 Traits

```sweat
module eqtrait

trait Eq {
  fn eq(ref self, other: Self) -> Bool
}

unsafe trait Send {
}

trait Iterator {
  type Item
  fn next(inout self) -> Option[Self.Item]
}
```

`Self` is the implementing type. A trait may declare associated types. A method with a block in the trait is a default method. A method ending in `SEMI` (a signature with no block) is required. An `unsafe trait` may only be implemented by `unsafe impl`. The unsafe impl is a claim by the author. Callers of a safe method do not write `unsafe`. `Send` and `Sync` are unsafe traits because the claim is about other people's threads.

Traits may declare data and effect parameters. In `impl[effect E] Call[E] for Holder[E]`, the implementation binds the trait’s effect argument for both required methods and inherited defaults. A bound such as `T: Call[io]` requires that exact trait argument. Bounds on the trait’s parameters and supertraits also apply to the implementation. The self-hosted compiler supports `dyn Trait` for traits with no data or effect parameters.

Impls are coherent. For a receiver and a trait with particular ordered arguments, at most one impl applies. An impl must live in the package that defines the trait or the package that defines the type. A blanket impl in `std` is listed as a lang item and is the only blanket this draft allows: `From` / `Into` (section 13).

The self-hosted compiler reports conflicting implementations with `E0642` and points to both declarations. For generic receivers it unifies type shapes, checks inline and `where` bounds, and solves shared callback effect rows. When every implementation of a bound is concrete, the compiler can restrict each receiver and trait argument to the values permitted by those implementations. For a bound such as `X: First[List[Y]]`, the concrete implementations constrain both `X` and the element type `Y`. A shared assignment must satisfy every bound for the same receiver. When a callback row contains several instantiations of a named effect, each matching instantiation can supply a candidate argument. A trait bound can also fix an effect parameter. If a concrete callback is required to have the row `E io`, each possible `E` must be a subset of the callback’s effects and satisfy the other predicates on the implementation. If the coherence search reaches its work limit and the instantiated receivers do not settle the question, it reports `E0642` with a search-limit message. For two bounds on the same type parameter, the compiler can unify the receiver patterns of their generic implementations. For example, if `Foo` applies to `Pair[Wrap[T], U]` and `Bar` applies to `Pair[T, Wrap[U]]`, the shared receiver `Pair[Wrap[Int], Wrap[Int]]` exposes the conflict even when the program never instantiates it. For three or more bounds on the same parameter, the compiler checks combinations of generic implementations with a shared substitution. A contradiction or a recursive equation such as `T = Wrap[T]` rules out that combination. A constructed or already instantiated receiver can establish a conflict. Bounds that remain unresolved within the search limit produce the search-limit form of `E0642`. [Implementation coverage](tests/test_type_eff_2.py)

Method resolution, given `recv.m(args)`:

1. Inherent methods on the receiver's type win.
2. Otherwise a trait method, if exactly one trait in scope defines `m` for that type.
3. Otherwise `E0640`, and the fix lists the qualifying paths `Trait.m(recv, args)`.

`Type.method(args)` calls an inherent associated function. `Trait.method(args)` calls the trait method. The formatter does not rewrite between these forms.

**Operators.** A resolved operator method has the same visibility, receiver, ownership, effect and cleanup checks as an explicit call. Operand evaluation is left to right even when comparison uses `lt` with the formal operands reversed. A compound assignment evaluates its destination indices once, before its right operand. The rules on delayed borrows in section 14.5 also apply to these calls.

**Structural equality.** `==` and `!=` on equal types compare tuples by field order, fixed arrays by increasing index, boxes by their contents, and options by tag then by the two present payloads. A comparison stops at the first difference. `!=` negates the same result. An empty array requires no element comparison. An explicit comparison with `Option.none` needs only a tag check. Scalar leaves use ordinary equality, including floating-point NaN behavior. Padding and allocation addresses do not participate in these aggregate comparisons.

Inside a structural comparison, a struct or enum leaf needs an applicable `eq` method returning `Bool`. The container provides read-only access: the method cannot require `inout` or take ownership of a move-only element. Its effects must be permitted at the comparison. Both operands are evaluated once. Copyable and shareable values preserve their snapshots; a move-only place is borrowed and temporary owners remain alive for the comparison. Cleanup also applies on an early exit during operand evaluation. A direct struct or enum comparison follows the ordinary operator call rules above.

Planning a structural comparison is limited to depth 24 and 8,192 type visits (`E0601`), counting an array's element type once. No payload traversal is required for an explicit `Option.none` or an empty array. Minimal targets report `E1401` for unsupported aggregate comparisons.

**Lexicographic tuple ordering.** `<`, `<=`, `>`, and `>=` on equal tuple types (and empty `()`) evaluate both operands once left to right and compare elements in field order, stopping at the first difference. Supported leaves are integers, floats (preserving IEEE-754 `NaN` semantics: any ordered comparison encountering `NaN` yields `false`), `Char`, `Bool` (`false < true`), `String`, `RawPtr`, nested tuples, and structs/enums implementing `Ord` (`cmp` or `lt`). Empty `()` yields `false` for `<`/`>` and `true` for `<=`/`>=`.

### 10.5 Bounds

```sweat
module bounds

fn all_eq[T: Eq + Send](ref xs: List[T], item: T) -> Bool {
  true
}

fn first[T, I: Iterator](inout it: I) -> Option[I.Item] {
  it.next()
}

fn same[T, U](x: T) -> U where U: From[T] {
  From.from(x)
}
```

`where` comes after the return type. Effects, when present, stay between `)` and `->`, before `where`. Bounds are trait paths, not arbitrary types.

### 10.6 Const

`const NAME: Type = line_expr` is evaluated at compile time. The expression may call pure functions. Invalid ordinary constant arithmetic produces `E1301`. The `comptime` interpreter reports `E1302` if evaluation fails or a single evaluation exceeds two million steps. Constant references are resolved independently of declaration order. The compiler permits up to 256 simultaneously unresolved constant declarations and up to 16 MiB per concatenated compile-time string. Const values of structural type live in static memory with a saturated reference count and are never freed.

In `comptime { ... }` and `comptime expr`, `return` supplies the value of the innermost such expression. An ordinary function call has its own return target. All returns and any reachable final value must agree in type, allowing the usual lossless widening. A bare `return` supplies `Unit`. A `break` or `continue` cannot cross the expression boundary. An ordinary conditional inside the expression checks all arms for type errors and runs only the selected arm. Copying aggregate elements, including nested elements of a repeat, counts toward the evaluation's step limit.

### 10.7 No null

There is no null literal and no implicit optional. Absence is `Option`. A `RawPtr` may be zero, and examining that fact is `unsafe`. Matching on `Option` is exhaustive, so a missing value is a branch, not a dereference.

## 11. Effects

A function’s effect declaration states which operations its caller must permit. A handler for a named effect can resume the suspended computation, as described in section 25.

A signature can include named effects, declared effect parameters, `unsafe`, `async`, `io`, and `fails Type`. These appear between `)` and `->`.

```sweat
module maps

fn map[A, B, effect e](xs: List[A], f: fn(A) e -> B) e -> List[B] {
  var out: List[B] = List.empty()
  for x in xs {
    (inout out).push(f(x))
  }
  out
}
```

Canonical order is the variable order, then `unsafe`, `async`, `io`, then one `fails`. Zero or one `fails` clause. A second `fails` is `E0803`.

A function may call another only when every atom of the callee is satisfied by the caller:

- `unsafe` satisfies `unsafe`.
- `async` satisfies `async`. A function that is not `async` cannot call an `async` function.
- `io` satisfies `io`.
- `fails F` satisfies `fails E` when `E: Into[F]`. The call expression still has type `Result`, and the caller writes `?` or matches. Satisfaction is not automatic propagation.
- An effect variable `e` satisfies whatever set it is instantiated to. Instantiation happens at the call, from the argument's effect or from the caller's set. If there is no unique instantiation, the call needs a written type (`E0810`).

The type of a call to a function `fails E -> T` is `Result[T, E]`. The written return type of that function is `T`, not `Result`. `return` returns a `T`. `fail` raises an `E`. The ABI return is `Result`-shaped (section 18.2). A caller that wants the success value writes `?`. A caller that wants the `Result` as data omits `?`.

Pure means no atoms. A pure function may still mutate `inout` parameters and local `var`s. That mutation is visible in the signature or in the local binding, so it is not a hidden effect. Allocation is not an effect. Divergence is not an effect.

`async` does not imply `io`. Channel operations are `async` and not `io`. File operations in `std.io` that block are `io` and not `async`. Calling a blocking `io` function from an `async` function is `E0807`. The bridge is `std.task.blocking`, which takes a non-escaping closure that is `io` and not `async`, runs it on the blocking pool, and suspends the caller. The caller must be `async`.

A short closure cannot spell an effect. Its effects are inferred, and the expected type must cover them (`E0801`). A block closure may spell effects. Effect variables are legal on `fn` items, not on closure expressions and not on `dyn fn`. A stored `dyn fn(A) io -> B` has concrete effects.

### 11.1 Real-time contracts (`@realtime`)

Allocation is not an effect, so a pure signature does not promise bounded latency. Audio callbacks, frame loops, and interrupt-like code use the `@realtime` attribute instead. It is pure static analysis: it adds no runtime code and does not change codegen.

```sweat2
@realtime
fn process(inout buf: [F64; 64], ref q: RingBuf[F64], g: F64) -> Unit {
  var i: USize = 0usize
  while i < 64usize {
    buf[i] = buf[i] * g
    let _ = q.try_push(buf[i])
    i += 1usize
  }
}
```

After type checking, the compiler walks the call graph from every `@realtime` function. The walk covers direct calls, each generic instantiation, every `impl` that is coerced to the `dyn` trait at a dynamic call, closure bodies, function references passed as arguments, and drop glue. A violation anywhere in that graph is `E1901` at the root. The message gives the shortest call chain (`via cb -> f -> g`), a note points at the offending operation, and a non-machine-applicable fix offers `@realtime_assume` on the callee or `extern` fn. The checked function and every function it reaches may not:

- Allocate. This covers `List`/`Map`/`String` growth, string interpolation and `+`, capturing closures, `Box.new`, slicing, writes through a `List` element (copy-on-write may copy), channel and mutex construction, and every stdlib intrinsic that is not known to be allocation-free.
- Free. Dropping or overwriting a heap-owning value is rejected. This includes an owned `String`/`List`/`Box` parameter (take it by `ref`), an ignored owned call result, and plain assignment over such a place. Large blocks are returned to the kernel with `munmap`, so the free path may make a system call.
- Have the `io`, `async`, or any user-defined effect, install a handler, or `perform`/`resume`.
- Block. This covers `SyncMutex`/`Mutex` locking, channel send and receive, `Thread.join`, `scope`, `select`, `spawn`, `with`, and raw system calls.
- Contain `asm!` or call an `extern` function that is not marked `@realtime_assume`.
- Call a function value whose target is not visible. Closure literals, `let`-bound closures, and named function references are checked. A function-typed parameter of the `@realtime` root itself is rejected, because callers can pass anything.

Loads and stores, arithmetic, fixed arrays, `ref`/`inout` access, `std.math`, atomics, and panics are allowed. A panic aborts the process, so it is not a latency hazard.

`@realtime_assume` is the audited escape hatch. On a function or on an `extern "C"` declaration, it makes the checker trust the item without walking its body. It is meant for lock-free primitives and C functions known to be wait-free. The standard library marks `RingBuf.try_push` and `RingBuf.try_pop` (`std.ring`) this way. It marks `RingBuf.len`/`capacity`/`is_empty`/`is_full` and `AtomicInt.load`/`store`/`fetch_add`/`compare_exchange` (`std.thread`) `@realtime`, so their bodies are verified. `std.dsp` marks its scalar, per-sample API `@realtime`: `BiquadCoeffs` design and `magnitude*`, `Biquad`/`OnePole`/`DcBlocker` construction, `reset`, `set_coeffs`/`set_value`, `process`/`process_f64`, `Dither.tpdf`/`quantize_i16`/`quantize_i24`, the dB/gain, sample-format and clip-sample helpers, and the read-only `peak`/`rms` over a `ref List[F32]`. `std.audio` marks `f32_to_s16`/`f32_to_s32`/`s16_to_f32`/`s32_to_f32`, `f32_to_bits`/`f32_from_bits`, `audio_format_bytes`, `AudioConfig.new`/`with_period`/`frame_bytes`, and `AudioBlock.set`/`get` `@realtime`. The `std.dsp` block functions take `inout List[F32]` buffers and write their elements, so they cannot be `@realtime` without weakening the rule above, and a `@realtime` root that calls them gets `E1901`. Real-time block code calls the per-sample methods in its own loop over a fixed array (`inout buf: [F32; N]`) or over the raw period buffer, as an `AudioStream` callback does with `AudioBlock.get`/`set`:

```sweat2
@realtime
fn render(inout f: Biquad, inout buf: [F32; 256]) -> Unit {
  var i: USize = 0usize
  while i < 256usize {
    buf[i] = f.process(buf[i])
    i += 1usize
  }
}
```

`sweat inspect --json` and `sweat query effect_set` report `"realtime": "checked" | "assumed" | null` for each function.

The analysis is conservative. A `dyn` call reaches every implementation coerced anywhere in the program. An error in a generic body is reported once per instantiation that reaches it. Recursion is allowed; a stack-depth bound is not checked.

## 12. Control flow

Every path through a function either returns the success type, `fail`s, panics, or diverges with type `Never`.

The value of a block is the value of its last statement when that statement is an expression statement or a compound expression. Otherwise the block's type is `Unit`. An empty block is `Unit`. A non-`Unit` expression statement that is not the value of the block is `E0650`. The fix is `_ = ...` or `let _ = ...`, and it is not machine-applicable. `Result`, `Option`, and `Task` are must-use: discarding them without `_` or `let` is `E0651`. A bare `spawn` statement is a use of its `Task` (section 16.1), so it is not `E0651`.

`if` without `else` has type `Unit`, and each branch must be `Unit` or `Never`. `if` with `else` joins the branch types. `Never` joins with anything.

`if let pattern = expr` and `while let pattern = expr` exist so a refutable pattern does not need a one-arm `match`. `let` and `var` patterns must be irrefutable (`E0902`), with one exception: `let pat = expr else { ... }` with a refutable pattern is the let-else form. The scrutinee is evaluated once; when the pattern matches, its bindings are in scope for the following statements of the enclosing statement list, exactly as for a plain `let` in that position; when it does not match, the else block runs with none of the pattern bindings in scope, and the else block must diverge (`return`, `fail`, `break`, `continue`, or a panic) or the binding is `E0601`. The else block therefore has type `Never` and joins with the type of the following statements. Sequential let-else statements are flat statements of that list, not nested blocks, and do not consume nesting depth per statement. A plain binding or wildcard pattern keeps the `else` unwrap reading (`expr else fallback`), and a type annotation on the let keeps that reading too, so an annotated refutable pattern is still `E0902`.

In `if let` and `while let` on `Option` or `Result`, a plain binding `x` is shorthand for `.some(x)` or `.ok(x)` respectively. The same rule applies to `_`: it discards the payload but still tests the variant. In a `match` arm, `_` matches any variant. The `--stage0` subset does not apply this shorthand.

```sweat
module le
fn first(o: Option[Int]) -> Int {
  let .some(v) = o else { return 0 }
  v
}
```

`match` is exhaustive (`E0901`). Guards (`pattern if expr`) do not count toward exhaustiveness. Arm order is the order tested. The first success wins. Integer and string patterns need `_` or an explicit finite cover the checker can see. This draft only requires the checker to prove exhaustiveness for enums, `Bool`, and tuples and structs built from those. A `match` on `Int` without `_` is `E0901`.

`while` and `for` have type `Unit`. `loop` has type `Never` when no `break` targets it, type `Unit` when every such `break` is bare, and the type of the break expressions when any `break` carries a value. Mixing bare `break` and `break expr` in one loop is `E0904`.

`break expr` evaluates `expr` once before running the exiting scopes' cleanup, even for an unused result, `Unit` or another zero-sized value. If the operand itself transfers control, that transfer takes effect immediately. For example, `loop { break if stop { break 7 } else { 9 } }` produces `7` when `stop` is true and `9` otherwise.

All value-producing exits of a `loop` must agree in type (`E0601`). A complete break result supplies context to later breaks. A `break` inside another break's operand can supply a type for unsuffixed arithmetic in the remaining result paths, as in `loop { break if stop { break 1u8 } else { 128 << 1 } }`. Both paths produce `U8`. An explicit cast retains its type, and an array already inferred with the required element type keeps the arithmetic widths of its elements.

`break` and `continue` target the innermost enclosing `loop`, `while` or `for` **body** in the same function. A `match` or `scope` introduces no loop target. A `while` condition, a `while let` scrutinee and a `for` iterable (including the endpoints and step of a range) run outside that loop's body. A jump there targets an enclosing loop body, if any. For example, in `loop { for i in 5 by if stop { break 7 } else { 2 } {} break 9 }`, `stop` selects the value `7` for the outer `loop` before the `for` starts. A `return` in a header leaves the function.

**Divisibility.** `d divides x` is a `Bool` comparison. Evaluate `d` once, then `x` once, and test `x % d == 0` with the ordinary remainder rules, including traps. As with `in`, comparison chaining requires separate tests joined by `&&`. In short bodies, `divides` followed by `(`, `[` or `-` keeps its identifier reading (for example, `x:=n divides(x)` ends in a call). Bind such a right operand to a name first.

**Pattern-match test (`expr is pattern`).** `expr is pattern` is a `Bool` comparison at comparison precedence that evaluates `expr` once and matches it against Sweat's full pattern grammar (`.variant(...)`, literals, `-INT`, tuples, wildcards `_`, nested patterns, and or-patterns `p1 | p2`). `is` is contextual — not a reserved keyword — so `let is = 1`, `fn is(x: Int) -> Int`, `s.is`, `is(42)`, and `is + 1` retain their ordinary identifier meanings. As with `in` and `divides`, comparison chaining requires `&&` or `and`. Bindings introduced by `e is pattern` are lexically scoped to subsequent `&&`/`and` conjuncts on the right, the `then` body of `if` (including `else if` chains and ternary `cond ? a : b`), the loop body of `while`, and subsequent `for`/`if` clauses plus the element expression of a list comprehension. Bindings never escape into `else`, after `if`/`while`, across `||`/`or`, or out of `!`/`not`; a standalone `is` expression (or the final conjunct outside `if`/`while`) that introduces a named binding is a compile error (`E0601`), while non-binding forms such as `let ok = e is .post(_, _)` and `if !(e is .login(_))` are valid `Bool` expressions.

**List comprehensions.** `[elem for pat in iter (for pat2 in iter2 | if cond)*]` builds a `List[T]` whose element type `T` is inferred from `elem` (or guided by an expected `List[T]` type). Each `for` clause accepts the same forms as a `for` loop (`in` or `=`, indexed `i, x in xs`, ranges `0..n` / `0..=n` / `0 to n`, `by step`, and `inout place`), and each `if` guard filters iterations and participates in `expr is pattern` scoping. Comprehensions may be written on one line or across multiple lines inside `[...]`, may be nested, and propagate `?` errors directly from the enclosing function while dropping partially built storage cleanly. Ordinary array literals `[a, b, c]`, empty `[]`, and repeats `[val; N]` are unaffected.

```sweat
module comp_is

enum Event {
  login(String)
  post(String, String)
}

enum Cmd {
  join(String)
  other
}

fn parse_cmd(body: String) -> Cmd {
  if body.starts_with("/join ") {
    return Cmd.join(body.slice(6usize, body.len()))
  }
  Cmd.other
}

fn collect_messages(events: List[Event]) -> (List[String], List[String]) {
  let chat = [
    "{user}: {body}"
    for e in events
    if e is .post(user, body)
  ]
  let joins = [
    "{user} -> #{room}"
    for e in events
    if e is .post(user, body)
    && parse_cmd(body) is .join(room)
  ]
  (chat, joins)
}
```

**Repeated exact division.** `while x /= d exactly` abbreviates `while x % d == 0 { x /= d }`. The target is a mutable name; the divisor is a name or an integer literal. Each test and each update read the current operands. For example, starting from `-72`, `while x /= 2 exactly` leaves `-9`. A zero divisor traps on the test. Guard against nontermination: zero stays zero with a nonzero divisor, and division by `1` or `-1` need not make progress.

**`while` with a counter.** `while i = start, condition { ... }` evaluates `start` once, then declares a mutable `Int` named `i` for the condition and loop body. Each test evaluates the `Bool` condition again. `while i = lo..hi` abbreviates `while i = lo, i < hi`; `lo..=hi` uses `i <= hi`. The upper expression can observe changes made by the body. The name must differ from `_`. An optional `by` followed by a positive unsuffixed `Int` literal supplies the step, which defaults to one.

On fallthrough or `continue`, the body runs its normal cleanup, then adds the step to the current counter using checked arithmetic. `break`, `return` and `fail` leave without that addition. Even the last addition is checked: `while i = Int.max..=Int.max {}` traps, and `while i = Int.max..=Int.max { break }` exits normally. Use `for` for a fixed sequence with an immutable position and a snapshotted bound.

**Returning the counter.** The expression `steps(seed) i while condition { ... }` returns the counter at the first false test or at `break`. It follows the counter `while` rules above with a step of one. The optional `Int` seed defaults to zero and runs once, before binding `i`, even if the first test is false. An overflow in the implicit increment traps at `steps`. The condition and body can read or change the counter. For example, `steps i while i < #xs && xs[i] == 0` gives the number of leading zeroes in an `ArgView`. A named counter permits omitting the body. Parenthesize a bodyless expression before a following operator or enclosing control body.

In a dispatch with `each i, x = xs`, `steps .. while i < #xs && x == 0` binds the current window index as the counter. The window and its views are available in both the test and the optional body. The `..` is open ended: only the written test limits iteration. An optional seed is evaluated outside the window.

Omit the name to count completed iterations with a private counter: `steps while n > 0 { n /= 10 }`. The anonymous form requires a statement body. Both forms accept a braced body or a nonempty single-line `:` tail with the delimiters of section 12.4. The body has the same type and cleanup rules as a `while` body. The name `steps` is contextual only before the optional seed, optional name and `while` sequence. In a short function use `;` to separate an ordinary `steps` name or call from a following `while` statement.

```sweat
fn count_groups(n: Int) -> Int {
  var groups
  while pos = 0..n {
    if pos % 3 == 0 { pos++ }
    groups++
  }
  groups
}
```

Inside a dispatch arm with an `each` header and an `Int` extent, `while: ...` or `while { ... }` uses the header's index starting at zero and tests it against the current extent. An explicit range such as `while 1..-1 by 2:` or `while 2..=:` uses the same endpoints as the corresponding `for`. A change to the index is visible to subsequent element and view reads in that iteration. A bare identifier after `while` remains an ordinary condition, including a name spelled `by` or matching a named span.

The self-hosted compiler accepts `for x in [1, 2, 3] { ... }` and loops over named fixed arrays. It evaluates the sequence once when the loop is entered and borrows a named local receiver for the loop. Elements bind in index order, with the same irrefutable patterns and sharing rules as `List` iteration. An empty array runs the body zero times. Mutation through the borrowed place is `E1048`, and copying a resource element is `E1044`. The compiler uses the array length directly and needs no intermediate list. (Receiver evaluation, borrowing, temporaries, and global snapshots for every sequence form are stated after the step paragraph below; a global array is snapshotted there, not borrowed.) The macOS, Windows and UEFI backends currently require elements with a copyable layout for this loop.

When the iterable of `for pattern in expr` has an integer type and is not written with the explicit `inout` marker, the loop is a count loop. It evaluates `expr` once before the body and snapshots its value, then binds the irrefutable pattern to successive integers from zero up to the snapshot, exclusive, with the same integer type as `expr`; an integer literal uses its inferred integer type, normally `Int`. A zero or negative signed count runs the body zero times. The loop bindings are immutable (`E0660` on assignment), and the body must have type `Unit` (`E0650`). Integer literals are range-checked for their type (`E0601`). Reading an `inout` parameter or a `ref` binding by name is allowed and snapshots its current value; an explicit `inout` operand (`for i in inout n`) is not a count loop, so an `inout` integer reports `E0601`. A non-integer operand such as a float, `Bool`, or `String` is not a count loop and reports `E0601` unless it uses another `for` form (range, fixed array, `List`, or iterator). A range such as `0..n` is a range loop, not an integer count loop; it uses range semantics instead of count lowering.

`for pat = iter` is the same loop with `=` in place of `in` (Lua/Julia style), in every form below and in the count and range forms above; the two separators build the identical loop. `for x in s` (or `for x = s`) over an `ArgView` binds each byte directly from a copy of the view (pointer and length) taken once when the loop is entered: the body may assign the receiver variable, and that assignment does not affect the bytes still to be read. The indexed form below is stricter. `for i, x in coll` binds the index and the element together — `i` is `Int` for an `ArgView` and `USize` for a `List`, `Bytes`, or fixed array, and `x` is the element (a byte, as `Int`, for an `ArgView`); a parenthesized `(a, b)` pattern still destructures each element as a tuple. The indexed form accepts only a `List`, `Bytes`, fixed array, or `ArgView` iterable: a range, a count, a `String`, an iterator, or an explicit `inout` iterable is `E0601`, duplicate names in the pair are `E0601`, and both bindings are immutable (`E0660`). A counted or range loop may carry a contextual step, `for i in lo..hi by step`, `for i in lo..=hi by step`, or `for i in n by step`: `by` is an ordinary identifier spelled `by` in this one position, not a keyword, so `by` remains a legal variable name as the iterable, as an endpoint, and as the step itself (`for i in 0..by by by { ... }`). The endpoints and the step are evaluated once before the loop, in `lo`, `hi`, `step` order (`count`, `step` for the counted form), and snapshotted, so assigning the endpoint or step variables in the body does not affect iteration. A literal step takes the endpoints' integer type; any other step must have exactly that type (`E0601`). A constant step of zero or less (a literal or a `const`) is `E0601`; a runtime step that is not positive traps before the first iteration, even when the range or count is empty. Stepping advances by span comparison against the remaining span, so the values are the mathematical `lo, lo+step, ...` sequence at every width and stepping at `Int.max` never overflows: `Int.min..=Int.max by Int.max` yields `Int.min, -1, Int.max - 1`, and `0u64..=U64.max by U64.max` yields `0, U64.max`. A step on any other loop form (a direct, indexed, list, array, or iterator loop) is `E0601`.

After a completed loop header, an assignment or update to `by` can itself be the bare body: `for i=n by+=i`, `for i=n by[0]=i`, `while i=0..n by++`. In a short function, `for i=n by-- by` decrements `by` on each iteration and then reads it. A step expression followed by a body still belongs to the header, as in `for i=n by --k total+=i` and `for i=n by [2][0] total+=i`. Use braces around a decrement (`for i=n {by--}`) or parentheses around a step (`for i=n by (--k)`) to make the boundary explicit.

A runtime range loop may carry `simd for`, `par for` or `par simd for` on one logical line. Elsewhere `simd` and `par` remain ordinary identifiers. A line break or `;` separates an expression from a following loop. The usual extraction rule (`E0220`) applies in argument and nested-expression position. Reduction clauses and `comptime for` keep plain `for`.

The compiler checks [iteration independence](docs/LOOP_INDEPENDENCE.md) after type checking. The loop uses a simple index over `0usize..N`, where `N` is a `USize` literal or identifier. Iterations may read fixed-array inputs at that index, update scalar locals and write at most once per path to one distinct local output array at the same index. Calls with effects, checked arithmetic that could trap, indexed pairs, steps, and any unproved dependence are rejected (`E0661`). `par` requires an `io` context. The specified result and bounds traps are those of the ordinary loop. Implementations may use scalar execution, masked batches for `simd`, and disjoint worker ranges for `par`; all workers join before execution continues.

```sweat
module loops115

use std.env (ArgView)

sum_bytes n->v=0:for i = n by 2 v += i

fn scan(s: ArgView) -> Int {
  var lo: Int = 255
  var hi: Int = 0
  for x = s {
    lo min= x
    hi max= x
  }
  for i, x = s {
    if x != s[i] { return -1 }
  }
  #s + hi - lo
}
```

Sequence receivers — the plain and indexed forms over a `List`, `Bytes`, fixed array, or `ArgView`, in `for` and in reduction clauses (section 12.4) — are evaluated exactly once when their clause is entered (an inner clause's receiver is re-evaluated on each outer iteration), even when the patterns are wildcards, the sequence is empty, or its length is known at compile time. What happens next depends on the receiver's shape. A named local place, or a field of one, is borrowed for the whole loop in both forms (`ref coll` borrows the same way, and an `ArgView` receiver is borrowed in the indexed form, unlike the plain form above): assigning it, indexing into it, passing it `inout`, or calling a mutating method on it in the body is `E1048`. Any other receiver expression — a call result, a subscript, a field of a temporary — is evaluated once into a hidden owned binding that lives in the loop scope and is dropped when the loop exits, by fall-through, `break`, `return`, or `fail` (after a `return` value is evaluated). A global receiver is a `Copy` value and is snapshotted before the first iteration: the body may assign the global, directly or through a call, and still reads the entry values (writing `g[2]` through a call still updates `g` itself). A counted loop over `#g` is not a sequence loop and reads `g[i]` live each iteration. The pattern names shadow same-named outer variables only after the receiver is evaluated, so `sum xs, x = xs: ...` iterates the outer `xs` while `xs` in the body is the index. In the indexed form and in `#expr` (section 12.3), a field of a `@repr(C, packed)` struct whose element type has alignment greater than 1 cannot be borrowed (`E1703`); the plain form copies each element out and is allowed.

`for bits b in n` and `for digits d in n` traverse an `Int` from least significant to most significant, using base 2 and base 10 respectively. The source expression is evaluated once on entry, before binding the immutable `Int` element. With no width, the loop runs while the remaining value is positive, so zero and negative inputs give an empty sequence. Each element is the remainder by the base; the next remaining value is the quotient, truncated toward zero. For example `sum digits d=507: d` gives 12.

With a width, as in `for bits(8) b in n`, the loop visits exactly that many positions unless it exits early. A width is an unsuffixed nonnegative `Int` literal. Zero width still evaluates the source. The same signed remainder and quotient rules apply: `digits(4)` on `-72` visits `-2, -7, 0, 0` and `bits(2)` on `5` visits `1, 0`. There is no negation, including for `Int.min`. A `continue` advances past the current digit. The single binding can be `_`. These sequential clauses support neither `by` nor `simd` or `par` prefixes. `bits` and `digits` remain ordinary names outside the prefix position, including in `for bits in xs`. An existing dispatch span of the same name still takes precedence in `for`.

`for quotients(3) q in n` snapshots `n` once. While the remaining value is positive it divides by 3, then binds the new value to `q`. For 28 this visits `9, 3, 1, 0`; a nonpositive source yields no items. The divisor must be an unsuffixed `Int` literal of at least two. The same binding, control flow and sequential execution rules apply as for digits.

`sum bits of n`, `sum digits of n` and `sum quotients(3) of n` add the items of the corresponding clause. `pack` takes bits or digits and appends each item in traversal order with `result = result * base + item`. Both forms start at zero and use checked `Int` arithmetic. Widths work as in explicit clauses, including signed padding and evaluation of a zero-width source. These prefix expressions introduce no visible names. Parenthesize a binary source: `sum digits of (n+1)`. A separator after `of` still introduces an explicit binding, as in `sum bits of=n:of`.

`steps(1) divisions(8) of n` evaluates the optional `Int` seed (default zero), then snapshots `n` once. While the remaining value is at least 8, it divides by 8 and increments the checked counter. Thus 64 yields 3 with this seed, while 0 and negative inputs yield 1. Like `quotients`, the divisor must be an unsuffixed `Int` literal of at least two.

`steps exact divisions(8) of n` instead tests for a zero signed remainder, increments the checked counter and then divides. This works for negative values including `Int.min` without negation. **Guard zero inputs**: zero is divisible indefinitely and the loop continues until the counter overflows. For example `steps(Int.max) exact divisions(8) of 0` traps on the first increment.

In a `dispatch`, `digits of x` after the shared locals and before any views or `each` declarations selects an `Int` parameter or shared scalar. Each use reads its current value. Direct reductions may omit `of x`; a digit or quotient binding may omit its source immediately before `:` or `{`. Explicit sources still take precedence.

```sweat
fn examples() {
  assert (pack digits of 12030) == 3021
  assert (pack bits(8) of 25) == 152
  assert (sum quotients(3) of 28) == 13
}

dispatch measure(which, n) -> v {
  var x = n
  digits of x
  0 sum bits
  1 pack digits
  2 for bits b:v+=b
  3 steps(1) divisions(8)
  4 if x==0 return -1 steps exact divisions(8)
  _ sum quotients(3)
}
```

For iterators, `for pattern in expr` desugars through lang items. In the sketch below, `pattern`, `expr`, and `body` stand for the pieces the programmer wrote. They are not identifiers in the expansion.

```text
var iter = IntoIter.iter(ref expr)
loop {
  match iter.next() {
    .some(value) {
      let pattern = value
      body
    }
    .none {
      break
    }
  }
}
```

The real desugaring uses a fresh synthetic name (containing `$`, section 12.4), not `iter`, and preserves `break` and `continue` as targeting this loop. `IntoIter` and `Iterator` are lang items (section 23). Stage 0 accepts `for` only when the scrutinee is an integer range `a .. b` or `a ..= b`.

`return expr` returns success from the innermost function or closure, not from a `loop`. A bare `return` is `return ()`. `fail expr` leaves through the `fails` channel of that same function or closure. A short closure has no `return` or `fail` statement. It is a single line expression and uses `?` for failure. A block closure may `return` and `fail`.

Assignment parses as a line expression, then `=` or a compound assignment, then a line expression. The checker accepts the left side only when it is a mutable place (`E0660` otherwise). Mutable places are `var` locals, owned parameters, `inout` parameters, and fields and indexes of those. `let` locals and `ref` parameters are not mutable places. Assignment does not use the `inout` keyword. `p.x = 3`, `xs[i] = v`, and `xs[i].field = v` are assignments. The parser does not distinguish a place from any other left-hand expression.

For a single assignment, evaluate the destination indices once, left to right, checking each index before continuing. Then evaluate the right-hand side once. If it completes normally, use the saved indices with the current owners, rechecking bounds. A single compound operator reads the destination value at this point. For example, starting with `x = 5`, `x += if true { x = 13; 2 } else { 0 }` stores `15`. If the right-hand side exits early, the assignment performs no store. Any changes already made by the operands remain in effect. These rules also apply in `comptime` code.

Two further compound operators write a branchless minimum or maximum: `place min= rhs` stores the smaller of the current value and the evaluated right-hand side, and `place max= rhs` stores the larger. A trap in the right-hand side happens before the comparison. The operands must have the same ordered type — a sized integer, `Char`, or float; `Bool` and mismatched types are `E0601`. For floats an unordered (NaN) comparison keeps the current place value. On x86-64 the integer form is a compare and a conditional move in place, with no branch in the enclosing loop.

An arithmetic update chain of two or more operators reads the initial destination value before the first right-hand operand, folds complete operands from left to right and writes once. For example, `h *= base += byte %= modulus` means `h = ((h * base) + byte) % modulus`, and `v *= n-i /= i+1` means `v = (v * (n-i)) / (i+1)`. Starting with `x = 5`, `x += if true { x = 13; 2 } else { 0 } *= 2` stores `14`. The operators `+=`, `-=`, `*=`, `/=` and `%=` have equal precedence in the chain. The ordinary binary expression rules apply at each step, including checked overflow before the next operand is evaluated. Reads of the destination in later operands do not see intermediate results. The destination must be a name or a single subscript of a name (`E0200` otherwise); the chain is a statement, including in a bare body.

`a[index()] += delta %= limit` evaluates `index()` once, reads `a` at that index, computes the sum and remainder, then stores at the saved index in `a`. The read and store each follow ordinary indexing rules. Changing an index variable in an operand cannot redirect the store. If an operand changes the collection, the store uses its current contents and bounds. No address into the collection is retained across operand evaluation.

`String` supports `+=` with a `String` right operand. The compiler records the destination and its indices, evaluates the suffix once, and concatenates it with the current destination value. This allocates a fresh string. Other copies retain their original bytes, including when a string is appended to itself. Use a byte buffer for repeated appends in a loop.

A statement may also be a statement-only postfix update on a mutable place: `place++` is exactly `place += 1`, and `place--` is exactly `place -= 1`. It has no value and cannot appear in another expression, as a binding initializer, as a return value, or as an argument. The two operator tokens must be adjacent on one physical line. Section 6.2 specifies the statement boundaries, including the short-function rule for `x-- y`. `x--y` remains subtraction followed by unary negation. The place, type, checked overflow/underflow, and single-evaluation rules are exactly those of `+= 1` and `-= 1`; overflow traps at the same source line.

After `if`, `else`, `while`, or `for` (including `if let`, `while let`, and `else if` chains), a body may be `{ ... }` or one simple statement on the header's physical line. The simple statement is an assignment (`=`, `+=`, `-=`, `*=`, `/=`, `%=`) or statement-only postfix update, `return` with an optional expression, `break` without a value, or `continue`. A top-level fallback expression in a bare body must be parenthesized (`if c x = (g() else 7)`), because unparenthesized `else` closes the enclosing `if`. Section 6.2 gives the separator rules for a following statement.

In `if 2 divides n max=n`, the condition ends at `n` and the body assigns to `max`. The same boundary applies to `min` and `max` after the right operand of `and`, `or` and `to`. A name spelled `not` can be a condition on its own: `if not c max=4` updates `c` when that condition holds. Write `if not c max = 4` to negate `c` and assign to `max`.

Only `while` and `for` may have a single nested `if`, `while`, or `for` as their unbraced body. The inner keyword must share the loop header's physical line. The inner control consumes its own separator, if required, and its body follows the same rules recursively. These restrictions leave an unambiguous owner for `else`. A bare body lowers to the same `NK_EX_BLOCK` list as `{ stmt }`, with identical scope and drop behavior. The line check includes newlines in block comments up to the last simple statement token or the nested keyword (`E0200`); trailing comments may span lines without separating statements. Macro expansion uses the existing macro logical-line mapping. All other bodies require braces, except the short-function `:` tail bodies and the semicolon-free short bare statements of section 6.2. The assignment forms of a bare body include `min=` and `max=` (section 12).

### 12.1 `?`

`expr?` is postfix and binds tighter than prefix `!`.

- When `expr` has type `Option[T]`, `?` is legal if the enclosing function's success type is `Option[U]`. It desugars to an early `return Option.none` on `none`, and to the inner value on `some`. The inner value is what the surrounding expression sees.
- When `expr` has type `Result[T, E]`, `?` is legal if the enclosing function has `fails F` and `E: Into[F]`. On `err`, it `fail`s the converted error. On `ok`, the expression's type is `T`. A call that `fails` has type `Result`, so this is the ordinary way to propagate.
- Any other type is `E0623` unless it implements the lang-item trait `Try`, in which case it uses the `Result` rule and the `fails` channel. `Option` is not routed through `Try`, because its failure is a normal return of `none`, not a `fail`.

A function whose success type is `Option[T]` and that also `fails F` may use both forms. They are different types, so the checker does not guess. `L2201` warns when a `fails` function's success type is itself `Result`, which is almost always a nested error.

Both of these are legal repairs for a `Result` used in a function that returns `Result` as data, and therefore neither is machine-applicable (`E0622`):

- add `fails` and change the written return type to the success type
- match on `.ok` and `.err` explicitly

A `?` after a `Bool` condition is instead the conditional expression `cond ? then : else` (section 12.5) whenever an expression can follow the `?` and a matching `:` appears on the same physical line at the same nesting depth before any statement terminator; in every other position the `?` is the postfix operator of this section. So `inner()?` stays propagation, while `c ? inner()? : 0` reads the first `?` as conditional and the second as propagation, and `x?` at the end of a line is never a conditional missing its arms.

### 12.2 Ranges

`a .. b` is exclusive. `a ..= b` and contextual `a to b` are inclusive (producing the identical `Range[T]` node). The type is `Range[T]` from `std.ops`, for integer `T`. Range is the only production that uses `..`, so it does not collide with floats (section 5.4); `to` is contextual in binary range position only (when followed on the same line by a range-end operand) and remains an ordinary identifier everywhere else. As a `for` iterable a range may carry a contextual `by step` (section 12). Its endpoints are evaluated once (`lo`, then `hi`) and snapshotted before the first iteration, in `comptime` loops exactly as at run time, extremes included. A range may also be the right operand of containment, `x in lo..hi`, `x in lo..=hi`, or `x in lo to hi` (section 12.6).

### 12.3 Prefix length `#expr`

`#` is a prefix operator, binding like the other prefix operators, that reads the length of its operand: `#expr`. On a `std.env` `ArgView` it is the `size` field and has type `Int`; on a fixed array `[T; N]` it is `USize` `N`; on a `String`, `StringView`, `Bytes`, or `List[T]` it is that builtin `len()` call and has type `USize`; on any other type it is a call to that type's `len()` method and has that method's return type (a user type merely named `ArgView` is not special and uses its `len()`). Any other operand type — including a generic operand whose type has no `len()` method — is `E0601`. The operand is evaluated exactly once, into a hidden binding when it is not a plain name, `self`, or a string/bytes literal: calls, checked subscripts, moves, and drops in the operand happen once even when the length is a compile-time `N`, so `#make()` runs `make()` once and `#rows[k]` traps on the subscript before any length is read. The desugaring is otherwise the identical node the spelled form produces (`s.size`/`s.len()` on that binding), so length-driven optimizations (counted scans, table bounds) see exactly `s.size`/`s.len()`. A bound (generic) operand type stays native in the generic template and desugars at instantiation, where its `len()` is resolved; a `ref` or `inout` parameter named directly is read through the parameter. In `comptime` code `#` on a constant string, array, or list evaluates at compile time. `#` outside a raw string is this operator, including inside interpolation (`"{#s}"`); `##s` is not two length operators — a `#` run that does not open a raw string is `E0005`, while `#"abc"` opens a raw string, so the length of a string literal is written `# "abc"` with a space, or through a name (section 5.4).

```sweat
module hashlen

fn twice(s: String) -> USize {
  #s * 2usize
}

fn first_is_digit(s: String) -> Bool {
  #s > 0usize && s.byte_at(0usize) >= 48u8
}
```

### 12.4 Reductions, searches and quantifiers

A reduction is a contextual expression built from ordinary `for` clauses. Its name must be followed by an optional seed and a clause pattern with `=` or `in`, or by the default iteration form in a `dispatch` with `each` (section 10). Otherwise the names remain ordinary identifiers, so `var sum = 5`, a function `fn sum(n: Int) -> Int`, and a call `sum(10)` keep their usual meaning. A parenthesized pattern followed by a separator takes precedence over a seed: `max (a, b) = pairs: a + b` and `max (x) = xs: x` are unseeded, while `max(0) c = s: c` seeds from `0`. A seed is evaluated once, before the first clause's iterable, even when it is empty.

```
sum         arithmetic-clauses [if guard] [scale] body
product     arithmetic-clauses [if guard] [scale] body
pack base   clause [for clause]* [if guard] [scale] body
arithmetic-clauses = clause [for clause]* | `while` counter-clause
scale       = (`over` | `mod`) divisor
count       clause [for clause]* [if guard] body
max[(seed)] clause [for clause]* [if guard] body
min[(seed)] clause [for clause]* [if guard] body
find[(miss)] clause [for clause]* [if guard] body
argmax[(miss)] clause [for clause]* [if guard] body
argmin[(miss)] clause [for clause]* [if guard] body
streak[(reset)] clause [for clause]* [if guard] body
chain       clause [for clause]* [if guard] body
all         clause [for clause]* [if guard] body
any         clause [for clause]* [if guard] body
clause      = pattern (`=` | `in`) iterable [`by` step]
            | (`bits` | `digits`) [`(` width `)`] name (`=` | `in`) integer
            | `quotients` `(` divisor `)` name (`=` | `in`) integer
body        = `{` statements `}` | `:` tail-statements (one line)
```

Each clause is exactly a `for` header (section 12): the pattern is an identifier, an `i, x` index/element pair, or a parenthesized pattern; the iterable is any `for` iterable, evaluated once when its clause is entered (an inner clause's iterable is re-evaluated per outer iteration, as nested `for` loops), with the receiver rules of section 12 — borrowed named place, hidden owned temporary, or global snapshot, and pattern names shadowing outer variables only after the iterable is evaluated. Clauses chain as nested loops, outermost first, and each additional clause charges the same parser nesting budget as the equivalent nested `for`s (`E0204` when it is exceeded). The optional `if guard` is a `Bool` expression evaluated at the innermost clause per iteration, after that iteration's clause iterables have been entered; when it is false, neither the preceding body statements nor the tail expression run for that iteration, and iteration continues with the next innermost-clause step (inner iterables are still re-evaluated for later outer iterations).

The body runs per surviving iteration, except for the first item of `chain`. Statements before the last expression statement run first, in order, each iteration; the last expression statement is the tail value. A body with no expression statement has tail type `Unit`, which no reduction can consume: it is `E0601` for every form. `break` and `continue` target the innermost clause loop only, exactly as in nested `for`s — a user `break` in an `all`/`any` body leaves the accumulator's current value unchanged and execution continues with the next outer-clause iteration. `return` returns from the enclosing function or closure. Results, with the accumulator updated after the body statements:

| Form | Accumulator start | Per-iteration update | Empty iteration set |
|---|---|---|---|
| `sum` | `0` | checked `acc += tail` | `0` |
| `product` | `1` | checked `acc *= tail`, including after a zero | `1` |
| `pack base` | `0` | checked `acc = acc * base + tail` | `0` |
| `count` | `0` | `acc += 1` when tail is true | `0` |
| `max` | `0`, or the `(seed)` | `acc max= tail` | seed (`0` unseeded, so an all-negative set yields `0`) |
| `min` | `0`, or the `(seed)` | `acc min= tail` | seed (`0` unseeded, so an all-positive set yields `0`) |
| `find` | `-1`, or the `(miss)` value | first true tail returns the first clause's binding and stops | miss value |
| `argmax`, `argmin` | `-1`, or the `(miss)` value | save the first binding at the highest or lowest `Int` score, keeping the first tie | miss value |
| `streak` | current and longest lengths both `0` | true increments current; false sets it to `reset` (default `0`); keep the maximum | `0` |
| `chain` | current and longest lengths both `0` | first item starts a run of one; thereafter true extends the run and false starts a new run of one; keep the maximum | `0` |
| `all` | `true` | first false tail sets `false` and stops | `true` |
| `any` | `false` | first true tail sets `true` and stops | `false` |

`find`, `all` and `any` stop the whole reduction once the result is decided: no later iteration of any clause runs, outer clauses do not advance, and inner iterables are not evaluated again. By default `find` saves the first binding at entry to the outer loop, before any shadowing. For `i,x=items` it saves the index `i`; for `x=items` it saves the value `x`. The first binding must be a name (`E0200` for `_` or a destructuring pattern). The selected value must be assignable to the miss value's type. For example, use `find(#items) i,x=items: x==0` for a `USize` index. A match equal to the miss value still stops the search. A user `break` alone leaves the result unchanged.

**Returning a computed value.** In `find i=n: test -> value`, the arrow ends the predicate and supplies the result expression. Evaluate `value` once on the first true tail, in the body's scope, before leaving the iteration. It can use preceding locals, and observes any changes made by the predicate. The arrow can also follow a braced body. For example, `find i=10: i>4 -> 20/i` returns `4` without dividing by zero. Parenthesize an inner `find` before an arrow meant for an outer `find`.

**Live searches.** `find`, `all` and `any` also accept a single mutable counter. In `all p=2 while p*p<=n: n%p!=0`, initialize the `Int` counter once, after any miss value, then test the live condition before each candidate. A continuing iteration adds one. In `find(0) k=n down 0: test`, test `k > 0` and subtract one instead. The exclusive lower bound is evaluated on every test. `inout k` in place of `k=initial` advances an existing mutable variable, leaving it at the deciding candidate or first failed test unless the body changed it. Steps use ordinary checked `+= 1` or `-= 1` after cleanup, including on `continue` and a false `if` guard. A decision, `break`, `return` or failure skips the step. These forms do not take a range, `by` or additional clauses.

`pack 10 d in items: d` appends each term in traversal order. The multiplier is an `Int` literal or name read once before entering the first clause, even for empty input. On each surviving iteration, execute any body statements, multiply the accumulator by that saved value, evaluate the `Int` tail and add it. Both operations are checked. A multiplication overflow traps before the tail runs. Terms can be negative or larger than the multiplier. For example, `pack 10 i=1..4: i` gives `123` and `pack 10 i=1..4 mod 13: i` gives `6`. The direct `pack digits` and `pack bits` forms are described in section 12.

`sum`, `product` and `pack` accept one optional `over d` or `mod d` before the body. On each surviving iteration the body contributes to the accumulator first. Only after the checked update succeeds, evaluate `d` once and apply `acc /= d` or `acc %= d`, with ordinary signed division and remainder rules. For example, `product i=1..=4 over i: i+1` yields `5`: each step multiplies before dividing. The intermediate product must fit even if the quotient would fit. A `mod` step keeps the sign of the dividend and does not prevent overflow in the preceding arithmetic.

The divisor sees the clause bindings and any changes to outer variables made by the body. Body locals are out of scope and body cleanups have run. An empty loop, a false guard or a `continue` in the body skips both operations, including evaluation of `d`. `mod` and `over` remain ordinary identifiers outside this modifier position, including in `sum mod=n: mod`.

In place of the `for` clauses, `sum` and `product` may use one counter `while` (section 12), including its optional literal stride. `sum while i=1..=n mod i: 7` starts at zero and repeatedly adds seven and takes the remainder by the current index. The counter is mutable, the condition or upper bound is live, and the counter advances after the update, a skipped guard or `continue`. The final increment is checked even at `Int.max`. A `break` in the body skips the update and increment and returns the current accumulator. In a dispatch with `each`, `product over i+1: i+2` uses the default iteration and `sum while 1..= mod i: 7` uses the default live endpoint.

`argmax` and `argmin` save the first binding with the same type and scope rules as `find`. They evaluate each surviving score once and scan the entire sequence. The first score wins even at an integer limit. For example, `argmax(#items) i,x=items: x` selects the index of the first greatest `Int` element.

An unseeded reduction can project its tail through a method with no arguments. `sum.square i=n: i-2` means `sum i=n: (i-2).square()`. Normal receiver, effect and lifetime rules apply. A `(` immediately following the method name starts an ordinary call, so the first clause of this form cannot start with a parenthesized pattern.

An unseeded `sum`, `product`, `max` or `min` can instead take `exclusive sum` before the first clause. A private `Int` prefix starts at zero. After the body statements on each surviving iteration, the reduction consumes the old prefix, then evaluates the tail and adds it to the prefix. Both updates use checked arithmetic, including the final prefix update. The prefix persists across inner clauses. For example, `sum exclusive sum i=4: i+1` adds `0, 1, 3, 6`.

With two successive `each` headers of the same extent and a named outer index, `before` and `after` in the first clause specify an ordered pair traversal. `count before:y<x` expands to `count for ..i:y<x` and `count after:x>y` to `count for i+1..:x>y` for indices `i, j`. A preceding named span supplies both ranges and strides: `sum pairs after:x*y` with `span pairs = 0..#s by 2` expands to `sum pairs for i+2.. by 2:x*y`. `before` starts at the span start and ends strictly before the outer position. `after` starts one checked stride past it and keeps the span endpoint and inclusivity. Each inner loop evaluates its bounds on entry. A span named `before` or `after` takes precedence when used alone.

`streak` tracks consecutive true predicates across the filtered sequence, including across inner loop boundaries. A skipped iteration neither extends nor breaks a run. `streak(1)` can count items linked by an adjacent-pair test: a failed comparison starts a new run of one at that item. The reset is used only after a false result. Both counters are checked `Int` values.

`chain` measures the longest run of items connected by a predicate. The first item passing the guard starts a run of one without evaluating any part of the body. Thereafter the predicate runs once per surviving item, across all clauses. A `continue` before the tail leaves both checked `Int` counters unchanged. For example, `chain i,x=xs: xs[i-1] < x` finds the longest strictly increasing contiguous run and never indexes before the first item. A filter skips items without changing index arithmetic: `i-1` still refers to the preceding position in `xs`, even if that position failed the filter.

`bisect m=lo..hi: predicate` finds the first false position in a true prefix followed by a false suffix. It returns `hi` if all positions pass. `bisect last m=lo..hi: predicate` treats `lo` as a known true sentinel and finds the last true position strictly below `hi`. It never tests the sentinel. Both forms evaluate the `Int` endpoints once, left to right, before binding the immutable midpoint `m`. A single upper bound means `0..hi`. The separator may be `in` or `=`. `last` acts as a modifier only before another name. Neither form permits `_`, an inclusive range, a stride, a guard or additional clauses.

The first form loops while `lo < hi`; the second loops while `lo + 1 < hi`. On each iteration `m = (lo + hi) >> 1` rounds down, including for negative sums. A true `Bool` body sets `lo` to `m + 1` (first false) or `m` (last true); a false body sets `hi` to `m`. The result is the current `lo`, including for an initially empty interval or a `break`. All additions are checked, including the sentinel test. A `continue` repeats the current interval after cleanup. A `return` exits the enclosing function. The probe order is defined by this loop even for a predicate with effects or one that is not monotone.

```sweat
module partitions

fn main() {
  let items = [2, 4, 4, 7, 9]
  let first = bisect k=5: items[k] < 4
  let root = bisect last mid in 0..82 { mid * mid <= 81 }
  assert first == 1 && root == 9
}
```

`sum`, `product`, `min` and `max` use the corresponding compound assignment's type rules. `count`, `streak`, `chain`, `find`, `all` and `any` tails and all guards must be `Bool` (`E0601` otherwise). `argmin` and `argmax` require `Int` scores. All arithmetic is checked exactly as in the spelled-out accumulator loop. An overflowing update traps at the tail expression. A reduction is an ordinary expression in every expression position (binding, call argument, index, parenthesized operand), and it evaluates in `comptime` code with the same rules, except that the comptime evaluator reports its own unsupported forms with `E1302`: an indexed range or count clause, a step on a non-count/range clause (native: `E0601`), and a non-positive step (native: `E0601` when constant, a trap when runtime). `min`, `max`, `find`, `argmin`, `argmax`, `streak` and `steps` take an optional seed or fallback. `sum(5) i=1..3: i` does not parse as a reduction.

A `:` body starts on the reduction head's physical line (use `{ ... }` for a multiline body) and its statements run to the end of that line or to the enclosing `}`, `)`, `]`, or `,`; following statements on the same line inside a short function belong to the tail. Inside an `all`/`any` colon tail, a top-level `?` ends the tail, so a ternary after it binds outside the quantifier: `all i=1..10: i < 10 ? 1 : 0` is `(all i=1..10: i < 10) ? 1 : 0`. In every other reduction the `?` belongs to the tail: `sum i=1..3: i > 1 ? i : 0` sums `0 + 2`. Parenthesize to make a tail-internal ternary explicit inside `all`/`any`. A braced-body reduction is a compound statement: it ends at its `}` with no terminator (a `;` only before another statement on the same line, section 6.2), and discarding its value follows the ordinary expression-statement rules (`E0650`).

The desugaring is a block with hygienic locals, the nested `for` loops or single counter `while`, the guard as an `if` dominating the whole body, the preceding statements, the update above, any scale, and the accumulator as the block tail. Synthesized names (the accumulator, clause receivers, and the containment temporary of section 12.6) contain `$`, which cannot occur in a source identifier, so they can neither capture nor be shadowed by user bindings such as `__fori` or `__forv`. Every `for` clause desugars to the ordinary `for` of section 12, so receiver evaluation, snapshots, short-circuiting, and trap sites are exactly those of the spelled-out nested loops. A typed optimizer may still recognize a counted shape and prove the same bounds facts as for a hand-written scan, but it cannot change evaluation counts, snapshots, or trap sites.

```sweat
module reductions115

use std.env (ArgView)

fn stats(s: ArgView) -> Int {
  var acc = 0
  acc += sum i=1..=10: i
  acc += count i=1..100: i % 3 == 0
  acc += max i=#s: i
  acc += max(0) c=s: c
  acc += sum i=1..4 for j=1..3: i * j
  acc += sum i=1..#s: d := s[i] - s[i - 1]; d.abs()
  if (all i=#s: s[i] != 0) { acc += 1 }
  if (any i=1..10: i == 3) { acc += 1 }
  acc
}
```

### 12.5 Conditional expression `cond ? then : else`

`cond ? then : else` is an expression: `cond` must be `Bool` (`E0601`), the two branch types join as for `if`/`else`, and only the selected branch is evaluated. It is right-associative through the else branch (`a ? 1 : b ? 2 : 3` is `a ? 1 : (b ? 2 : 3)`), binds looser than `||` (`x > 0 && y > 0 ? 1 : 0` conditions on the whole conjunction), and tighter than a following top-level `else` fallback. It lowers to the same node as `if cond { then } else { else }`, so trap-free scalar branches may emit a branchless select. A bare-body assignment or `return` may carry a ternary on the same line (`if c x = a ? 1 : 2` with no following `else`); an unparenthesized `else` after the else branch still closes an enclosing bare `if`, so such a body needs parentheses or braces.

```sweat
module ternary115

fn pick(c: Bool, x: Int) -> Int {
  var acc = x > 0 && c ? 1 : 0
  acc += c ? 10 : 20
  acc += x == 1 ? 100 : x == 2 ? 200 : 300
  acc
}
```

### 12.6 Containment `x in lo..hi`, `x in lo..=hi`, `x in lo to hi`, `x in [e0, ...]`, `x in "..."`, `x in b"..."`

Containment sits at comparison precedence and yields `Bool`. The right operand must be a range (`lo..hi` exclusive, `lo..=hi` or `lo to hi` inclusive), an array literal, a plain non-interpolated string literal `"..."`, or a byte-string literal `b"..."`; anything else is `E0200` (`x in 5`, `x in some_list`, and interpolated `x in "a{y}"` / `x in "a${y}"` do not parse -- write a loop for runtime collection membership). It desugars with the left operand evaluated exactly once, first:

```
x in lo..=hi    ==  { var v = x; v >= lo && v <= hi }
x in lo to hi   ==  { var v = x; v >= lo && v <= hi }
x in lo..hi     ==  { var v = x; v >= lo && v < hi }
x in [a, b]     ==  { var v = x; v == a || v == b }
x in "ab"       ==  { var v = x; v == 97 || v == 98 }     // Char-aware UTF-8 scalar comparison
x in b"ab"      ==  { var v = x; v == 97 || v == 98 }     // deduplicated raw bytes
x in [] / "" / b""  ==  { let v = x; false }
```

Endpoints and elements then evaluate left to right with the usual `&&`/`||` short-circuit, so `1 in [1, 1 / z]` is true without evaluating the division, while `2 in [1, 1 / z]` traps. For `x in "..."` and `x in b"..."`, unique UTF-8 scalar codepoints (for `"..."`) or unique raw bytes (for `b"..."`) are extracted at compile time in first-seen order into the same balanced `||` tree, so all backends lower compact character/byte sets (such as `c in "aeiou"`) directly to a single bitmask test without any runtime string scan. String-literal containment `x in "..."` supports both integer/byte left operands (`U8`, `Int`, `USize`, etc.) and `Char` left operands (including non-ASCII Unicode scalars such as `ch in "éàü"`). The element list is built as a balanced `||` tree, so a list of any length parses without consuming expression nesting depth; the leaf comparisons still evaluate strictly left to right and stop at the first true element. An array repeat is not an element list: `x in [0; 3]` is `E0200`. Operand, endpoint, and element types must be mutually comparable (`E0601` otherwise). Containment evaluates in `comptime` code like the comparison it desugars to.

```sweat
module contains115

fn classify(x: Int) -> Int {
  var acc = 0
  if x in 1..=5 { acc += 1 }
  if 5 in 1..5 { acc += 1000 }
  if x in [1, 7, 9] { acc += 10 }
  if 3 in [] { acc += 100 }
  acc
}
```

### 12.7 Numeric widening and lossless-only `as`

Unlike Rust, Sweat `as` never truncates, wraps, or rounds. `expr as Type` is a postfix cast between primitive numeric types, accepted only when every value of the source type is exactly representable in the target type; anything else is `E0602`. The exact same lossless lattice applies implicitly at value coercion sites: `let`/`var` initializers with an explicit type annotation, assignment right-hand sides (never the left-hand side), by-value function/method/closure call arguments, `return` expressions and function tail expressions, tuple literal elements, struct field values, enum payload arguments, array literal elements, `if`/`else` and `match` arm unification (joining two numeric types to their lossless common supertype or widening both to the expected type), `static` initializers, and `const` initializers. Implicit widening lowers identically to an explicit `std.rt.to_*` intrinsic call.

Exact matching remains required for `ref` and `inout` parameters (`E0601`), generic type arguments (for example, `List[I32]` does not widen to `List[Int]`), trait/impl signatures, and overload priority (an exact match strictly beats a widening match). Lossy conversions (`Int` to `I32`, `U64`/`USize` to `Int`, `I32` to `U32`, `F64` to `F32`, `F64` to `Int`, and any narrowing or sign change) remain rejected with `E0601` implicitly or `E0602` under `as`. The cast binds at postfix precedence: `-x as Int` is `-(x as Int)`, and a later postfix still applies to the cast result, so `x as Int.abs()` casts first and then calls `abs` (`Int` has `abs`, `I32` does not). A cast is a value, never a place: `x as I8 = 5` is `E0660`. A `Never` operand has no values to lose and may cast to any numeric type. In a generic body the pair is checked at each instantiation with the substituted types, exactly like every other body check.

| From | To | Rule |
| --- | --- | --- |
| any numeric type | itself | identity, always allowed |
| signed integer | signed integer | target width at least the source width |
| unsigned integer | unsigned integer | target width at least the source width |
| unsigned integer | signed integer | target width strictly greater |
| signed integer | unsigned integer | never |
| integer | `F32` | source width at most 24 bits |
| integer | `F64` | source width at most 53 bits |
| `F32` | `F64` | always |
| `F64` | `F32` | never |
| float | integer | never |
| `Bool`, `Char`, enum, `RawPtr`, `String`, `Bytes`, other types | anything, and anything to them | never (`E0602`) |

Widths are the types' storage widths (section 10.1): `Int`/`I64`/`ISize`/`U64`/`USize` are 64-bit, so `Int as F64` and `U64 as Int` are lossy, while `I32 as F64`, `U32 as Int`, and `U8 as I32` are exact. An unsuffixed literal takes its type from the cast target, so `1 as U8` is `U8` and `300 as U8` keeps the literal-range error `E0601` instead.

Generic argument inference preserves the operand's arithmetic type and evaluates the argument once. An implicit conversion or `as` cast is independent of local bindings named `to_int`, `to_u16` or any other conversion function. An explicit call uses ordinary name resolution.

Passing a cast to a `ref` parameter borrows the value computed at that argument's position. Even when `x` already has type `U8`, `x as U8` reads `x` once. A later argument or the callee may change `x` without affecting that value. The cast cannot be used with `inout` or `addr_of`.

```sweat
module casts

fn widen_i32(i: I32) -> Int {
  i as Int
}

fn widen_f32(f: F32) -> F64 {
  f as F64
}
```

For a conversion that can lose information, test the range first and convert explicitly inside the test with a `std.rt.to_*` function: those conversions truncate or round and never panic (see "Numeric conversions" in `docs/diagnostics.md`). The range test is the check; there is no checked conversion operator to reach for instead. Under `--stage0`, implicit numeric widening and `as` casts are outside the subset.

Integer types (`Int`, `I8`, `I16`, `I32`, `U8`, `U16`, `U32`, `U64`, `USize`, `ISize`) provide `to_string(self) -> String`, and `String.from_int(x)` accepts `I8`, `I16`, `I32`, `U8`, `U16`, and `U32` directly through lossless widening.

The separator in `with <expr> as <pattern>` keeps its meaning: the head expression is read with casts suppressed, so `with lock as lk { ... }` still binds `lk`. A cast as the bare head would be ambiguous with that separator, so it must be parenthesized, as in `with (x as Int) as n { ... }`, while a cast inside call arguments needs no parentheses: `with make_lock(x as Int) as lk { ... }`. The bare form `with x as Int as n { ... }` is `E0200` and says to parenthesize the cast.

Casts are expressions only. A pattern or field name cannot cast: `match x { 1 as Int => ... }` is `E0200` (bind the value first, then cast the binding). Under `--stage0`, `as` casts are outside the subset (`E1601`, section 21).

### 12.8 Block-scoped `defer`

`defer <stmt>` schedules a statement to run at the exit of its enclosing block (or at function exit when written at function top level). Unlike Go's `defer`, Sweat's `defer` is **block-scoped** (matching deterministic drops) and **does not run on panic or cancellation** (panics trap straight to exit 101 without unwinding).

- **Ordering:** At every crossed scope edge (fallthrough, `return`, `fail`, `?`, `break`, `continue`, effect abort), scopes unwind innermost to outermost. Within each scope, pending `defer` bodies execute **LIFO before that scope's drops** (so a defer can safely read any pre-defer local in the same scope). Return values are evaluated and copied out before defers execute, and `ensures` contracts check the pre-defer result.
- **Name resolution and moves:** Names in a `defer` body resolve at the `defer` statement, while liveness is revalidated at block/exit edges: moving a local after a `defer` that reads it is `E1044`, and moving a local declared outside the enclosing block inside a `defer` body is `E1044`. Moving a local declared inside the same block is allowed.
- **Body restrictions (`E0652`):** A `defer` body runs synchronously at exit and may not contain `return`, `break`, `continue`, `fail`, `?`, nested `defer`, bare `let`/`var`, or `async` suspension. `defer` is disallowed in `comptime` contexts (`E0652`) and outside the `--stage0` subset (`E1601`). Ordinary effects (`io`, `unsafe`, user effects) are checked in the enclosing function.
- **Targets and cost:** Supported on ELF x86-64, ELF AArch64, and WASM32; Mach-O and PE reject `defer` with `E1401` in v1. Zero runtime stack or allocation is used (bodies are emitted inline per exit edge, so a program without `defer` pays zero bytes). `defer` is a hard keyword (breaking any binding named `defer`).

## 13. Failure, absence, panic

Three channels stay distinct on purpose.

| Channel | Spelling | Meaning |
| --- | --- | --- |
| Absence | `Option[T]` | A missing value, not a fault |
| Failure | `fails E`, `fail`, `?` on `Result` | Expected, recoverable, typed |
| Panic | overflow, bounds, `assert`, explicit panic | A bug. Not catchable |

Cancellation is not a fourth channel and not a `fails` value. Section 16 describes it.

`Option` and `Result` are prelude enums:

```sweat
module prelude_sums

enum Option[T] {
  none
  some(T)
}

enum Result[T, E] {
  ok(T)
  err(E)
}
```

`Result` is what a program stores when an error is data. A function that itself fails writes `fails` and returns the success type. Callers see `Result[T, E]` at the call. The ABI is the same shape.

`r.ok()` takes a `Result[T, E]` by value and returns `Option.some(value)` on success or `Option.none` on error. `r.unwrap_or(fallback)` takes both the result and the `T` fallback by value. It evaluates the fallback even on success; use `r else expr` for a lazy fallback. Either method consumes a resource receiver and destroys discarded payloads exactly once. If that cleanup can perform `io`, the call requires `io`.

```sweat
module prelude_from

trait From[T] {
  fn from(value: T) -> Self
}

trait Into[U] {
  fn into(self) -> U
}
```

The only blanket impl in the prelude is: for every `T` and `U: From[T]`, `T: Into[U]`, with `into` calling `From.from`. Users write `From`. `Into` is the bound that `fails` and `?` mention, so call sites read `E: Into[F]`.

`std.rt.panic(message)` has type `Never`. Safe code may call it. `assert cond` panics when `cond` is false. Panic unwinds the current stack far enough to run destructors, then the process exits 101. User code cannot catch it. In a task, the enclosing `scope` cancels sibling tasks, waits for them, and then the process exits. The panic is the outcome. Cancellation of those siblings is not a second error. A server that must survive a bug isolates it in another process.

There is no mutex poisoning. Panic aborts the process, so a poisoned flag would not be observable. `with` still runs `Enter.exit` during unwind, so a lock is released before the process exits and before a cancelled task disappears (section 14.7).

`Display` is the trait used to render `fail` values that escape `main`. Types that do not implement it render as their type name and variant name.

## 14. Memory

Sweat has value semantics. Assignment and passing make the callee's value independent of the caller's later mutations. The implementation is reference counting with reuse, not a deep copy and not a tracing collector. Borrows exist, and they do not escape.

### 14.1 Four classes

Every concrete type is exactly one of these. The class is computed from the fields. A user may only push a type toward `resource`, never the other way.

| Class | When | Copy at a second use | Mutation |
| --- | --- | --- | --- |
| `Copy` | Every field is `Copy`, and the type is not marked `resource`. Scalars, arrays of `Copy`, such structs and enums | Bitwise copy | In place on a `var` or `inout` place |
| Structural | No resource fields, and not `Copy`. `String`, `List[Int]`, `Slice[Int]`, `Box[T]` for structural `T` | Reference-count increment (O(1) share) | Copy-on-write of that object, then in place. Nested structural fields stay shared until they themselves are written |
| Resource | Any field is a resource, or the type is `resource struct` / `resource enum`. `File`, `Task`, a `List` of resources | Illegal. The use moves | In place. Sharing does not exist, so the object is unique |
| Bound | `ref T`, `inout T`, `Str`, a non-escaping `fn(...)`, a `with` guard | Not a value that is copied. The borrow is reborrowed only for a call that does not store it | `inout` is exclusive |

A field whose type is bound is a type error `E1042`. That single ban is what deletes lifetimes: a struct cannot hold the borrow that would need a lifetime parameter.

`resource struct FileDesc { fd: I32 }` is a resource even though `I32` is `Copy`, because the integer names an OS object.

### 14.2 What the programmer writes

```sweat
module share

fn demo() -> Unit {
  var a: List[Int] = List.empty()
  (inout a).push(1)
  (inout a).push(2)
  (inout a).push(3)
  let b = a
  (inout a).push(4)
}
```

After `let b = a`, `a` and `b` share one list. `a.push(4)` must not change `b`. The compiler copies the list object. Element reference counts are incremented, not deep-cloned. The push lands on the copy. `b` still ends in 3.

Within a scope exit, any pending `defer` statements run in LIFO order before that scope's drops (section 12.8). Neither drops nor `defer` bodies execute on panic (`assert` failure or runtime trap, exit 101).

```sweat
module inplace

fn demo() -> Unit {
  var a: List[Int] = List.empty()
  (inout a).push(1)
  (inout a).push(2)
  (inout a).push(3)
  (inout a).push(4)
}
```

`push` takes `inout self`, so the binding `a` stays the owner. Nothing else shares it, the reference count stays 1, and each push updates the list in place. The programmer does not write `move`. A by-value use that is not the last use shares a structural value, copies a `Copy` value, and is `E1044` for a resource. The last by-value use moves.

`sweat query copies`, and the MCP tool `sweat/copies`, list the spans where a structural value is shared or where a write may copy because uniqueness is not known. The cost stays visible without a `move` keyword.

Two zero-initialization shorthands declare mutable locals. `var name[N]` is a zero-filled fixed array of length `N` (a const integer expression), element type `Int` by default or the type written after the bracket, `var name[N]: ElemTy`; it is exactly `var name: [ElemTy; N] = [0; N]` with a fresh zero on each execution of the declaration, and the `[` must touch the name — a spaced `var name [N]` is `E0200`. A comma list `var a, b` declares several zero-initialized `Int` locals at once, and list elements may mix the plain and array forms in any order: `var table[257], best` and `var best, table[257]` both bind a `[Int; 257]` zero array and a zero `Int`, each behaving exactly like the corresponding separate `var` statement (own scope entry, drop, and shadowing — a repeated name shadows the earlier binding, as sequential `var` statements do). No initializer, annotation, or `:=` may follow a list (`var a, b = 1` and `var a, b: Int` are `E0200`), and a trailing comma is `E0200`.

```sweat
module moved

fn move_file() io fails IoError -> Unit {
  let f = File.open("a")?
  let g = f
  let _ = f.path()
}
```

`File` is a resource. `let g = f` moves. `f.path()` is `E1044`, and the function is rejected. The fragment parses.

Drop runs when a binding's last owner disappears: at the end of its scope, including paths that `return`, `fail`, `break`, or `?`, and when a reference count hits zero. Fields drop in reverse declaration order. Locals drop in reverse binding order. Drop of `Copy` is nothing. Drop of structural data only frees memory. Drop of a resource runs its finalizer, such as closing a file. A `with` guard is not dropped by scope exit alone. `with` calls `Enter.exit` on every path. The built-in Drop trait requires `fn drop(inout self) -> Unit`. A destructor may do synchronous I/O. It must complete without suspending or failing and must handle named effects inside its body. Functions need the `io` effect when their cleanup can invoke an I/O destructor for a statically known owned resource. Borrowing a resource or transferring its ownership can stay pure. The checker includes statically known strong box and collection contents and partially evaluated arguments and aggregates. The self-hosted compiler infers the cleanup effect of a closure from its owned captures, including nested callable values and the contents of strong owners. The type `fn() drops(io) -> Int` describes a callable with pure invocation whose final release may perform I/O. Omitting `drops(io)` requires pure environment cleanup. A value with pure cleanup can widen to the qualified type. A value requiring I/O cleanup must retain its qualifier through type aliases, parameters, results and stored fields. Mutable callable slots require the same cleanup qualifier on writeback. Invoking a borrowed callable requires its invocation effects. Releasing an owned callable, including a temporary produced for a borrowed call, also requires its cleanup effect. Transferring the owner to the result can remain pure. A resource that needs asynchronous close exposes `close(...) async`. Its destructor then panics in debug if `close` was not called, and in release performs the synchronous close the OS allows.

Zero-sized values follow the same ownership rules as other values, including when no bytes cross the calling convention. Moving a value transfers its pending `Drop` to the destination. Discarding it runs that `Drop` once. Returning, inlining a call, taking a fallback or leaving during argument evaluation must preserve these effects.

### 14.3 Reference counts

A structural object is a heap block:

```text
rc:    u32
flags: u32
payload
```

`flags` holds an atomic bit, a frozen bit, and a saturated bit. The count saturates at 2^32−1, sets the saturated bit, and is never freed. Saturation leaks. It does not wrap, and it is not undefined. Ordinary programs do not approach it.

Non-atomic counts are the default. The count becomes atomic only when `std.mem.share_send` freezes the object, or when the spawn/send walk in section 16.2 requires a node that is already frozen. A unique subgraph sent to another task keeps non-atomic counts. Only one task owns it, and the send is a happens-before edge.

### 14.4 Perceus and reuse

After type checking, the compiler lowers to NIR (section 20) and inserts reference-count operations in the style of Perceus:

1. Put the function in A-normal form so each owned temporary has a name.
2. Compute last uses. A branch that does not use a live value drops it. A branch that uses it consumes it.
3. A use that is not the last use inserts an increment before the use. The last use inserts nothing and consumes.
4. A mutation or a functional update of a structural object emits reuse: if the compiler proved uniqueness, overwrite in place; if it proved sharing, copy then overwrite; otherwise `if rc == 1 then overwrite else copy`.

Reuse is an optimization. The observable rule is the value semantics in section 14.2. Deleting an increment or decrement that changes when a resource finalizer runs is not an optimization the compiler may do, because resource drop is observable. Structural drop only frees memory, so the compiler may drop a structural object earlier when it can prove no resource finalizer depends on it. This draft's structural types have no user finalizer, so that proof is "the type is structural".

### 14.5 Borrows

`ref T` is a shared borrow. `inout T` is an exclusive borrow. Both are bound types.

- A parameter `ref x: T` or `inout x: T` is legal. So is `ref self` and `inout self`.
- Returning a `ref` or `inout` is `E1042`. Storing one as a struct field, enum payload or `List` element is `E1042`. Capturing one in `spawn` or in a `dyn fn` is `E1042`.
- A second-class `fn(...)` parameter (no `dyn`) is itself bound. The callee may call it and may not store it or return it. The closure may capture local `ref` and `inout` bindings, because the call ends before those bindings do.
- The checker uses lexical scopes and the signature rules. It does not infer lifetime parameters.

**Borrowed trait views.** A conversion such as `let d: dyn Read = ref item` registers a shared borrow of `item` at the conversion. For a direct call argument, the borrow forms after operand evaluation as described below. The owner must outlive the destination and cannot be moved or exclusively borrowed while the view is live. A local aggregate can be constructed with a view and a local list can receive one via `push` within that lifetime. Assignment and `std.mem.replace` of a borrowed view require a whole variable declared in the current scope. A field, tuple slot, list element, global or `inout` parameter is an invalid destination (`E1042`).

A view of a local or parameter cannot escape by return, storage in an older scope, capture or continuation (`E1042`). Passing a borrowed `dyn` object to `spawn` gives `E1203`. A view of a static object can outlive the call. A synchronous call can borrow a temporary through the call. This includes a direct `dyn` argument such as `read(open()?)` or `read(ref open()?)`: the successful `Result` or `Option` payload stays alive through `read`, and a later argument that exits early still releases that payload. For a stored view, the compiler can materialize a temporary only if the temporary's type is recursively plain `Copy`. Bind a managed temporary to a local owner first.

`inout` is not a general expression prefix. It appears in exactly two places: immediately before an argument place, and inside `(inout place)` so a method can be called on that place.

- `inc(inout n)` marks the argument.
- `(inout p).translate(3, 4)` marks the receiver. `inout p.translate` is not a form in the grammar.
- A call that omits `inout` on an `inout` parameter is `E1049`. The fix that inserts the keyword is machine-applicable.
- `p.manhattan()` takes `ref self` with no keyword at the call. `(inout p).manhattan()` reborrows the mutable receiver as shared for this call.
- `let r = ref xs` creates a local bound name. `r` dies at the end of the block, and `xs` cannot be moved or passed `inout` while `r` is live (`E1048`).

A call may borrow distinct stored fields of a struct or tuple separately, including nested fields. For example, `panel.controls.refresh(inout panel.stats.count)` can take an exclusive receiver and a second exclusive argument. Fixed-array and `List` indexing can occur along the paths: `swap(inout xs[i].a, inout xs[i].b)` has a field difference even when both indices select the same element, and two distinct non-overflowing integer literal or non-negative `const` integer indices (such as `swap(inout xs[0], inout xs[1])` or `swap(inout xs[A], inout xs[B])`) prove disjointness. Runtime-variable indices never prove disjointness on their own. A whole value overlaps every child, and two uses of the same field overlap. The checker rejects uncertain paths through boxes, slices, custom indexing or computed properties. Overlapping shared and exclusive arguments, or overlapping exclusive arguments, produce `E1040`.

The receiver and arguments are evaluated in source order. For a borrowed place, evaluate and record each index once and perform its initial bounds check at that point. A later argument may reallocate or replace an owner but cannot move it away. After evaluating all operands, form borrows in order against the current owners, rechecking bounds before accessing a recorded element. A structural `inout` place is made unique at this step. No interior address into a previous allocation can survive the intervening evaluation. Direct `dyn Trait` arguments follow the same rule. A by-value argument, including the input to a list operation whose callback expression is evaluated later, keeps the value observed at its own evaluation point.

```sweat
module alias

fn both(inout xs: List[Int], ys: List[Int]) -> Unit {
  (inout xs).push(0)
  let _ = ys.len()
}

fn call(xs: List[Int]) -> Unit {
  both(inout xs, xs)
}
```

An owned parameter is a mutable place: the callee owns it and may pass it to `inout` or assign it. A `let` local is not a mutable place. A `ref` parameter is not a mutable place. An `inout` parameter is.

In the call above, the second argument shares `xs` before the first argument's exclusive borrow begins. The borrow then sees a count greater than one and copies. The callee's `xs` is a new list. The callee's `ys` is the old list. That is value semantics, including the case that looks like aliasing. `f(inout x, ref x)` is `E1040`: the `ref` would alias the exclusive borrow. `Copy` arguments need no share, so `f(inout n, n)` copies the integer first and is legal.

**Exchanging an owned value.** `std.mem.replace(inout slot, value)` installs `value` and returns the previous owner of the slot. It leaves the slot initialized and does not drop the returned value. This permits extracting a resource from a field or list element where a partial move is forbidden (`E1044`). Borrowed trait views have the destination restrictions above. The slot indices and initial bounds checks precede evaluation of `value`. A failure in `value` leaves this exchange unperformed; earlier effects, including exchanges of disjoint slots, stand. The replacement cannot move, mutate or borrow the slot place itself. The compiler rejects uncertain overlap, global or captured slots, packed fields, custom indexing, and indices that call user code, borrow or fail. Bind a complex index to a local first.

Interior pointers are not returned. The pattern that would return a borrow of an element is one of:

- `xs.at(i)`, which returns `T` by copy or by structural share
- `xs.get(i)`, which returns `Option[T]`
- a non-escaping callback, `xs.with(i, fn(ref elem) elem.len())`
- an assignment into the place, `xs[i] = v`

For a shareable `List[T]`, `Slice.all(xs)` and `Slice.from_list(xs, start, end)` retain a snapshot of the list and its selected range. The resulting `std.core.Slice[T]` can outlive the source binding. A function may return it or store it in a struct. Later changes to the source list preserve the view. The checked expression `xs[lo..hi]` on a list yields a `List[T]`.

Two simultaneous mutable borrows of subranges of one list cannot be written as two `inout xs[i]` places: two indices alone never prove disjointness (E1040 above). The checked scoped form is `std.core.with_disjoint_mut(inout xs, lo1, hi1, lo2, hi2, f)` together with the pure predicate `std.core.ranges_disjoint(len, lo1, hi1, lo2, hi2)`. The predicate accepts adjacent ranges and empty ranges (an empty range is disjoint from every range) and rejects reversed, out-of-bounds and overlapping ranges by direct comparison, so an overflowing end such as `USize.max` fails instead of wrapping. The endpoints are by-value arguments: the caller evaluates each one once, in source order, and the function uses the validated values for copy-in, length checks and write-back. When both ranges are valid, the function copies them into two owned lists, calls `f` exactly once with those copies, and writes the returned lists back only when each returned length still equals its range length and the list length is unchanged; otherwise it returns `false` with the list unchanged. An invalid range likewise returns `false` without calling `f`. The callback cannot reach the list itself and no mutable view escapes the call; growing or shrinking a returned copy is a length mismatch and rejects the whole write-back. As with the `List` higher-order functions, `f` cannot fail, and elements must be copyable or shareable rather than move-only resources, because elements are copied in and out. Only `List[T]` owners are covered; `Bytes` and fixed arrays keep their existing checked indexing.

The zero-copy form is `std.core.with_disjoint_pair(inout xs, lo1, hi1, lo2, hi2, inout cb)`, where `cb` implements `std.core.DisjointPairCallback[T]` with `fn run(inout self, inout pair: DisjointPair[T]) -> Unit`. The function validates both ranges with `ranges_disjoint` (returning `false` without calling `run` when invalid), exchanges the owner list into an opaque `DisjointPair[T]` with `std.mem.replace`, calls `run` on that pair as an `inout` place, and exchanges the list back. The pair's fields are package-private: user code sees only `len_a`/`len_b` and the relative, bounds-checked `get_a`/`get_b`/`set_a`/`set_b` operations, so there is no owner, resize or raw-index operation to misuse, and the stored ranges cannot be forged (no public constructor, and struct update requires a `Copy` type). Writes through the pair land on the owner's own spine: when the owner is uniquely held there are no element copies and no allocation, as `heap_live_count` read inside `run` can observe; when another binding shares the owner, ordinary copy-on-write applies and the first write copies the spine once, preserving the other binding's snapshot. `DisjointPair` is a resource type (move-only, implicit drop), and that is load-bearing against whole-value substitution: a callback receives the pair only as an `inout` place, and no owned pair value can be extracted from that place — storing it in a field, global, tuple or `Option`, passing it by value (including through a generic identity function), returning it from a helper, self-replacing it, or assigning a bound alias back all fail because the place has the bound type `inout DisjointPair[T]`, not the owned type (`E0601`/`E1042`). A structural, copyable pair would let `run` assign a pair captured from another scope wholesale back into the pair place, silently swapping the owner list (length included) under the validated ranges; with a resource pair there is no foreign pair value in user code to assign, replace, or extract, nested scopes included, so the wrapped list and its ranges cannot be substituted. The `inout` pair place itself likewise cannot be stored as a borrow, returned, or captured into `spawn`, and there is no callable drop operation on it. A nested `with_disjoint_pair` inside `run` on another owner (or on an alias of the same owner) is an ordinary independent scope: the aliased case diverges by copy-on-write and cannot touch the outer pair's storage. `run` is pure — no `io`, `async` or `fails` — so nothing can suspend, fail, or reallocate the owner while the pair is live, and a panic inside `run` traps the process as usual. An effect-polymorphic callback trait is not expressible in the current compiler (an effect argument on a trait requires an effect-generic receiver type, and method-level effect parameters are unresolved), so effectful callbacks use `with_disjoint_mut` above; a concrete-`io` trait was rejected because it would force the `io` effect on purely computational callbacks. As before, elements must be copyable or shareable because `get` copies an element out.

### 14.6 Closures and `dyn fn`

| Spelling | Escapes? | May capture borrows? | Stored? |
| --- | --- | --- | --- |
| `fn(A) e -> B` as a parameter, and a closure passed to it | No | Yes | No |
| `dyn fn(A) e -> B` | Yes | No. Captures are moved or shared | Yes |

A short closure used as a complete right-hand side of `let`, `var`, or `return`, or as a call argument, has a body that is one line expression. A block closure is a compound. Neither form is an atom inside a larger expression.

`spawn`'s operand is a call or a short closure, not a `dyn fn`. The spawned function's captures are moved into the task and must satisfy section 16.2. A short closure passed to `spawn` follows the capture rules of a `dyn fn` even though the grammar does not write `dyn`: spawn stores the closure in the task, so the closure escapes the current stack. Capturing `ref` there is `E1042`.

### 14.7 `with`

`with expr as pattern` is the only way to hold a guard.

```sweat
module locked

fn with_lock(m: Mutex[Int]) -> Unit {
  with m.lock() as guard {
    (inout guard).set(1)
  }
}
```

`lock` returns a bound token the checker accepts only as the scrutinee of `with` (`E1046` otherwise). `with` calls `Enter.enter`, binds the guard, runs the block, and calls `Enter.exit` on every path out, including `fail`, `return`, `break`, panic, and cancellation. The guard's type is bound. It cannot leave the block. Exit unlocks. This draft has no poisoned state.

### 14.8 Cycles

Ordinary structural fields cannot form a cycle. A constructor does not hand out `ref self` during construction, mutation of a shared structural object copies, and a bound field is illegal. Writing a field after a share therefore writes the copy, not the object another name still holds.

A cycle is possible through interior mutability. `Mutex[T]` and `RwLock[T]` update their payload in place while other names share the surrounding object. After that alias exists, storing a second name for the same object into the mutex builds a cycle. The same is true of any type the library marks as interior-mutable. Those cycles leak. They are not use-after-free.

There is no cycle collector. `sweat test` reports leaked reference-counted objects at process exit. `std.mem.Weak[T]` is the back-edge that does not keep the object alive. `upgrade` returns `Option[T]`. `unsafe` can also stitch a cycle. The author then breaks it before the last owner drops, or the memory leaks. Leak is not undefined behavior.

### 14.9 `unsafe`

An `unsafe { ... }` block may appear in any function, safe or not. Inside the block the operations below are allowed, and the block discharges the `unsafe` effect: a safe function that uses an `unsafe` block stays safe to call. A library function with effect `io` can wrap `std.rt.syscall` this way. The `unsafe` effect on a function means the reverse: the function is unsafe to call, and its body may use these operations directly, without a block. A caller of an `unsafe` function, an `extern` function, or an `unsafe` intrinsic needs an `unsafe` block or the `unsafe` effect, otherwise `E0801`. The lint setting `unsafe = "forbid"` rejects both forms (`E1801`). An `unsafe` block or function may:

- dereference and forge `RawPtr`
- call `unsafe` functions
- implement `unsafe trait`s (the impl itself is written `unsafe impl`, and its body may use `unsafe`)
- call `std.rt.alias_mut`, which creates a second `inout` and is instant undefined behavior if used to build a data race or a use-after-free

`unsafe` does not turn off overflow checks or bounds checks. Those have their own intrinsics. A safe function may take a `RawPtr` and pass it along. It must not dereference it. Forging a pointer from a borrow (`std.rt.ptr_from_ref`) is `unsafe` because the pointer can outlive the borrow if the programmer lets it.

A `RawPtr` does not keep its owner alive. For example, binding the pointer returned by `str_ptr(make_string())` does not extend the temporary string's lifetime past the initializer. A fresh shared temporary passed to a view-returning call stays alive through the enclosing expression consuming that view (including views wrapped in `Option`, `Result`, tuples, or arrays consumed via `?`, `else`, `match`, or `if let`), whereas binding a `RawPtr` alone does not extend it past the statement. Bind the owner first and keep it alive and unchanged while using the pointer, or keep an owning `StringView`. Passing a resource by value transfers its drop obligation to the callee, even if the result contains a raw pointer.

## 15. Safety argument

Safe Sweat preserves three properties. The argument is the checklist a later proof, or a careful reviewer, has to discharge. It is not a machine-checked proof.

**No null dereference.** Safe expressions never produce a null reference. `Option` is a sum, and `match` on it is exhaustive. `?` on `Option` returns `none` rather than inventing a pointer. `RawPtr` is not a reference. Dereferencing it requires `unsafe`.

**No use-after-free.**

- Stack values die at scope end. Bound names that borrow them are rejected if they could flow out (`E1042`), so the borrow is gone before the drop.
- Structural memory is freed only at reference count zero. Perceus places the decrement at the last owner use. A live borrow of that object counts as a use of the owner: the owner is not decremented or moved across the borrow (`E1048`).
- Resources are affine, so a finalizer runs once.
- A cycle through interior mutability leaks. A saturated count leaks. A leak is not a use-after-free. Ordinary structural fields do not form cycles, so a count that should reach zero on those objects does reach zero.
- The `unsafe` block is the escape. The properties are claims about programs with no `unsafe` and no `--assume-requires` used to delete a check (section 17).

**No data race.** A race is two accesses of one address from two tasks, at least one a write, with no happens-before edge.

- `inout` and `ref` do not cross `spawn`. They are bound.
- Spawn and send walk the transferred graph (section 16.2). A node the parent still aliases must already be frozen. A unique node moves, and its non-atomic count stays with the child. The parent's send happens-before the child's first instruction.
- `share_send(x)` freezes a structural graph, switches those counts to atomic, and returns `Shared[T]`. `Shared[T]` exposes only `ref` methods. There is no `inout` through it.
- `Mutex[T]`, `RwLock[T]`, and `Atom[U]` are the shared mutable types. A mutex guard is bound and not `Send`, so the critical section stays on one task. `Atom` operations are sequentially consistent in this draft.
- Non-atomic reference counts are only touched by the owning task. The compiler does not silently upgrade a count at send time. The upgrade happens inside `share_send`, which also freezes the payload, so the count and the payload are not mutated together from two tasks.
- `Send` and `Sync` are auto traits. `Copy` scalars are `Send`. Structural types are `Send` when every field is. Resources are `Send` only when their definition says so (`File` is `Send`, a mutex guard is not). `Sync` is "safe to share as `Shared[T]` or behind `Mutex`". The compiler derives both. A user overrides them only with `unsafe impl`.

**What remains undefined behavior,** and only in `unsafe` or under an explicit trust flag: dereferencing a dangling or unaligned `RawPtr`, breaking a reference-count invariant, using `alias_mut` to create a race, and deleting bounds checks because of a `requires` that was assumed rather than checked.

## 16. Concurrency

The native Linux implementation uses stackful tasks on one cooperative scheduler thread. Each spawned task reserves 64 KiB of usable stack plus a guard (4 KiB on x86-64 and 64 KiB on AArch64). Touching the guard can terminate the process. Suspending a task saves its stack pointer and active scope. Runnable tasks enter a FIFO queue.

`async` stays in the signature even though the tasks are stackful. A later stackless implementation must accept the same source. A program with no `async` function in its reachable graph does not include the scheduler.

A function that is not `async` cannot call an `async` function. The [fibers package](packages/fibers/README.md) provides event-driven waits and `blocking` for work on an explicit `std.thread.TaskPool`. Its group deadlines and cancellation requests are cooperative. Synchronous I/O on the scheduler thread can block progress. The broader cancellation, transfer and `std.task` semantics below describe the language design; the current native implementation does not enforce all of them.

### 16.1 Structured tasks

```sweat
module sc

fn go(url: String) async io fails IoError -> Unit {
  scope {
    let t = spawn fetch(url)
    let body = t.join()?
    io.println(body)
  }
}
```

`fetch` in the example is an `async` function, as in section 4.7. `spawn e` requires `e` to be a call or a short closure whose callee is `async`. Any other operand is `E1202`. The spawn is legal only in a lexical `scope` block (`E1201`). The value of `spawn` is `Task[T, E]` when the callee `fails E`, and `Task[T]` when it does not. A bare `spawn` statement transfers that `Task` to the scope. The scope is then the owner. A `let` binding of a `Task` is must-use and must be `join`ed (`E0651` if it is discarded without `_`). Binding to `_` satisfies must-use and still leaves the scope as the owner of the running task. The task is not detached.

On a normal exit from the body, the scope waits for every child. It does not cancel them. If an unjoined child failed with a domain error, the scope fails with the first such error in spawn order. A child that was `join`ed has already delivered its error to `join`.

On a body `fail` or a panic:

1. Tasks not yet finished are cancelled.
2. The scope waits until each child has stopped.
3. Destructors run.
4. The body's `fail` or panic is the outcome. A child's domain error, and the cancellation itself, are not a second error.

Cancellation is delivered at the child's next suspend. The child runs destructors and exits. It does not produce a value, and it does not `fail`. User code cannot catch cancellation. `join` therefore has the child's `fails E` only. There is no `Cancelled` type. A scope that is itself cancelled stops at the scope boundary, and the original failure or panic continues.

`scope` as an expression has the type of its block. A function that contains a `scope` must list every domain failure the scope can produce.

Deadlock across channels is possible and is not a compile error. The non-goal is deadlock freedom. The guarantees are no leaked tasks, no data races, and cancellation that is structured.

#### 16.1.1 Scoped parallel calls on a thread pool

On native Linux x86-64 and AArch64, `all(pool) { ... }` runs two to 32 synchronous calls using a named `std.thread.TaskPool`. It requires `io`. The caller waits for every arm and receives a tuple in source order. For example, both calls below can read the same list without making a copy of its elements.

```sweat
module samples
use std.thread (TaskPool)

fn scale(ref data: List[Int], factor: Int) -> Int {
  data[0usize] * factor
}

fn main() io {
  let pool = TaskPool.new(2usize)
  let data: List[Int] = [3, 5, 8]
  let (small, large) = all(pool) {
    scale(ref data, 2),
    scale(ref data, 4),
  }
  assert small == 6 && large == 12
  pool.shutdown()
}
```

The header is contextual in a compound-expression position. `all(xs)` and the condition in `if all(xs) { ... }` remain ordinary calls. Each arm names a safe Sweat function or a method with a `ref self` receiver. Calls may perform `io` or `fail`. Bind computed inputs before the join. Supply arguments in parameter order, using owned bindings or shared parameters. By-value arguments can also be literals. Lend owners directly with `ref`; a local alias holding a reference is ineligible.

When a helper lends a shared parameter to a worker, the compiler traces that parameter through its callers, including recursive calls, generic instances and method receivers. A field or element of an owned local is eligible. A loan from a mutable global, a box, an `inout` parameter or an indirect call with an unknown origin is rejected. To take a snapshot, copy the value into a local before calling the helper. Other parameters used only by the parent are unaffected.

The parent prepares all inputs before publishing work. Shared borrows end when every call has finished. Workers may run in any order, and programs must allow serial execution: a worker already on the pool runs the calls locally, as does the caller for jobs that cannot enter a full or closing pool.

An arm ending in `?` applies ordinary propagation **after** all calls finish. If several such calls fail, the first in source order wins. Unused results are dropped normally. A call without `?` retains its full result type. A panic keeps the native process-wide panic behavior.

`E1203` rejects exclusive arguments, access to mutable globals from the worker call graph, indirect calls as arms, and transfers of raw pointers, handles, borrowed trait objects, closures or values with custom destruction. Inputs and results can contain scalar values, `String`, lists, arrays, tuples, user-defined structs and enums, and `std.core` data types whose contents meet the same rules. `ref std.thread.AtomicInt` is also permitted as a direct input. The compiler budgets 64 KiB per join for the job records, staged arguments, result slots, alignment and tuple on the caller's stack. Borrow large inputs with `ref`.

The worker check includes implicit calls, such as element comparisons, hashing and destruction. It conservatively includes custom allocator, deallocator and panic hooks. A handler capture by reference or an implicit receiver whose owner cannot be established is ineligible for forwarding. As in §15, a safe function that contains an `unsafe` block is responsible for that block's safety. In particular it must respect shared borrows, avoid races and keep borrowed addresses within the call.

### 16.2 Send

On `spawn` and on a send into another task, the compiler walks the transferred value. The walk is O(the size of that graph).

- A `Copy` leaf is bitwise.
- A resource moves. A second owner is `E1044`.
- A structural node the parent will not alias after the transfer moves with its non-atomic count.
- A structural node the parent still aliases must already be frozen by `share_send`. Otherwise the transfer is `E1204`. Frozen nodes use atomic counts and the type `Shared[T]`, whose methods take `ref self` only.
- An inner node counts. A `List[String]` whose strings the parent still holds is not made safe by uniqueness of the list spine. Those strings must already be frozen, or the transfer is rejected.
- `share_send` is what freezes a graph. It walks the graph, sets the atomic and frozen bits, and returns `Shared[T]`.

Last-use uniqueness of the root is not the whole check. `!Send` values include mutex guards, second-class functions that captured `ref`, `RawPtr` (so an address does not hop tasks in safe code), and any struct that contains one. Those are `E1204` as well.

### 16.3 Channels

`std.sync.channel` is generic and takes a capacity. Capacity 0 is rendezvous. There is no unbounded channel in this draft. A channel is a resource. `sender()` returns another `Sender` by explicit resource clone, an atomic increment of the sender count, not an implicit structural share. The last sender drop closes the channel. `recv` then `fail`s `Closed`. `send` on a closed channel `fail`s `Closed`. Both are `async`.

`select` waits until one arm can proceed, or takes `default` if present and no arm is ready. When several arms are ready, the runtime picks one uniformly at random. Source order is not the rule, because a permanently ready earlier arm would starve the rest. `select` suspends, so it is `async`.

`sweat test` does not draw that choice from the operating system. The seed for a test is the first 8 bytes of `SHA-256` of the test name, read as a little-endian `u64`. Each `select` in that test mixes in a counter, starting at 0 for the first `select`. A failing test repeats.

```sweat
module sel

fn wait(
  ch: Channel[Int],
  other: Channel[Int],
  x: Int,
) async fails Closed -> Unit {
  select {
    v = ch.recv() {
      take(v)
    }
    other.send(x) {
      sent()
    }
    default {
    }
  }
}
```

### 16.4 Blocking

`std.task.blocking` is the only legal call from `async` into blocking `io`. It is a suspend point. The closure runs on a pool that may block. The closure must not be `async` and must not capture bound values.

## 17. Contracts, examples, tests

Contract lines sit at the top of a function body, before any other statement.

```sweat
module num2

fn abs(x: Int) -> Int {
  requires x != Int.min
  ensures result >= 0
  example abs(0) == 0
  if x < 0 {
    -x
  } else {
    x
  }
}
```

`requires` may mention parameters. `ensures` may mention parameters, `result`, and `old(parameter)` for the value an owned or `inout` parameter had at entry. `old` of a local is `E1310`, because the local did not exist at entry. A failed `requires` or `ensures` panics. It is not a `fail`. A broken contract is a bug in the caller or the callee.

| Build | `requires` | `ensures` | `example` |
| --- | --- | --- | --- |
| debug, `sweat test` | checked | checked | examples compiled as tests; pure examples also const-evaluated |
| release | checked | not checked | not linked |
| release `--assume-requires` | assumed | not checked | not linked |

`--assume-requires` is off by default. It is unsound if a `requires` is false: the optimizer may delete a later bounds check on the strength of it. The flag is a trust boundary, spelled on the command line so it cannot hide in a source file. `ensures` is never trusted to delete a memory-safety check. The callee's body is what `ensures` describes, and using it to weaken a caller would be circular.

`example expr` const-evaluates `expr` when the function is pure and the expression only uses const inputs. The expression's type is `Bool`, and it must be true. A step-limit overrun is a compile error, not a skip. `example` with a block has type `Bool` as the block's value:

```sweat
module orig

fn origin() -> Point {
  example {
    let p = Point.new(3, 4)
    p.x == 3
  }
  Point.new(0, 0)
}
```

An example that needs `io` or `async` is rejected at compile time (`E1312`). Those belong in `test`.

`test "name"` is a function run by `sweat test`. Tests in a module see that module's private items. Files under `tests/` see only `pub` items of the package. `assert` fails the test. Tests may be `io` and `async`. The runner supplies a root `scope`. At the end of a test the runner reports reference-counted objects that are still alive (section 14.8).

## 18. FFI and the x86-64 ABI

### 18.1 Declarations

```sweat
module ffi

extern "C" {
  fn read(fd: I32, buf: RawPtr, count: USize) -> ISize
  struct Timespec {
    sec: Int
    nsec: Int
  }
}

export "add" fn add(a: Int, b: Int) -> Int {
  a + b
}
```

The string on `extern` is `"C"` in this draft. Any other string is `E1401`. Each member may carry doc comments and a visibility. A member without `pub` or `pub(pkg)` is private to its module, like any other item. `sweat doc` lists documented `extern` members in an "Extern" section. Extern functions are unsafe to call. Extern structs use C layout: fields in order, each aligned to its natural alignment, with trailing padding so the struct's alignment is the max field alignment. Sweat structs that are not `extern` also use this layout in this draft, so a reviewer can predict offsets. The optimizer must not reorder fields.

`export` with a string sets the C symbol. `export` without a string uses the function's name. The exported function's parameter and return types must be C-representable: integers, floats, `RawPtr`, `Unit`, or an `extern` struct passed by the System V rules. A Sweat `String` is not C-representable. `std.ffi.CString` is a resource that owns a NUL-terminated buffer.

### 18.2 Calling convention

Sweat functions use the System V AMD64 convention so a primitive `export "C"` needs no thunk.

- Integer and pointer arguments: RDI, RSI, RDX, RCX, R8, R9, then stack, right to left in the stack slot sense of System V.
- Floating arguments: XMM0–XMM7.
- Integer returns: RAX, and RDX when the System V classification says so. Larger returns use a hidden sret pointer.
- Aggregates of at most 16 bytes at a C boundary (`extern "C"` calls and `export` functions on non-Windows x86-64) follow the System V eightbyte classification: each eightbyte is INTEGER when any leaf is an integer, boolean, character or pointer type, and SSE when its leaves are all `F32`/`F64`; SSE eightbytes travel in successive XMM registers, INTEGER eightbytes in successive GPRs, and the whole aggregate moves to the stack when either class runs out of registers. A partial last eightbyte occupies only its own bytes. Aggregates above 16 bytes use stack arguments and a hidden sret pointer, as in C. Sweat-internal calls do not use this classification: aggregates of at most 16 bytes travel as a GPR pair (RAX/RDX when returning) on both sides, so internal code keeps one convention regardless of field types.
- Packed layouts classify like natural ones while every field stays naturally aligned. An aggregate with a field at an offset that is not a multiple of the field's natural alignment (for example a `@repr(C, packed)` `F64` field at offset 1) is in the MEMORY class at a C boundary: it is passed on the stack and returned through a hidden sret pointer, exactly as in C, at any size up to 16 bytes as well as above. Sweat-internal calls keep the unified convention for the same layouts, and `ref`/`inout` parameters pass by pointer on both paths. Aggregates aligned up to 16 bytes classify in registers like other aggregates; when one spills to the stack, its slot is aligned to the aggregate's alignment. The `c_call*` intrinsics require the C signature to match the call exactly and take and return scalars only: an aggregate argument is `E0601`, and aggregate-by-value C functions must be called through `extern "C"` declarations rather than `c_call*`.
- A `fails` function returns like a struct `{ tag: I32, pad, value }` under those rules. `tag` 0 is success, 1 is failure. The value occupies the success type or the error type, overlapping, sized to the larger. This is why a call's type is `Result`.
- Caller-saved and callee-saved registers match System V. The compiler honors the 128-byte red zone in leaf functions.
- The stack is 16-byte aligned at a call.

`_start` is synthesized. It zeroes EBP, calls `main`, and if `main` is `fails` it branches on the tag. Success executes `exit_group` with 0. Failure writes the display form to fd 2 and executes `exit_group` with 1. Panic executes `exit_group` with 101 after destructors run.

Syscall numbers for the first target: `write` is 1, `mmap` is 9, `munmap` is 11, `exit_group` is 231. Arguments are RAX = number, RDI, RSI, RDX, R10, R8, R9. This is the Linux convention, not the System V function convention (`R10` rather than `RCX`).

### 18.3 Mangling

Sweat symbols are `_SW` plus a length-prefixed UTF-8 module path and name, plus `_` and 8 hex digits of the definition's body hash, plus a monomorph suffix when the instance is generic. `std.io.println` might be `_SW3std2io7println_a1b2c3d4`. `export` symbols are unmangled.

### 18.4 Hot-reloadable modules (`--dylib`) and `std.hotreload`

`sweat build <file|pkg> --dylib -o libgame.so` writes a zero-libc, position-independent ELF `ET_DYN` image (x86-64 and AArch64 Linux) for hot code reload. It contains no `_start`, no `PT_INTERP`, no `DT_NEEDED` and no relocations; every `export` function is a `STT_FUNC` `GLOBAL` entry in `.dynsym` (SysV `DT_HASH`). The layout is RX `.text`, R `.rodata`/`.dynsym`/`.dynstr`/`.hash`, RW `.dynamic`/`.bss` and a non-executable `PT_GNU_STACK`; no segment is writable and executable. The file is written without execute permission. A module may use the heap, strings, lists and `std.io`. Module-level `var`/`static` data, `@section` placement and `extern` imports are rejected with `E1401`, because state must live in host memory. `--dylib` is a `sweat build` mode only; combining it with `--shared`, `--emit-obj`, `--link-c`, link inputs, `--freestanding` or a non-Linux target exits 2.

`std.hotreload` loads such modules into a running Sweat program without libc or `dlopen`:

- `HotModule.load(path)` reads the file (256 MiB cap) and validates the ELF64 header, program headers and dynamic section. It rejects `PT_INTERP`, `PT_TLS`, W+X segments, executable stacks, segments that share a page, `DT_NEEDED`, `DT_INIT*`, `DT_TEXTREL`, `DT_REL`, and out-of-bounds tables. It maps the image as one private anonymous RW region, copies the segments, and applies `RELATIVE`, `64`/`ABS64`, `GLOB_DAT` and `JUMP_SLOT` (defined symbols only) and `DT_RELR` relocations. Each relocation target must lie in a writable segment or `PT_GNU_RELRO`. It then changes the gaps to `PROT_NONE`, each segment to its `p_flags`, and RELRO to read-only. No page is ever writable and executable. Malformed input fails with `IoError` (`8` format, `95` unsupported, `22` invalid, `2` missing symbol) and never crashes the host. `HotModule.load_for(path, machine, false)` maps nothing executable and also accepts a foreign machine, which lets AArch64 relocations be checked on x86-64.
- `sym(name) -> RawPtr` returns a callable pointer for `std.rt.c_call*`. `addr`, `has`, `symbol_count`, `symbol_name`, `segment_*`, `layout_hash()` (calls the exported `sweat_hot_layout`) and `unload()` (idempotent; also run by `Drop`) complete the API.
- `Reloader.open(path, @layout_hash(State))` loads a module and watches its directory with `inotify`, falling back to `stat` (inode, size, mtime). Call `poll()` once per frame. It returns `true` after swapping in a rebuilt module, so re-resolve symbols after that. A module whose `sweat_hot_layout()` differs from the host's hash fails with code `71` and the previous module stays active. Any other load failure also keeps the previous module.

State contract: the host owns all persistent state and passes it to the module, for example `export "C" fn update(inout s: State, dt: F64)`. Plain-data `@repr(C)` state survives a reload. A module's heap allocations are not reclaimed when it is unloaded, so they must not outlive a call. A module panic exits the whole process with 101. Load only trusted, locally built files, because module code runs with the host's privileges. On AArch64 the loader relies on the kernel's instruction-cache maintenance when anonymous pages first become executable. See `examples/hot-reload`.

## 19. Tooling

### 19.1 Diagnostics

Human text is the default on a terminal. `--json`, or `SWEAT_DIAG=json`, or any non-terminal stdout, selects JSON Lines as specified in `docs/diagnostics.md`. Exit status is 0 for no error, 1 for a diagnostic error, 2 for an internal compiler failure.

`notes` and `fixes` are always present. An empty list is `[]`.

A fix with `is_machine_applicable: true` is the unique local edit that typechecks, preserves the effects of every unchanged subexpression, and does not delete a `fail` or a panic check. Agents may apply those without asking. A diagnostic with two legal repairs marks both false. Inserting `?` is false when an explicit `match` also typechecks.

### 19.2 Language server and MCP

`sweat lsp` speaks LSP over stdio: hover (type, effects, both hashes, doc comment), definition, references, rename, completion constrained by the expected type, code actions for fixes, and semantic tokens. Inlay hints for inferred locals are off unless the client asks. The server formats only into canonical form.

`sweat mcp` speaks MCP. The tools are:

| Tool | Arguments | Result |
| --- | --- | --- |
| `sweat/diagnostics` | path or package | the JSON diagnostics for the current sources |
| `sweat/definition` | file, byte offset | span, body hash, signature, effects |
| `sweat/hover` | file, byte offset | the same facts, plus the doc comment |
| `sweat/callers` | hash or file+span | list of call spans |
| `sweat/callees` | hash or file+span | list of callees |
| `sweat/failure_points` | hash | spans where this function `fail`s or `?`s, and the error type at each |
| `sweat/effect_set` | hash | the canonical effect list |
| `sweat/impls` | trait path | impls, with body hashes |
| `sweat/hash` | file+span of an item | interface hash and body hash |
| `sweat/copies` | path or package | spans where a structural share or a possible copy-on-write happens, each marked `share` or `cow` |
| `sweat/apply_fix` | diagnostic index, fix index | applies it only when `is_machine_applicable` is true, unless the client passes `force: true` |
| `sweat/format` | path | canonical source |
| `sweat/outline` | path | items with spans and both hashes |

Queries take hashes so a rename does not invalidate an agent's notes. The hash in `use "<hash>"` and in these arguments is the body hash unless the tool says otherwise. The standalone `sweat-mcp` server additionally offers `sweat_bit_audit` (one-call layouts, ELF pages/security, optimizer-proof counts, stack depth, and bloat for a package) and the `sweat://architecture/bits` resource (the bit-level architecture guide, also at `https://sweat.sh/agent/architecture.md`); see `docs/agent/mcp.json` for the server's full tool and resource list.

### 19.3 Content hashes

Source text in git remains the human artifact. Hashes are derived from canonical form after resolution. The digest is SHA-256. The published form is 64 lowercase hex digits. Doc comments are not part of either hash. Ordinary comments are not either.

Two hashes are published for each definition.

- The **interface hash** covers what a caller depends on: the signature, the effect list, the `where` clause, `requires`, `ensures`, and, for a type, every field and variant including private ones (layout is part of the interface). It does not cover the function body or `example` blocks. A debug rebuild uses this hash. A body-only edit does not rebuild callers.
- The **body hash** covers the interface image plus the body. Opt-pipeline inlining records body-hash dependencies, so an inlined edit rebuilds the caller. `use "<hash>"` pins the body hash. `sweat/hash` returns both.

The image being hashed is an S-expression in canonical spacing (one space between atoms, no trailing space):

- Locals and parameters are de Bruijn indices: `(local 0)`, where 0 is the innermost binder.
- A reference to another top-level definition is `(def HASH)` of that definition's body hash, not its name. The interface image uses the callee's interface hash in that position.
- A mutually recursive group is hashed as a group. Each body refers to siblings as `(scc N)` with `N` the index in a list sorted by source order. The group's hash is `SHA-256("sweat-scc-v1" ++ encoding)`. Each member's published body hash is `SHA-256("sweat-def-v1" ++ group-hash ++ index)`. Interface hashes of the group use the same shape over signatures only. Renaming any of them does not change the hashes.

```sweat
module pin

use "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" as stable
```

A missing hash is `E1502`. The example hash above is the SHA-256 of the empty byte string. It is syntax, not a real definition in this repository.

The hash version is part of the tag. Changing the encoding bumps `v1` to `v2` and is a break for lockfiles.

### 19.4 Commands

| Command | Behavior |
| --- | --- |
| `sweat build` | debug pipeline, current package |
| `sweat build --release` | optimizing pipeline |
| `sweat build --release --assume-requires` | release, trusting `requires` (section 17) |
| `sweat build --dylib` | zero-libc hot-reloadable `ET_DYN` module (section 18.4) |
| `sweat run` | build the binary and execute it |
| `sweat test` | build tests and examples and run them |
| `sweat fmt` | rewrite sources in canonical form |
| `sweat fmt --check` | exit 1 when a file is not canonical |
| `sweat lsp` / `sweat mcp` | section 19.2 |
| `sweat query <tool>` | one MCP-equivalent query on stdout as JSON |

`sweat fmt --check` exits 1 with a machine-applicable full-file fix. The cache directory is `.sweat/`.

### 19.5 Notes for an agent emitting Sweat

- Specify the parameter types of ordinary `fn` items and the result type when it differs from `Unit`. Omit local types when the right-hand side determines them. A one-line short function (parenthesized or single unparenthesized parameter) may omit parameter and return types; they mean `Int`. Use `name := expr` for a mutable local binding.
- Put effects between `)` and `->`, in canonical order. Put `where` after the return type.
- Put `{` at the end of the header. Put `}` on its own line, except `} else {` and `} else if`. Indent two spaces. Prefer newlines to `;`; `;` separates statements on one line, struct fields, and trait method signatures, and appears in `[T; N]`. A short function body stays on one physical line.
- Do not write `pass` or `move`. An empty block is `{}`.
- Mark a free `inout` argument as `inc(inout n)`. Mark an `inout` receiver as `(inout p).method(...)`. Call a `ref` method as `p.method(...)`.
- Write variant patterns with a leading dot: `.some(v)`, `.none`. Write constructors outside `match` as `Option.some(x)` and `Option.none`.
- A call that `fails` has type `Result`. Propagate with `?`. Do not assume the call's type is the success type.
- Prefer `fail` and `?` over a hand-rolled `Result` return when the function is the thing that fails. Do not invent a `Cancelled` error.
- Do not return a `ref` or a guard. Return an owned value, or take a non-escaping closure.
- Put `spawn` inside `scope`. A bare `spawn` is enough when the scope should own the task. Give channels a capacity. Do not write `List.of`. Use `List.empty()` and `(inout xs).push(v)`.
- A short closure is a whole argument or a whole right-hand side: `xs.map(fn(x) x + n)`. It is not an atom. A long closure uses the block form, still as an argument, not an `if` inside the parentheses.

## 20. Compiler

### 20.1 Pipelines

```text
source
  lex -> parse -> resolve -> typecheck
  -> effects, exhaustiveness
  -> borrow and Send check
  -> NIR
  -> Perceus insertion and reuse
  -> debug lower   OR   optimizing pipeline
  -> register allocation
  -> x86-64 encode
  -> ELF object
  -> link
```

Stage 0 stops at a whole-program ELF and does not run Perceus. Its heap is the explicit buffer in section 21, not structural reference counting.

**Debug path.** No inlining across functions, no loop optimization, linear-scan allocation, checks all present. A change to function `f` recompiles `f` and relinks. Dependents recompile only when `f`'s interface hash changes. A body-only edit does not rebuild callers.

**Optimizing path.** Constant propagation, dead code elimination, inlining of functions whose NIR is under about 40 instructions and of functions marked `std.hint.inline`, Perceus elision of proven-redundant counts, scalar replacement, bounds-check and overflow-check elimination under the rules in sections 10 and 17, and graph-coloring allocation. Inlining records the callee body hash as a dependency. The optimizer must not change resource drop points except by inlining them into the same path.

Both paths are deterministic. No timestamps in the ELF, no address randomization at compile time, stable label order, stable hash iteration.

Stage 2 is accepted when the binary produced by compiling the compiler with itself matches a second compilation of those same sources byte for byte.

### 20.2 NIR

NIR is a typed SSA graph per function.

- Blocks end in `jump`, `branch`, `switch`, `return`, or `panic`.
- Scalar operations are two's-complement and IEEE, with explicit `add.trap`, `add.wrap`, and `add.unchecked`.
- Memory operations are `load`, `store`, `alloca`, `rc.inc`, `rc.dec`, `rc.reuse`, and `call`.
- A `call` records the callee's effects so a suspend point is visible.
- After the borrow check, bound values are ordinary pointers with a non-null fact the optimizer may use inside the function. They do not appear in object fields.

An `async` call is a suspend. The lowering saves the task's registers and stack pointer and swaps to a worker stack. Live values stay on the task's fixed stack. They are not copied into a heap state machine. A later stackless lowering may do that instead, without a source change, because `async` is already part of the type.

### 20.3 Objects and the linker

The compiler writes ELF64 relocatable objects, one section per function plus rodata and a `.sweat_line` section. Relocations used on x86-64 are `R_X86_64_64` and `R_X86_64_PC32`. The linker resolves symbols, applies those relocations, drops unreferenced sections, and writes the executable. It does not invoke `ld`.

`.sweat_line` maps an instruction address to a file, a line, and a body hash. It is a sequence of records `(addr u64, file u32, line u32, hash 32 bytes)` sorted by address, file strings in a trailing table. DWARF comes after the self-host, when a debugger requires it. This table is enough for panic traces and for the language server.

The Stage 0 compatibility tests use a static PIE executable (section 21).

### 20.4 Stages

**Stage 0.** A pinned self-hosted Sweat compiler built from the source revision recorded in `bootstrap/README.md`. The build verifies the seed archive and executable before use. A developer can supply a trusted compiler explicitly. The `--stage0` compatibility flag separately selects the historical subset in section 21.

**Stage 1.** The current Sweat compiler sources compiled by the seed.

**Stage 2.** The compiler sources compiled by Stage 1. Stage 2 is accepted when that binary, compiling those same sources, matches a second compilation byte for byte.

The seed, Stage 1 and Stage 2 each compile the same Sweat source tree in sequence. No other compiler is in the loop. Layout is deterministic, with no timestamps, so the last two binaries can be compared byte for byte.

## 21. Stage 0 subset

In this section, Stage 0 refers to the historical subset selected by `--stage0`. It is a subset of the semantics, not a dialect. A program it accepts means the same thing under Stage 1.

A compiler needs more than integer structs and static strings. Stage 0 therefore compiles raw loads and stores, an allocator built on `mmap` and `munmap`, and a resource byte buffer. It still has no structural reference counting, no generics, and no tasks.

**Accepted and compiled.**

- Modules, `use` of paths in the same package, `pub`, `pub(pkg)`. No content-hash imports (`E1601`).
- Functions with full signatures. Effects `io` and `unsafe` are checked. `async`, `fails`, and effect variables are `E1601`.
- Types: `Bool`, `Int` (and the spelling `I64`), `I32`, `U8`, `U32`, `U64`, `USize`, `ISize`, `RawPtr`, `Unit`, `Never`, structs, enums, tuples, fixed arrays of those, and `resource` structs and enums of those. No generics, no traits, no impls, no closures, no `dyn`.
- `let`, `var`, assignment, `if`, `if let`, `while`, `loop`, `break`, `continue`, `return`, `match` on `Bool` and enums.
- `for i in a .. b` and `a ..= b` on integers only.
- `ref` and `inout` with the intraprocedural checker. No closures, so no escaping-closure cases.
- `extern "C"` of the integer and pointer types. Stage 0 links nothing, so a call to an `extern "C"` function resolves to an `export` function with the same C symbol in the package being compiled. A call with no such `export` is `E1401`. `extern` structs need no symbol and always work.
- Intrinsics:
  - `std.io.println` of a string literal, effect `io`. It writes the bytes and a newline, retries a short write, and panics if the kernel returns an error.
  - `std.rt.syscall` with a syscall number and up to six integer arguments, effect `unsafe io`. The number is the **target kernel's native syscall number**, passed through unchanged in literal, constant, computed and variable form on every backend; portable code selects numbers with `@cfg(target_arch = ...)` (for example `sweatc.host` `SYS_*`, which the compiler itself uses). The one exception is code inside the builtin `std.*` modules, whose sources hardcode x86-64 Linux numbers: when the target is AArch64 Linux the backend translates those numbers at compile time (every builtin `std.*` callsite uses a literal or named constant). Bare x86-64 numbers in user code are therefore x86-64 programs on every target, never silently renumbered.
  - `std.rt.load_u8`, `std.rt.load_u64`, `std.rt.store_u8`, `std.rt.store_u64`. The address is `RawPtr` plus a byte offset. Effect `unsafe`. Misalignment is undefined behavior.
  - `std.rt.buf_alloc(cap: USize) unsafe io -> Buf` and `std.rt.buf_free(buf: Buf) unsafe io -> Unit`. Allocation is `mmap` (syscall 9) of an anonymous private mapping. Free is `munmap` (syscall 11).
  - `std.rt.str_ptr(s: String) -> RawPtr` and `std.rt.str_len(s: String) -> USize` read the pointer and byte length of a static string literal. With no methods in Stage 0, they are the only way to inspect a string.
- The resource buffer, as a real type the subset can express. Its fields are `pub`, because Stage 0 has no methods and callers in other modules must pass `buf.ptr` to the load and store intrinsics:

```sweat
module stage0buf

pub resource struct Buf {
  pub ptr: RawPtr
  pub len: USize
  pub cap: USize
}
```

- String literals as static data: pointer and length in rodata, no heap, no concatenation, no `String` built at runtime (`E1601` on those operations).
- Constants of integer and `Bool` type.
- Multi-file packages under the module rules, linked as one image.

Stage 0 does not run resource finalizers. `Buf` is freed only by `buf_free`. Forgetting the call leaks. That leak is not undefined behavior. Automatic `Drop` arrives with structural memory, after Stage 0.

**Parsed, then rejected with `E1601`.** Generics, traits, impls, closures, `async`, `spawn`, `scope`, `select`, `with`, `fails`, `fail`, `?`, contracts, `test`, `example`, `dyn`, `as` casts, content-hash imports, and structural heap types (`String` operations, `List`).

**Codegen.** One static PIE `ET_DYN` ELF64, little-endian, `EM_X86_64`, no `PT_INTERP`, no dynamic segment. Entry `_start` as in section 18.2. For section 4.1 the generated program issues `write` (syscall 1) on fd 1 with the 14 bytes of `Hello, world!\n` and then `exit_group` (syscall 231) with 0. The image contains no libc and no `RPATH`. The compiler writes it with a deterministic layout: ELF header, one `PT_LOAD` for RX text, one `PT_LOAD` for RW data if needed, rodata inside the RX segment when it is read-only. Stage 0 writes section headers, with no `.comment` and no timestamp, so two compiles of the same source match byte for byte. An image under 1024 bytes is a design target for this program, not a separate semantic rule.

Hello world is the acceptance test of Stage 0. Negative tests that must also pass: a generic function is `E1601`, an `async` effect is `E1601`, and `let r = ref n` followed by `inc(inout n)` while `r` is still in scope is `E1048`.

## 22. Roadmap

Milestones are ordered by dependency. They are not a schedule.

| Milestone | Result |
| --- | --- |
| M0 | This spec. No compiler in the repository |
| M1 | Stage 0 compiles section 4.1 to a static ELF that prints `Hello, world!` and exits 0. `E1601` on a generic |
| M2 | Stage 0 subset in section 21, including the buffer, loads and stores, multi-file packages, enums, `match`, `ref` / `inout`, and a deterministic ELF |
| M3 | Stage 1 front end, written in that subset: lex, parse, types, effects, exhaustiveness, JSON diagnostics |
| M4 | Structural memory, Perceus, reuse, `String` and `List` as real heap types, `fails` / `?` / `Option` / `Result` |
| M5 | Generics, traits, monomorphization, lang items |
| M6 | The self-host fixpoint in section 20.4. Stage 0's C sources are deleted |
| M7 | Optimizing pipeline, per-function cache, interface and body hashes, `.sweat_line` |
| M8 | Stackful tasks, `scope`, channels, the send walk, `select` |
| M9 | `sweat fmt`, LSP, MCP, queries |
| M10 | Contracts, examples, `sweat test`, leak reports |
| M11 | AArch64 Linux using the same NIR. DWARF if a debugger needs it |

M6 is the point of the bootstrap. Features after M6 are written in Sweat.

## 23. Lang items and the standard library

Lang items live at fixed paths. The compiler refuses to compile a user file that defines the same path.

| Path | Role |
| --- | --- |
| `std.prelude.Option` | `?` on absence, exhaustiveness |
| `std.prelude.Result` | ABI and call type of `fails`, `?` on errors |
| `std.prelude.From` | conversion used by `?` and `fail` |
| `std.prelude.Into` | the blanket dual of `From` |
| `std.prelude.Try` | optional `?` for user error types, `fails` channel only |
| `std.ops.Add` `Sub` `Mul` `Div` `Rem` `BitAnd` `BitOr` `BitXor` `Shl` `Shr` `Eq` `Ord` `Neg` `Not` | operators |
| `std.iter.Iterator` `IntoIter` | `for` |
| `std.ops.Range` | `..` and `..=` |
| `std.mem.Drop` | resource finalizers |
| `std.mem.Copy` | auto trait. A handwritten impl is `E0642`. The class is computed |
| `std.task.Send` `Sync` | auto traits. Overrides are `unsafe impl` only |
| `std.task.Task` | spawn and join |
| `std.mem.Enter` | `with` |
| `std.mem.Shared` `Weak` | frozen cross-task share, and back-edges |
| `std.io.println` | Stage 0 intrinsic and, later, a real function |
| `std.rt.syscall` `load_u8` `load_u64` `store_u8` `store_u64` `buf_alloc` `buf_free` | Stage 0 memory intrinsics |
| `std.rt.unchecked_add` `ptr_from_ref` `alias_mut` | unsafe intrinsics |
| `std.rt.panic` | `fn(String) -> Never`. Safe to call |

There is no `Cancelled` lang item. Cancellation is not a value.

Prelude names, available without `use`: `Option`, `Result`, `From`, `Into`, `Int`, `Bool`, `Unit`, `Never`, `Char`, `String`, `Bytes`, `RawPtr`, the sized integer names, the float names, `List`, `IoError`. `assert` is a statement in the grammar. `std.rt.panic` is a lang item of type `fn(String) -> Never`. Safe code may call it. `List` is prelude because the examples would be noisy without it. It is still a library type, not syntax. `List.empty` is `fn empty[T]() -> List[T]`. `push` takes `inout self`, so the call is `(inout xs).push(v)`.

The rest of `std` is ordinary code once M4–M8 exist: `std.io`, `std.fs`, `std.sync` (`channel`, `Mutex`, `RwLock`, `Atom`), `std.task`, `std.collections`, `std.env`, `std.ffi`, `std.fmt`, `std.time`. None of those modules add keywords.

`+` on `Int` is the intrinsic, not an open impl a user can replace. User types get `+` by implementing `Add`. The prelude impls for integers are lang items and lose under the coherence rule if a user package tries to repeat them (`E0642`).

## 24. Decisions

These are closed. The draft is written as if each answer is the language.

1. **Name.** Sweat. Extension `.swt`, mangling prefix `_SW`, command `sweat`, cache `.sweat/`, manifest `sweat.json`, lock `sweat.lock`.
2. **Blocks.** Braces. The lexer inserts statement terminators. Indentation is not significant. Canonical layout is section 7.
3. **Effects.** Between `)` and `->`. `where` is after the return type.
4. **Sharing.** Structural values share on a second use and copy on write. Resources move. `Copy` is bitwise. There is no `move` keyword. `sweat query copies` lists the shares and the possible copies.
5. **Borrows.** Bound types cannot be returned or stored. The workaround is an owned value, a callback, or an assignment into a place.
6. **Cycles.** No cycle collector. Ordinary structural fields cannot form a cycle. Interior mutability can, and those cycles leak. `sweat test` reports them. `Weak` is the intentional back-edge.
7. **Tasks.** Stackful, fixed virtual stacks of about 256 KiB, pages committed on touch, M:N, no stack copying. `async` stays in the signature so a stackless implementation would not change source.
8. **Cancellation.** Folded into `async`. At a suspend, a cancelled task runs destructors and exits. It is not a `fails` value. `fails` is domain errors only.
9. **Panic.** The process exits 101 after destructors. User code cannot catch it. Mutexes are not poisoned. `with` unlocks on the way out.
10. **Overflow.** `+` traps in debug and in release. Wrapping is `wrapping_*`. Unchecked arithmetic is an unsafe intrinsic.
11. **`Int`.** Signed 64-bit, the same type as `I64`. The formatter does not rewrite the spelling. The `numeric` package provides `BigInt`.
12. **Identifiers.** ASCII. Unicode is legal in strings and comments.
13. **Contracts.** `requires` is checked in release. `--assume-requires` is an explicit unsound flag and defaults to off. `ensures` never deletes a memory-safety check.
14. **`select`.** Uniform among the ready arms. `sweat test` seeds the choice from the test name so a failure repeats. Source order is not the rule.
15. **Visibility.** `pub` and `pub(pkg)`, plus module-private as the default.
16. **License & Trademarks.** MIT (SPDX `MIT`). The text is `LICENSE`; trademark terms are in `TRADEMARK.md`. Copyright (c) 2026 Tase Technologies.
17. **Debug info.** `.sweat_line` first. DWARF after the self-host.

## 25. Language Extensions, Effects, Backends, Cryptography, & CAS Toolchain

Sweat preserves every foundational invariant of Sections 1–24 (zero-libc static PIE+NX binaries, deterministic RC/CoW with zero heap leaks, checked arithmetic, explicit effects, and byte-for-byte `stage2 == stage3` self-hosting) while extending the language, standard library, native targets, and developer toolchain.

### 25.1 Ergonomic Syntax, Core Ownership Features, Type System, & Executable Contracts

- **Optional `module` header & optional `-> Unit` return annotation:** single-file programs may omit `module name`, and `Unit`-returning functions may omit `-> Unit`.
- **Short one-line functions, `:=` bindings, semicolon separators, integer-count `for`, and `index` methods:** a top-level short function is `name(x, y: T) [-> R] = body` or `name x: T [-> R] = body`, fits on one physical line, defaults omitted parameter and return types to `Int`, and has no type parameters, effects, `where` clause, or `self` receiver. `name := expr` is a mutable local binding with an inferred type and no type annotation. A binding or assignment with an expression right-hand side can be followed directly by another statement on the same line only when the next token cannot continue the right-hand side; otherwise use `;` (or a newline in a normal block; in a short function body only `;`, since a newline ends the body). A braced compound ends at `}` and can be followed by another statement on the same line. `for i in n` over an integer evaluates `n` once and iterates the integers from 0 up to `n` (exclusive) with the same integer type; negative signed counts run zero times, an explicit `inout` integer operand is rejected (`E0601`), and a range such as `0..n` is a range loop, not an integer count loop. A user-defined `fn index(ref self, key: T) -> R` method (with a by-value or `ref` key) lowers `value[key]` on a struct, enum, or `Box` of one to a method call and yields a temporary value that cannot be borrowed or assigned through.
- **Shorthand `error` declarations:** `error EmptyInput` declares a unit error struct (or `error ParseErr { line: Int }` for structured errors).
- **Inline struct methods & default struct field values:** `fn` items may appear directly inside `struct` bodies and are lowered to a companion `impl` (zero-argument methods may omit `()` and implicitly bind `ref self`). Struct fields may declare default values (`struct ServerCfg { host: String = "127.0.0.1", port: Int = 8080 }`), supporting empty, partial, and generic construction with full deterministic RC cleanup.
- **String interpolation, raw strings, & dedented multiline strings:** `"{expr}"` formats `String`, `Bytes` (lowercase hex), integers, floats, `Bool`, `Char`, and any type implementing `debug(ref self) -> String` (desugared into a balanced `O(log N)` concat tree). Raw strings (`r"..."`, `r#"..."#`, `r##"..."##`) suppress escape processing, and triple-quoted multiline strings (`"""..."""`, `r"""..."""`, `r#"""..."""#`) strip common leading indentation at lex time.
- **Shortening a collection.** A mutable `List[T]` or `Bytes` accepts `truncate(limit: USize) -> Unit`. The receiver and bound are each evaluated once, in that order. The retained prefix has length `min(previous_length, limit)`. Removed elements drop from last to first. Other copies keep their original length and contents.
- **Checked slice syntax:** `xs[lo..hi]`, `xs[..hi]`, `xs[lo..]`, `xs[..]`, `xs[lo..=hi]`, and `xs[..=hi]` produce checked owned slices on `List[T]`, `String` (enforcing UTF-8 character boundaries), and `Bytes` with runtime bounds/boundary traps (`rc=101`) and zero heap leaks (uniformly implemented across x86-64, AArch64, and Wasm32).
- **`else` unwrap operator:** `expr else fallback` unwraps `Option[T]` or `Result[T, E]` without ceremony; `expr else { return }` supports diverging control flow.
- **Direct generic constructors & auto-borrow:** `Channel[String](4)`, `List[Int]()`, `Box[Int](42)`, and `Weak[Int]()` construct directly, and `ref`/`inout` method receivers auto-borrow at call sites.
- **Generic trait bounds, `where` clauses, default trait methods, & conditional generic impls:** inline bounds (`[T: Ord]`, `[T: Eq + Debug]`) and inline/multiline `where` clauses (`where T: Eq + Hash, U: Debug`) are statically enforced at instantiation and call sites (`E0610`), enabling bounded operators (`<`/`<=`/`>`/`>=`/`==`/`!=`, including `String` `Ord`) and trait methods inside generic bodies. Traits may provide default method implementations inherited by concrete, generic, and `dyn Trait` impls unless overridden; conditional impls (`impl[T: Debug] Debug for Wrapper[T]` and `impl[T] Debug for Boxed[T] where T: Debug`) enforce bounds recursively.
- **Custom destructors (`Drop`) & RAII `with` blocks:** user types may implement `Drop` (`fn drop(inout self)`) and optional `Enter` (`fn enter(inout self) -> H`). `Drop` types are tracked as `CLASS_RESOURCE` (propagating through structs, enums, tuples, arrays, and `List[T]` to prevent accidental duplication with `E1044`) and drop deterministically with dynamic drop-flags on scope exit, overwrite, early `return`/`?`/`fail`, and `with expr as pat { ... }` exits (including wildcards `as _`).
- **Heap indirection (`Box[T]` & `Weak[T]`):** built-in split strong/weak RC heap pointers (`Box.new`/`get`/`set`/`downgrade`/`strong_count`/`weak_count`, `Weak.empty`/`upgrade`/`strong_count`/`weak_count`) with automatic field/method deref enabling recursive structs/enums and leak-free cyclic graphs (`heap_live_count() == 0`).
- **Operator overloading & custom `Iterator`:** user types implementing `Add`, `Sub`, `Mul`, `Div`, `Rem`, `Neg`, `Eq`, or `Ord` overload `+`, `-`, `*`, `/`, `%`, unary `-`, `==`/`!=`, `<`/`<=`/`>`/`>=`, and compound `+=`/`-=`/`*=`/`/=`/`%=`; user types implementing `Iterator` (`fn next(inout self) -> Option[T]`) iterate directly via `for x in iter` and `for x in inout iter`.
- **Compile-time `@derive(Eq, Hash, Json, Debug)` on `struct`s and `enum`s:** generates structural `.eq()`, `.hash()`, RFC 8259 `.to_json()` (including `List[T]` JSON arrays for `T != U8`, preserving `List[U8]`/`Bytes` hex strings, and nested `Option`/`Box`/tuples/arrays), and `.debug()` on concrete, generic, nested, and recursive (`Box`) structs and enums. Unseeded `sum` and `product` reductions infer concrete integer or floating-point accumulator types (`Int`, `U64`, `U32`, `USize`, `F64`, `F32`, etc.) from their body; `if let` and `while let` accept tuple destructuring shorthand `(k, v)` for `Option`/`Result` payloads.
- **Executable contracts (`requires`, `ensures`, `example`):** `requires <cond>` and `ensures <cond>` (with `result` and `old(expr)` snapshots) compile to runtime checks with exact-line panic backtraces (or Wasm32 `unreachable` traps); `example` blocks are automatically discovered and executed by `sweat test`.

```sweat2
use std.pqc (sha512)

error EmptyInput

@derive(Eq, Hash, Json, Debug)
struct Job {
  name: String = "default"
  payload: String = ""

  fn label -> String { self.name }

  fn digest fails EmptyInput -> String {
    requires !self.name.is_empty
    if self.payload.is_empty { fail EmptyInput }
    let tag = self.name[..4]
    "{tag}:{sha512(self.payload)}"
  }
}

fn worker(ch: Channel[String], job: Job) async {
  let line = job.digest() else "{job.name}:empty"
  ch.send(line)
}

fn main() async io {
  let job = Job(name: "config", payload: r"sweat\raw")
  print("job={job.label()} json={job.to_json()}")

  let ch = Channel[String](4)
  scope {
    spawn worker(ch, job)
    if let result = ch.recv() {
      print(result)
    }
  }
}
```

### 25.2 Algebraic Effects, Effect Polymorphism, Multi-Shot Continuations, & Metaprogramming

- **User-defined algebraic effects & handlers:** `effect State { fn get() -> Int ... }` and generic `effect Ask[T] { fn ask() -> T }` declare algebraic effects checked statically alongside `io`/`async`/`unsafe`/`fails E` (`E0801` on unhandled `perform`, unhandled effectful calls, or coercing effectful functions/closures into pure function types). `handle { body } with Effect [shallow | multishot] { [return(x) { ... }] fn op(args..., resume) { ... } }` executes over a demand-emitted zero-libc runtime (0 bytes when unused). When all operation clauses are statically tail-resumptive (`HAND_TAIL_ONLY`: every clause finishes by returning `resume(expr)` and never aborts or captures the continuation), x86-64 runs the body directly on the caller's stack with a 32-byte stack `EffFrame` and direct-call dispatch — zero `mmap`/`mprotect`/`munmap`, zero context switches — and `@realtime` permits `HAND_TAIL_ONLY` `handle`/`perform` when all operation clauses pass `@realtime`. Non-tail, aborting, and `shallow` (single-operation) handlers use deep/shallow fiber dispatch with deterministic RC/`Drop` cleanup and lock-free per-TID `.bss` TLS when combined with OS threads; optional `return(x) { ... }` clauses transform normal completion values before returning from `handle`.
- **Linear types (`linear struct` / `linear enum`) & transactional `errdefer`:** Contextual `linear` declares a must-consume value (`TF_LINEAR`) that cannot be silently dropped at scope exit, on branch mismatches, on `while`/`loop`/`for` `break`/`continue` exits, or via `let _ =` (`E1051`), and forbids `impl Drop` (`E1052`). String interpolation `"{x}"` borrows `linear` values (`is_borrow_ctx = true`) rather than consuming or double-dropping them, so a formatted `linear struct` (such as `SecretBytes`) still requires explicit `.wipe()`/consumption. Contextual `errdefer stmt` (or `errdefer { ... }`) runs LIFO only when leaving the enclosing scope via `fail` or `?` propagation (never on normal `return` or fallthrough, and forbidden to `fail` itself with `E0652`), satisfying linear consumption along error paths.
- **Structural multi-error sets (`fails { E1, E2 }`), target-typed `fail .Variant`, & `try { ... } catch { ... }`:** `fails { E1, E2, ... }` canonicalizes into a sorted, deduplicated, flattened structural error enum (`{A, B} == {B, A}`, `{E} == E`) with automatic `?`/`fail` subset lifting without `From` boilerplate. Shorthand `.Variant` and `.Variant(args...)` infer the target enum type from expected type context, including `fail .Variant` when `.Variant` uniquely matches an enum in the enclosing function's `fails` error set (`E0601` if ambiguous, `E0401` if absent). Contextual `try { ... } catch { ... }` locally intercepts errors from `fail`/`?` with exhaustive pattern matching (`E0901`).
- **Refinement types (`type Name = Base where pred`):** `type Percent = U64 where self <= 100` (with optional `pub`, generic parameters, and `@derive(...)`) declares a nominal single-field wrapper struct `Name` with `Name.check(v: Base) -> Option[Name]`, `Name.new(v: Base) -> Name` carrying `requires <pred>` (statically proved by `--verify-traps`/`--verify-contracts` and trapped at runtime on violation), and `Name.value(self) -> Base`.
- **Declarative `provide { L1, L2, ... } { body }` DI sugar & `shareable effect`:** Contextual `provide { layer1, layer2, ... } { body }` flattens multi-layer dependency injection over Sweat's algebraic effects by desugaring right-to-left (preserving LIFO teardown) into nested provider calls (`layer(..., fn() { ... })`) and inline `with Effect { op(..., resume) { ... } }` handlers, remaining backwards-compatible with function calls such as `std.caps.provide(val, fn() { ... })`. Declaring `shareable effect E { ... }` marks an effect safe for cross-thread sharing; capturing or performing a non-`shareable` effect across `spawn` (`E1203`), `all(pool)` (`E1203`), or `par for` (`E0661`) boundaries is statically rejected.
- **Contextual tagged template literals (`sql"..."`, `html"..."`, `<tag>"..."`):** An identifier physically adjacent to a string literal (no intervening whitespace, with zero conflict with raw strings `r"..."`/`r#"..."#` or byte strings `b"..."`) parses `$ident`, `${expr}`, and literal `$$` interpolations and lowers to `<tag>_template(parts, args)` (or directly to `SqlQuery.from_template` for `sql"..."` with `packages/sql` and XSS-escaping `std.safe.SafeHtml` composition for `html"..."`).
- **Per-function `@overflow(wrap)` attribute:** Inside an `@overflow(wrap)` function or method, integer `+`, `-`, `*`, `+=`, `-=`, `*=`, and unary `-` lower in sema to `wrapping_add`, `wrapping_sub`, and `wrapping_mul` while leaving non-integer operators and default (`@overflow(trap)`/`@overflow(checked)`) functions unchanged.
- **Built-in high-value derives (`@derive(SoA, Cli, SqlRow, Abi)`) & pure-Sweat `@deriver(comptime_fn)`:** `@derive(SoA)` synthesizes a parallel-column `<Name>SoA` struct (`new`/`with_capacity`/`push`/`len`/`is_empty`/`get`); `@derive(Cli)` generates `parse_args(args: List[String]) -> Result[Self, String]` and `help_text() -> String`; `@derive(SqlRow)` generates `columns()`, `column_list()`, and `from_row(ref row: SqlRow) fails SqlError -> Self`; `@derive(Abi)` generates C11 `c_header() -> String` (with `_Static_assert`s driven by `@size_of`/`@align_of`/`@field_offset`) and `wgsl_struct() -> String`. Pure-Sweat `@deriver(comptime_fn)` (attached to a `trait` for `@derive(Trait)` or directly to a `struct`/`enum`) invokes `comptime_fn` under the standard `comptime` evaluator (`E1302`-bounded) and parses its returned Sweat source items into the module, inspectable with `sweat expand`.

```sweat2
module blood_ergonomics

pub type Percent = U64 where self <= 100

pub shareable effect Audit {
  fn record(code: Int) -> Unit
}

enum ParseErr {
  empty
  bad(msg: String)
}

@derive(SoA, Cli, Abi)
struct Metrics {
  count: U32
  name: String
}

@overflow(wrap)
fn wrap_add(a: U8, b: U8) -> U8 {
  var acc = a + b
  acc -= 1u8
  acc
}

fn parse_code(k: Int) fails ParseErr -> Int {
  errdefer { let _ = k }
  if k == 0 {
    fail .empty
  }
  if k < 0 {
    fail .bad(msg: "neg")
  }
  k
}

fn render_query(id: Int, title: String) -> String {
  let _ = sql"SELECT * FROM items WHERE id = $id"
  let _ = html"<h1>$title</h1>"
  provide {
    with Audit {
      record(code, resume) {
        let _ = code
        resume(())
      }
    },
  } {
    perform Audit.record(id)
    title
  }
}
```
- **Static trap verification (`--verify-traps`) & `--strict-security` taint lints:** `sweat check`/`build`/`run`/`test --verify-traps` propagates `for i in lo..hi` / `lo..=hi` and `#xs`/`.len()` bounds across loops without wiping unmodified outer locals, rejects statically guaranteed integer overflow, division-by-zero, shift-width, and out-of-bounds index traps (`E1911`), and elides proved-safe traps (`MF_TRAP_PROVED`). `--strict-security` enables intra-procedural taint lints `L2225` (path traversal), `L2226` (command injection), `L2227` (XSS), and `L2228` (SSRF), cleared by `SafePath`/`SafeHtml`/`SafeSql`/`SafeUrl`.
- **Effect-polymorphic closures & HOFs:** closures support explicit user effects (`fn(x: Int) Log -> Int`, `fn(x: Int) Log { ... }`), body effect inference, and sound effect subtyping (`fn(T) -> U` coerces to `fn(T) Log -> U`, never vice versa). All `List` HOFs (`map`, `filter`, `fold`, `sort_by`, `any`, `all`, `find`) and user generic HOFs (`fn apply[T, U, effect E](x: T, f: fn(T) E -> U) E -> U`) propagate callback effect rows statically (`E0801` if unhandled) and unwind cleanly with 0 leaks on aborting handlers.
- **Multi-shot algebraic continuations on Linux x86-64 and AArch64 (`multishot`):** `handle { ... } with Eff multishot { ... }` supports calling `resume(...)` zero, one, or multiple times (including arbitrarily nested one-shot and `multishot` handlers) using refcounted segmented fiber-stack snapshots and exact per-call-site RC stack maps (`MsFrame`), guaranteeing 0 heap leaks, balanced `mmap`/`munmap` fiber-stack reclamation, multi-threaded per-TID TLS isolation, and runtime rejection (`rc=101`) if a live `CLASS_RESOURCE` (`Drop`) value spans a captured multi-shot continuation. One-shot handlers remain zero-overhead and trap on double `resume`.
- **Native handler stack depth.** On x86-64 and AArch64 each `handle` runs its body on a separately `mmap`ed fiber stack: 256 KiB, demand-paged, with a 4 KiB `PROT_NONE` guard page below it (the same layout as `Thread.start` stacks). `RLIMIT_STACK` (`ulimit -s`) does not change this budget. Recursion inside a handled body therefore has about 1/32 of the depth available to unhandled code on a default 8 MiB main stack. Frames are constant per level and do not grow per `perform`/`resume`. Measured on x86-64 (debug and `--release` are equal): a 48 B frame for `descend(n - 1) + 1` gives 5,457 levels, and mutually recursive `odd`/`even` with a `String` local (128 B + 208 B per pair) gives 1,558 levels. AArch64 gives 5,455 and 1,721 levels. A non-tail `resume(v) + k` nests the next operation clause on the caller's stack, which grows with `RLIMIT_STACK` (about 144 B per operation on x86-64). Overflowing a fiber hits its guard page and the process dies with `SIGSEGV`. This is the same policy as ordinary stack overflow in Sweat. There is no `sigaltstack` handler that converts an overflow into a panic. Use iteration, or an explicit work list, for recursion depths above about 1,500 levels inside a `handle`.
- The argument to `resume` has the operation's return type. The value of `resume`, the clause's tail expression, and any explicit `return` in the clause have the result type of the entire `handle` expression. A `return` in the handled body itself is an error (`E0601`).
- A view-returning expression in a `perform` argument keeps a fresh temporary owner alive only through that enclosing `perform` expression in the handled computation. A clause may dereference the resulting `RawPtr` before calling `resume`, and the continuation may dereference a view returned by `perform` after `resume`. Clause code after `resume(...)` returns must not dereference a `RawPtr` whose only owner was a continuation-frame temporary, because the continuation has already completed and dropped it; bind the owner outside the `handle` or pass an owning `String`/`StringView` instead. For that fresh `RawPtr`-only temporary, longer retention under `multishot` snapshots or Wasm staging is not guaranteed.
- A handler body and its operation clauses borrow captured locals from the enclosing scope. Reading an affine capture or passing it by reference preserves its owner. Moving it out of the capture is diagnosed as `E1048`.
- **Wasm32 continuations.** A non-tail or repeated `resume` can cross a statically resolved, acyclic call chain. A Boolean `if` with single-expression arms can suspend in its guard or in its arms. One frame along the call chain may select among mutually exclusive suspension sites. The selected arms can perform different operations or call different functions, including paths with different depths and live values. A straight-line function can suspend in successive statements. Its direct callers may have work before and after their waiting call. The call chain may carry owned parameters and locals through those suspensions, including across different result types. Along a path with successive suspension sites, parameters must be owned and arguments to waiting calls must be named values or literals. Each resume restores the values live at that site and reinstalls the handler for later operations. Effects before the site run once per entry into that part of the computation. Resuming inside an arm preserves the original branch choice without evaluating the guard again. Each resume continues from the suspended operation, preserves owned locals and arguments, and runs the remaining statements once. On a path with one suspension per frame, a `ref` or `inout` parameter may borrow a named place or an inline field. A borrow into a suspended caller points into that resume’s frame. A borrow from outside the handler retains its original address. The operation and handler may return different types. A second one-shot resume traps. Multishot capture traps before entering the clause if a live affine resource spans the suspension. A resource moved before suspension permits capture.
- Wasm32 reports `E1401` before emitting a module when a non-tail or multishot continuation requires recursion, indirect calls, several potentially suspending calls within one caller, alternative suspension sites in several frames on the same path, unsupported control flow such as loops or pattern matching, or borrowed temporaries and other intermediate values the backend cannot preserve. A one-shot tail resume uses the existing Wasm call stack. An abortive clause unwinds suspended calls and runs their cleanup.
- **Compile-time evaluation (`comptime`):** `comptime fn`, `comptime { ... }`, and `comptime <expr>` evaluate pure Sweat code (checked integer arithmetic across all widths, control flow, recursion, strings, arrays, lists, structs, tuples, enums) at compile time and fold results into zero-overhead constants (`E1302` on runtime values, `io`/`unsafe`/effects, overflow, or depth/step limits).
- A `return` in a `comptime { ... }` block exits the innermost such evaluation. In the absence of an expected result type, the first explicit return in source order whose operand can produce a value supplies the type for later returns and the block's final expression. A destination integer type applies to the completed result. `break` and `continue` cannot cross a compile-time evaluation boundary. A static branch or field iteration introduces no such boundary.
- **Compile-time reflection** includes `@type_name(T)`, `@size_of(T)`, `@align_of(T)`, `@field_count(T)`, `@field_names(T)` and `@layout_hash(T)`. A fixed-size array type has a length `@len_of(T)` and an element type `@element_type(T)`. For a visible struct field, `@field_offset(T, "name")` yields the target byte offset including padding, `@field_type(T, "name")` denotes its declared type and `@field(value, "name")` reads it under ordinary field-access rules. A quoted selector can be replaced by a comptime field binding.
- A fixed-size handle or callback has a representation independent of its payload or signature. For example, `struct S { p: Box[[U8; @size_of(S)]] }` has a finite layout. The compiler checks the payload with the final size of `S`. A by-value cycle such as `struct S { p: [U8; @size_of(S)] }` and a circular alias such as `type A = Box[A]` are errors (`E0601`). A layout hash requires a complete layout.
- A computed array length retains the generic arguments, module, field selectors and inferred operand types at its source, including when a method signature first requires the length of a caller's argument. The compiler may share the result across uses that depend on the same inputs. Resolving a layout, including deferred payloads, is limited to 128 nested unresolved nominal layouts, 65,536 new generic applications during layout resolution and 2,000,000 layout measurement steps (`E0601`).
- **Type functions** declare one to four compile-time type arguments with `comptime fn Larger(A: type, B: type) -> type { if @size_of(A) >= @size_of(B) { A } else { B } }`. Apply them as `Larger[U16, U64]` in type positions. Each result is a type or a conditional with a constant Bool and an explicit else branch. Type equality uses resolved type identity, including transparent aliases and computed array lengths. Short-circuiting `&&` and `||` skip identity comparisons in unevaluated operands. Only the selected result is instantiated. No type value is stored at runtime.
- **Unevaluated types** use `@type_of(expr)` in local annotations and reflection operands, including in fixed array lengths and repeat counts. The expression is checked without running it or consuming a value. In a function signature the operand must name a preceding parameter. `ref` and `inout` are parameter modes; the query yields the declared value type.
- A signature uses the names visible at its declaration and the arguments of its specialization. A query needs only the parts of a type required for its result. For example, the type of `[x; N][0]` depends on the element type, while `@len_of(@type_of([x; N]))` requires the value of `N`. A constant that depends on its own value is an error (`E0404`).
- **Static branches** use `comptime if` with a constant Bool. Each specialization parses all branches and checks only the selected block. The selected block may use runtime values. Ordinary `if` continues to check both arms. An active `@compile_error("message")` reports E1302.
- **Declaration lists** return lists of strings. `@variants(E)` enumerates enum variants. `@methods(T)` lists visible inherent methods. `@params(T, "method")` lists parameters excluding the receiver. `@attributes(T)` and `@attributes(T, "method")` list attribute names and user labels declared with `@attr("label")`. All support compile-time iteration. A bound method name may replace a quoted selector.
- **Struct updates** use `Point(..base, x: value)` for copyable structs. The base is evaluated once, then named fields are assigned on a copy in source order with the usual access and type checks. Duplicate overrides are errors.
- **Embedded assets** use `@embed_str("path")` for UTF-8 text or `@embed_bytes("path")` for bytes. A second literal `"gzip"` on the byte form yields a compressed gzip stream. The path is relative to the source directory. Parent traversal and symbolic links are forbidden. Each input is limited to 16 MiB. Both forms can initialize constants. Byte values have the same copy semantics as byte literals.
- **Expression debugging** uses `@dump(expr)` in an `io` context. It evaluates the expression once, prints the source position, expression and formatted value to standard error, and returns the value.
- **Field iteration** expands `comptime for key in @field_names(T) { ... }` in functions into separately scoped blocks in declaration order. The binding becomes a constant string or a field selector. All fields must be visible. Rebinding the key is an error. Expansion is limited to 100,000 cloned nodes per program. See [compile-time programming](docs/METAPROGRAMMING.md).
- **Hygienic compile-time `macro` definitions:** `macro name(a, b) { ... }` expands at parse time with `$param` substitution, expression/statement/item forms (`m(...)` and `m!(...)`), nested expansion, arity checking (`E0605`), and automatic `__m<id>` gensym hygiene for macro-local bindings.

```sweat2
effect Choose {
  fn flip() -> Bool
}

comptime fn fact(n: Int) -> Int {
  if n <= 1 { 1 } else { n * fact(n - 1) }
}

macro add_twice(x) {
  let tmp = $x
  tmp + tmp
}

fn apply[T, U, effect E](x: T, f: fn(T) E -> U) E -> U {
  f(x)
}

fn main() io {
  let base = comptime { fact(4) }
  let total = handle {
    let pick = apply(base, fn(n: Int) Choose -> Int {
      if perform Choose.flip() { n } else { n + 1 }
    })
    add_twice(pick)
  } with Choose multishot {
    fn flip(resume) { resume(true) + resume(false) }
  }
  assert total == 98
}
```

### 25.3 Escaping Closures, M:N Work-Stealing Executor, IPv6, TLS 1.3/HTTP/WebSocket Servers, & `List[T]` HOFs

- **Escaping closures:** closures capturing outer values allocate an RC-managed heap environment (`[drop_fn@0, captures@8..]`), auto-dereferencing captured `ref` bindings by value so closures can be returned, stored in `List[fn(...)]`, or sent to OS threads with zero leaks.
- **Conditional atomic RC, OS threads, & M:N work-stealing async executor:** single-threaded programs execute non-atomic RC, lock-free slab allocation, and cooperative async at zero overhead. Upon starting OS threads (`std.thread`), the runtime activates atomic RC and spinlock-protected slab/arena allocation, spawns real OS threads via Linux `clone(2)` with verified 4 KiB `PROT_NONE` guard pages, and provides `Thread`, `AtomicInt`, `cpu_count()`, Linux `futex(2)` **`SyncMutex[T]`** and bounded MPMC **`SyncChannel[T]`**, plus a production **M:N work-stealing executor** (`TaskPool`, `TaskHandle`, `ExecutorStats`, `EpollReactor` with `eventfd2`, `async_executor_run`, `parallel_for`).
- **IPv6 (`AF_INET6`), AAAA DNS, & bracketed IPv6 URLs:** `std.net` provides IPv6 TCP (`TcpListener.bind_ipv6` with `IPV6_V6ONLY`, `TcpStream.connect_ipv6`/`connect_ipv6_async`, `set_tcp_nodelay`) and IPv4/IPv6 `UdpSocket`, `std.dns` resolves RFC 1035 `A` and `AAAA` records over IPv4 & IPv6 UDP + `/etc/hosts` & `/etc/resolv.conf`, and `std.url` parses RFC 5952 `Ipv6Addr` and bracketed IPv6 URLs (`https://[::1]:8443/`, `wss://[::1]/ws`).
- **Pure zero-libc TLS 1.3, HTTP/1.1 Keep-Alive, & RFC 6455 WebSocket servers:** `std.tls` adds a full RFC 8446 **TLS 1.3 Server** (`TlsListener` IPv4/IPv6, `TLS_AES_256_GCM_SHA384`/`TLS_AES_128_GCM_SHA256`, `X25519`/`MLKEM1024`/`X25519MLKEM1024`, HRR, SNI, ALPN, PKCS#8 PEM/DER key loader, pure zero-libc self-signed X.509 v3 Ed25519 & ML-DSA-87 cert builder, OpenSSL 3.6.5 interoperable). `std.http` provides concurrent `TaskPool`+`epoll` keep-alive `http://` & `https://` servers (`HttpRouter`, chunked POST, RFC 9112 smuggling protection, `413`/`431` caps), `std.ws` implements RFC 6455 WebSockets (`ws://` & `wss://`, 7/16/64-bit frames, fragmentation, Ping/Pong/Close, RFC 6455 masking & control-frame enforcement), and `examples/tase-httpd/` demonstrates a standalone zero-libc static PIE HTTPS + WebSocket server.
- **`List[T]` higher-order operations:** built-in `map` (supporting fallible `fails` callbacks -> `List[Result[U, E]]`), `filter`, `fold`, `sort` (primitives, `String`, tuples, and `Ord` types), `sort_by` (stable O(n log n) merge sort, with managed working lists when a comparator can suspend), `sort_by_key` (stable O(N) Schwartzian transform supporting primitives, `String`, `Bool`, tuples, and `Ord` keys), `any`, `all`, and `find` accepting first-class function references, capturing closures, and effectful callbacks across x86-64, AArch64, and Wasm32 with zero heap leaks.

### 25.4 Pure Zero-Libc Post-Quantum Cryptography, TLS 1.3, & Standard Library

All standard library modules compile directly into zero-libc static PIE binaries with zero `PT_INTERP`:

| Module | Capabilities |
| --- | --- |
| `std.collections` | Growable `Deque[T]`, min/max `BinaryHeap[T]`, ordered list bounds, binary search, partition point, sortedness and reversal |
| `std.strings` | Reusable `Builder` with a byte budget, lazy field and line cursors with half-open byte ranges |
| `std.core` | `String` (incl. `Ord` & checked UTF-8 slicing), `List[T]` (incl. 9 effect-polymorphic HOFs with `sort_by_key` & checked slicing), `Bytes`, `Option[T]`, `Result[T, E]`, `Map[K, V]` (incl. zero-CoW `update`/`update_or`/`merge`), `Set[T]`, `Slice[T]` |
| `std.pqc` | Pure zero-libc FIPS 180-4 (`SHA-256`/`SHA-384`/`SHA-512`/HMAC/HKDF), FIPS 202 (`SHA3-256`/`SHA3-512`/`SHAKE-128`/`SHAKE-256`), RFC 7748 `X25519` (`x25519_shared_secret_checked`), RFC 8032 `Ed25519`, NIST SP 800-38D `AES-128-GCM` & `AES-256-GCM` (**AES-NI + PCLMULQDQ** + software fallback), FIPS 203 `ML-KEM-1024` (`mlkem1024_validate_ek`/`dk`), FIPS 204 `ML-DSA-65` and `ML-DSA-87`, move-only `MlDsa65SigningKey`, plus constant-time `ct_eq`/`ct_bytes_eq`/`ct_eq_mask`/`ct_select`/`ct_is_all_zero` & compiler-opaque 64-bit `secure_zero` |
| `std.tls`, `std.dns`, `std.url` | Pure zero-libc RFC 8446 TLS 1.3 **client & server** (`X25519`, `MLKEM1024`, `X25519MLKEM1024`, `AES-256-GCM-SHA384`, `AES-128-GCM-SHA256`, `Ed25519` & `ML-DSA-87` `CertificateVerify`, `PqcPolicy` (`PreferPqc` / fail-closed `RequirePqc`), transport-agnostic Memory-BIO `pub effect Tls` with pure-Sweat/AWS-LC/OpenSSL/deny handlers, optional OpenSSL-backed P-256 client `CertificateVerify` (`ecdsa_secp256r1_sha256`; Linux x86_64 `--features openssl-p256 --link-c -lcrypto` only — the enabled build is not zero-libc, callers supply unencrypted DER/PEM and must clear their originals, and the key is opaque in the provider only after strict PKCS#8 import), client verification of RSAE and PSS-restricted keys with RSA-PSS and SHA-256/384/512, PKCS#1 v1.5 chain signatures, and ECDSA verification with uncompressed P-256, P-384 and P-521 public keys, X.509 CA/`BasicConstraints`/`pathLen`/`Validity`/SAN/hostname/strict-DER validation), IPv4/IPv6 UDP RFC 1035 `A`/`AAAA` DNS resolver, and RFC 3986/5952 URL & IPv6 parser |
| `std.http`, `std.ws` | Pure zero-libc HTTP/1.1 & **HTTPS (TLS 1.3)** client & concurrent keep-alive server (`HttpRouter`, chunked transfer, `413`/`431` caps) and RFC 6455 **WebSockets** (`WsConn`, `ws://` & `wss://`) |
| `std.math` | Pure IEEE-754 math (`sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2`, `exp`, `exp2`, `ln`, `log2`, `log10`, `pow`, `sqrt` (hardware, correctly rounded), `cbrt`, `floor`, `ceil`, `round`, `trunc`, `fract`, `abs`, `min`, `max`, `clamp`, `lerp`, `copysign`, `hypot`, `sincos`, `is_nan`, `is_inf`, `PI`, `E`, `TAU`; zero `-lm`). **F32** counterparts use the `_f32` suffix (no overloading): `sin_f32` … `fma_f32`, `sincos_f32`, `PI_F32`…; F64 kernels rounded once to F32, max error ≤ 0.5001 ULP (sqrt/fma/rounding exact), bit-identical on x86-64, AArch64 and Wasm32 |
| `std.thread` | Zero-libc OS threads (`Thread.start`/`join`), `AtomicInt`, `cpu_count`, real-time scheduling (`set_realtime_priority` SCHED_FIFO/RR, `set_deadline_scheduler`, `get_scheduler`, `set_nice`, `set_cpu_affinity`/`get_cpu_affinity`, `lock_memory`, `set_current_thread_name`, `rtprio_limit`; `IoError` code 1 = EPERM when unprivileged, 38 = ENOSYS on wasm32), futex `SyncMutex[T]`, bounded MPMC `SyncChannel[T]`, and multi-core M:N work-stealing executor (`TaskPool`, `TaskHandle`, `EpollReactor`, `async_executor_run`, `parallel_for`) |
| `std.io`, `std.path`, `std.fs` | `print`/`println`/`read_line`/`BufReader` (`lines()`)/`Lines`/`stdin_lines()`/`BufWriter`; path `join`/`dirname`/`basename`/`extension`/`normalize`/`is_abs`/`with_ext`; fsync-backed `atomic_write`/`atomic_write_bytes` + `read_dir`/`walk_dir` via Linux `getdents64` |
| `std.base64`, `std.uuid` | RFC 4648 standard & URL-safe Base64 encode/decode; UUID v4 (`getrandom`) & v7 (timestamp+`getrandom`) generate/format/parse/validate |
| `std.net`, `std.cli`, `std.log` | Blocking & `epoll`-async IPv4/IPv6 TCP, UDP, and Unix sockets; declarative CLI parser; structured RFC 8259 JSON logger |
| `std.regex` | Thompson NFA with byte offsets and up to 64 capture groups. `Match.expand`, `Regex.replace_first` and `Regex.replace_all` accept `$$`, `$0`, `$1` and `${1}`. Invalid references fail. `replace_all_bounded` accepts tighter output, match and cumulative work limits. Patterns do not support backreferences. |
| `std.json`, `std.time`, `std.proc`, `std.env`, `std.sandbox` | JSON parser with exact `JsonDoc.as_u64` and checked decimal `String.parse_u64`, monotonic/wall clocks (plus `clock_nanosleep(TIMER_ABSTIME)` `sleep_until_ns`, drift-free `FramePacer`, `FixedTimestep`, `JitterStats`), process spawning, environment, Landlock/seccomp/memfd sandboxing (`sandbox_apply` restricts filesystem access with Landlock ABI >= 1, TCP with ABI >= 4, and fails closed when the requested restrictions are unavailable) |
| `std.input` | Zero-libc Linux evdev gamepads/joysticks: `list_input_devices` (EVIOCGNAME/EVIOCGID/EVIOCGABS classification), `GamepadHub` with inotify hot-plug, `Gamepad.poll` into a normalised `GamepadState` (sticks -1..1 with radial deadzone, triggers 0..1, hat/button d-pad, face/shoulder/menu/thumb buttons), `rumble` (EV_FF `FF_RUMBLE`), `set_grab` (EVIOCGRAB); pure normalisation helpers also build for wasm32 |

### 25.5 Native Optimizer, Multi-Target Backends (`x86_64`, `aarch64`, `wasm32`, `macos-aarch64`, `windows-x64`), & C Interop

- **Poletto-Sarkar Linear-Scan Register Allocation, SROA, LICM, & AVX-512F/AVX2+FMA/NEON SIMD:**
  - Per-function live intervals with loop-backedge extension, call/clobber tracking, priority spilling, and disjoint-interval register reuse across `RBX`/`R12`–`R15`/`R8`–`R9` + `XMM8`–`XMM15` (x86-64) and `X19`–`X28` + `D8`–`D23` (AArch64).
  - **Zero-Spill Hot-Loop Codegen, Direct Control-Flow Branching, Jump Tables, & Direct Immediate ALU (x86-64 & AArch64):** Eliminates stack spills on pure-RHS scalar binary ops (x86-64 & AArch64), SIB-indexed `load_u8`/`load_u32`/`load_u64` and `store_u8`/`store_u32`/`store_u64`, 32-bit element BCE (`U32`/`I32`/`Char`/`F32`), and `wrapping_*`/`unchecked_*` intrinsics; emits direct stack-local scalar assignments (zero `leaq`/spill/reload), control-flow short-circuit `&&`/`||` branching (zero boolean materialization), RIP-relative 32-bit jump tables for dense scalar/enum `match` expressions, immediate hardware rotates (`rol`/`ror` imm8 on x86-64, `EXTR` `ror` on AArch64), signed immediate `imul` + exact round-toward-zero signed power-of-2 `/` & `%`, direct immediate bitwise (`and`/`or`/`xor`), 64/32-bit immediate shifts (`shl`/`shr`/`sar`), checked immediate `add`/`sub`, immediate comparisons, redundant zero/sign-extend cast elimination, 1-instruction macro-fused counted-loop `cmp`/`jcc`, fast 32-bit `I32`/`U32` GPR `+=`/`-=` & `x = x +/- expr`, conflict-free 2-pass `R8`/`R9` leaf allocation across all parameter counts, and frame-guarded small-function inlining with local `stack_off` reset — preserving 100% of checked overflow and shift-count traps.
  - **SROA** promotes non-escaping 1–4-field scalar value structs into per-field hardware registers; **LICM** hoists trap-free loop-invariant fields, lengths, and pure float expressions into preheaders; broader **AVX2+FMA** vectorization handles `Vec2`/`Vec3`/`Vec4` inline-method reductions, 4×-unrolled 128B SAXPY, and 4×-unrolled strided `U8` fill; runtime-CPUID **`_SW_str_eq`** dispatches 256B/iter **AVX-512F**, **AVX2**, and **SSE2** paths (100% page-boundary safe).
  - **Two-tier CAS BLAKE3-256 incremental build cache (`--incremental`).** Tier 1 identifies exact source bytes. Tier 2 identifies canonical ASTs and macro bodies, preserving source lines for runtime diagnostics and debug information. Both keys include compiler identity, target and build options, root manifest, feature selection, resolved source paths, module names, owners and effective lint policies. Only diagnostic-free builds populate the cache. External linking, dynamic libraries, bare-metal builds, PGO and `--no-cache` bypass it. Key-bound checksums detect corruption. Cache directories must be trusted.
- **Full 3-Target Language Parity (`x86_64-linux`, `aarch64-linux`, `wasm32`):**
  - `x86_64-linux` (`examples/hello --strip` = **840 B**) and `aarch64-linux` (`examples/hello --strip` = **792 B**, 0 `PT_INTERP`, 0 `SWLN` when panic-free) implement full Sweat parity including `Drop`/`with`, `Box`/`Weak` (ARMv8 LL/SC atomics), operator overloading, `enum` `@derive`, `Iterator`, contracts, `SyncMutex`/`SyncChannel`, all 8 `List` HOFs, algebraic effects, slices, `String` `Ord`, default struct fields, `comptime`/macros, DWARF v4 (`-g`), ELF64 `.o` (`--emit-obj`), and on-demand `.sweat_line` PIE panic backtraces.
  - `--target wasm32` implements native zero-external-tool Wasm 1.0 MVP codegen (WASI preview1 or zero-import compute libraries) with Wave 2+3 feature parity (`Drop`/`with`, `Box`/`Weak`, `addr_of`, operators, `enum` `@derive`, `Iterator`, contracts trapping with `unreachable`, all 8 `List` HOFs, checked slices, `String` `Ord`, default fields, `comptime`/macros, hardened 32-bit slab/RC allocator). Reachable clock reads in `std.time`, `std.proc` and `std.log` import WASI Preview 1 `clock_time_get`. Millisecond sleeps also import `poll_oneoff`. Reachable reads through the standard scalar and buffered input APIs import `fd_read`. Unused input and clock functions add no imports.
- **Native macOS ARM64 Mach-O & Windows x86-64 PE32+ Emitters:** `--target macos-aarch64` emits native 64-bit Mach-O executables (`MH_MAGIC_64`, `CPU_TYPE_ARM64`, `__PAGEZERO`/`__TEXT`/`__DATA`/`__LINKEDIT`, `LC_MAIN`, `LC_LOAD_DYLIB` `/usr/lib/libSystem.B.dylib`, `LC_BUILD_VERSION`, `LC_DYLD_INFO_ONLY`); `--target windows-x64` emits native PE32+ executables (`MZ`/`PE\0\0`, COFF `0x8664`, Win64 shadow-space ABI, `.idata` IAT importing `kernel32.dll`). The macOS, Windows and UEFI backends support Boolean and integer `match` expressions with literals, bindings, guards and wildcards. Reachable unsupported patterns, `if let`, `while let`, destructuring bindings and non-range iteration produce `E1401`.
- **Opt-in C Interop (`--link-c`, `sweat bindgen`) & Diagnostics:** default builds remain pure zero-libc static PIE; opt-in `--link-c`, `-l`/`-L`, `-Wl,...`, and `.o`/`.a`/`.so` inputs emit ELF64 `.o` and link via host `cc`; `sweat bindgen <header.h> [-o out.swt] [--module NAME]` generates idiomatic Sweat `extern "C"` bindings from C headers. `--human` renders underlined source-snippet diagnostics with fix-it previews while preserving `--json` 100%.

### 25.6 Signed HTTPS Packages, REPL, Coverage, LSP/GDB/CI, & SQLite Content-Addressable Codebase

- **ML-DSA-87 Signed Remote Packages & Package Manager:** `sweat init`, `sweat add <name> --path <dir>` or **`--url https://... --pubkey <key> [--ca]`** (fetches `.tar`/`.swpkg`/dir over pure zero-libc TLS 1.3, verifies FIPS 204 ML-DSA-87 signatures + BLAKE3/SHA-512 hashes before atomic `.sweat/vendor/` install; plain `http://` and unsigned installs require the explicit `--allow-http` / `--allow-unsigned` opt-outs), **`sweat keygen`** (strict `0600` key permissions), **`sweat sign`**, **`sweat verify`**, **`sweat pack`**, `sweat lock [--check]` (SHA-512 tamper check `E1502`; the lockfile is an unsigned hash list, so publisher signatures are verified at `sweat add` / `sweat verify` time and CI should run `sweat verify --pubkey <key>`), `sweat doc --format md|html`, `sweat test --filter <pat>`, and `sweat bench`.
- **Interactive REPL & Code Coverage:** **`sweat repl`** provides incremental compile/run evaluation with persistent definitions/state/effects, multiline balancing, `:type`, `:ast`, `:clear`, `:help`, `:quit`, and error recovery. **`sweat test --coverage [--coverage-lcov <file>]`** instruments statements via fork-safe `MAP_SHARED` + `lock xadd` counters (0 overhead when off) and emits per-file summaries and standard LCOV reports.
- **LSP 3.17, VS Code, DWARF v4 GDB Pretty-Printers, & CI:** `sweat lsp` provides `publishDiagnostics`, `documentSymbol`, `formatting`, `hover`, cross-file `definition`, `completion`, `signatureHelp`, `codeAction`, `references`, `rename`, **`inlayHint`**, and **`semanticTokens/full`** (all 10 token categories), paired with `editors/vscode/`, full DWARF v4 type/variable DIEs + **`editors/gdb/sweat_printers.py`** (`String`, `List`, `Map`, `Option`, `Box`, `Weak`), and `.github/workflows/ci.yml`.
- **Zero-libc SQLite3 content-addressable codebase (`sweat cas`, `sweat wt`, `sweat merge`):** pure zero-libc BLAKE3-256 canonical alpha-normalized AST content addressing (`#b3:<hex>`, invariant across formatting, comments, alpha-renaming, and reordering) stored in a genuine SQLite3 Format v3 `.sweat/codebase.db` (zero `libsqlite3`, `PRAGMA integrity_check == ok`). Supports direct DB compilation (`sweat cas build`), O(1) virtual worktrees (`sweat wt`), and 3-way semantic AST merging (`sweat merge`).

### 25.7 Security Hardening, Cryptographic Validation, & Fuzzing

- **Constant-Time Crypto & Non-Eliminable Secret Zeroization:** all MAC, AEAD tag, Finished, signature, and ML-KEM/ML-DSA secret comparisons use branchless full-buffer bitwise-OR `ct_eq` / `ct_eq_mask` / `ct_select`. `std.pqc.secure_zero` wipes secret buffers through a readback + atomic `mfence` barrier verified un-eliminated under `--release` across hashes, HMAC/HKDF, AES-GCM, X25519, Ed25519, ML-KEM-1024, ML-DSA-87, TLS handshakes/`TlsStream.close()`, and `sweat sign`/`keygen`.
- **Strict RFC / FIPS Cryptographic Validation:** Ed25519 rejects non-canonical `S >= L`, `y >= p`, `(x == 0, sign == 1)`, and all small-order torsion points on both `pk` and `R`; X25519 rejects RFC 7748 all-zero shared secrets on both TLS client and server; AES-128/256-GCM rejects invalid key/nonce lengths on both encrypt and decrypt; ML-KEM-1024 enforces exact sizes, deserialized `ek` coefficients `< 3329`, `dk` `H(ek)` integrity, and constant-time implicit rejection; ML-DSA-87 enforces exact sizes, `||z||_inf < gamma1 - beta`, hint count `<= 75`, strictly increasing hint indices, and zero trailing hint pad bytes.
- **Protocol & Supply-Chain Hardening:** TLS 1.3 rejects RFC 8446 §4.1.3 downgrade sentinels, unauthenticated plaintext alerts (`rec_type == 21`) on encrypted channels, mutated `TLSCiphertext` `legacy_record_version` headers (authenticating the actual 5 wire header bytes in AEAD AAD), oversized plaintext (`> 16384 B`) / ciphertext (`> 16640 B`) records, CCS floods, 64-bit AEAD sequence wrap, cert chains deeper than 8, and non-minimal/trailing DER. HTTP/1.1 rejects RFC 9112 §6.3 `CL+TE`/duplicate-`CL`/whitespace-header smuggling, chunked integer overflow, and outgoing client CRLF/NUL injection with header/body OOM caps; DNS enforces backward-only RFC 1035 compression pointers (`hop <= 32`) and strict RDLENGTH/TXID checks; WebSockets enforce masking and RFC 6455 §5.5 control-frame limits; package commands enforce `O_NOFOLLOW`/`lstat` symlink refusal, safe relative paths, HTTPS-downgrade rejection, and ustar checksum validation.
- **Memory-Safety, Binary Hardening, & Deep Fuzzing:** checked overflow traps guard dynamic allocation/growth/slice/concat/ring-buffer math across x86-64, AArch64 (including narrow-width integer traps), and Wasm32 (32-bit `memory.grow` and pointer wrap). Static PIE binaries enforce `ET_DYN`, 0 `PT_INTERP`, 0 `RWX` segments, NX `PT_GNU_STACK`, and verified `mprotect(PROT_NONE)` 4 KiB thread/fiber stack guard pages. The parser enforces an iterative zero-recursion AST depth cap (`MAX_AST_DEPTH = 72`) preventing stack-overflow crashes on adversarial inputs across `check`/`build`, backed by 773 memory/ELF/differential/malformed-input fuzz checks (`test_security_mem_fuzz.py`), 180 differential/crash-freedom compiler fuzz checks (`fuzz_compiler.py`), and 41 live red-team crypto/TLS/MITM/DNS/HTTP/supply-chain tests (`test_security_crypto_net.py`).

### 25.8 Bare-Metal / OS-Kernel Programming, Native UEFI (`--target uefi-x64`), & Systems Efficiency

- **Freestanding & Ring-0 / EL1 Kernel Modes:** `--freestanding`, `--kernel` (implies `--freestanding --no-simd --no-red-zone`), `--no-simd`, `--no-red-zone`, and `--link-base <hex>` suppress Linux `_start`/syscalls, emit multi-section ELF64 `ET_REL` `.o` or static `ET_EXEC` kernel images, preserve full scalar GPR Poletto-Sarkar regalloc/SROA/LICM while guaranteeing 0 XMM/YMM/ZMM/FP/NEON instructions and 0 red-zone accesses, and provide pluggable `@section("...")`, `@panic_handler`, `@global_allocator`, and `@global_dealloc` hooks (`E1701` if freestanding heap allocation lacks `@global_allocator`).
- **Hardware Struct Layout, Volatile MMIO, Native `asm!`, & `@naked`/`@interrupt`:** `@repr(C)`, `@repr(C, packed)` (1-byte alignment, safe unaligned field loads/stores, rejects aligned `ref`/`inout` to packed or nested-packed fields with `E1703`), `@align(N)` (power-of-two `E1702`, up to 4096+ with dynamic stack alignment), top-level `var` globals, `[val; N]` repeat arrays, `unsafe`-gated (`E0801`) `volatile_read_u8/u16/u32/u64`, `volatile_write_u8/u16/u32/u64`, `fence_acquire`/`fence_release`/`fence_seq_cst`, `cpu_pause`, `addr_of`, `fn_addr`, zero-external-assembler `asm!(...)` (`in`/`out`/`inout`, named regs, clobbers, `options(nomem, nostack)`, native x86-64 Ring-0 & AArch64 EL1 encoders with full regalloc/SysV callee-saved clobber awareness), `@naked`, and `@interrupt` (full 15-GPR x86-64 `iretq` / 31-GPR AArch64 `eret` frames with 0 SIMD and 0 red-zone).
- **Native UEFI x86-64 PE32+ Backend (`--target uefi-x64`):** emits zero-dependency PE32+ UEFI 2.10 Applications (`Subsystem=10`, `DllCharacteristics=0x0160`, 0 `.idata`/imports, 0 `RWX` sections, valid `.reloc` `IMAGE_REL_BASED_DIR64`, exact Microsoft PE CheckSum) supporting both direct `pub fn efi_main(image_handle, system_table) -> U64` and standard `fn main()` (UTF-16LE `ConOut->OutputString` / `StdErr`, `AllocatePool`/`FreePool`, `ResetSystem(Shutdown)`, 16-byte aligned `panic_lbl` + `ud2`), verified live on EDK2 OVMF (`examples/tase-os/boot/`).
- **Hardware Bit-Ops, Per-CPU Access, Whole-Program DCE, Box Stack Promotion, Hot/Cold Layout, Self-TCO, `std.arena`, & `std.ring`:**
  - `clz`/`.leading_zeros()`, `ctz`/`.trailing_zeros()`, `popcnt`/`.count_ones()` (1-cycle hardware `popcnt`/NEON in userspace; baseline GPR SWAR under `--kernel`/`--no-simd`/`uefi-x64`), `bswap`/`.swap_bytes()`, `rotl`/`.rotate_left(n)`, `rotr`/`.rotate_right(n)` across x86-64, AArch64, Wasm32, and UEFI/PE32+ (used directly in `std.pqc` SHA-512 & Keccak).
  - `unsafe`-gated (`E0801`) `gs_read_u64`/`gs_write_u64` (`gs:[off]`), `tpidr_read`/`tpidr_write` (`TPIDR_EL1`), and `prefetch_read`/`prefetch_write` (`prefetcht0`/`prefetchw`, `prfm`).
  - Demand-driven whole-program DCE + O(1) `.rodata` dedup + delta-ULEB128 `.sweat_line` compaction (shrinking `examples/tase-httpd --strip` ~20% to ~501 KB and minimal `std.pqc.sha512` 35% to ~17.4 KB while preserving exact 840 B x64 / 792 B AArch64 `hello`).
  - Whitelist-only escape analysis promoting non-escaping `Box.new(v)` onto the stack (0 `_SW_alloc`/`_SW_free` calls, deterministic `Drop`, sound heap fallback on closures/handles/`addr_of`/`asm!`), `@inline(always|never)` + `@cold` tail partitioning + `likely`/`unlikely` branch hints, O(1)-stack self-tail-call optimization (1M+ deep with 0 leaks while preserving custom `Drop` LIFO order), zero-copy `std.arena.Arena` (`new`, `new_mmap`, bare-metal `from_buffer`), and lock-free power-of-2 Vyukov `std.ring.RingBuf[T]` (verified in Ring-0 flagship `examples/tase-os/kernel/`).

```sweat2
@repr(C, packed)
struct IdtPtr {
  limit: U16
  base: U64
}

@align(4096)
struct PageTable {
  entries: [U64; 512]
}

@inline(always)
fn alloc_frame(inout mask: U64) -> U64 {
  if unlikely(mask == 0u64) { return 0u64 }
  let bit = to_u64(ctz(mask))
  mask = mask ^ (1u64 << bit)
  0x00400000u64 + (bit << 12u64)
}

@interrupt
export fn isr80(frame: RawPtr) unsafe {
  let _ = volatile_read_u64(frame)
}
```

### 25.9 Workspaces, Conditional Compilation, Safety Guardrails, AI-First Tooling, Dynamic FFI, & Tier 1–3 Zero-Libc Standard Library

- **Multi-Crate Workspaces, `@cfg` Conditional Compilation, & Safety Guardrails:**
  - Root `sweat.json` manifests declare `"workspace": { "members": ["crates/*"], "lints": { "unsafe": "forbid", "unused_must_use": "deny" } }` with topological crate builds (`sweat build|check|test|fmt --workspace`, `--package <name>`), cycle/duplicate-member rejection, and prefix-by-prefix `lstat` symlink-containment checks.
  - `@cfg(feature = "...")`, `@cfg(target_os = "...")`, `@cfg(target_arch = "...")`, and boolean `all(...)`/`any(...)`/`not(...)` gate items, fields, variants, and macros (`--feature <name>`, `--no-default-features`, `--all-features`).
  - `@forbid(unsafe)` (and workspace `"unsafe": "forbid"`, non-overridable by member crates) statically rejects `unsafe` blocks, `unsafe fn`/`trait`/`impl`, `asm!`, `unsafe` intrinsics (`c_call*`, `fn_addr`), `extern "C"` calls, `unsafe` `dyn Trait` / function-pointer values (`TF_FN_UNSAFE`), and uninstantiated generic `unsafe` items with **`E1801`**. `@must_use` + `@deny(unused_must_use)` rejects discarded return values (including property methods) with **`E1802`** and structured auto-fix suggestions.
  - **AI-First Tooling & Codegen CLI:** `sweat fix <pkg|file> [--workspace] [--dry-run]` applies structured compiler fix-its safely within own-package files; `sweat inspect [--json] <target>` emits a complete machine-readable module/type/function/effect/dependency graph; `sweat explain <code> [--json]` documents diagnostics with minimal examples; `sweat wl-scan <protocol.xml> [-o out.swt]` generates typed Sweat Wayland protocol bindings; `sweat bindgen --dlopen` emits dynamic `DynLib` wrappers.
- **Dynamic FFI (`std.ffi`, `c_call*`) & Secret-Hygiene / Binary Serialization Derives:**
  - `std.ffi` provides zero-leak `CString`/`CStr`, `DynLib` (`open`, `open_flags`, `open_self`, `sym`, RAII `close`/`Drop`), and `unsafe`-gated indirect C-ABI call intrinsics (`c_call0..c_call8`, `c_call_void`/`i8..u64`/`ptr`/`f32`/`f64`/`bool`) plus C callbacks across x86-64, AArch64, and PE32+/Mach-O.
  - `@derive(Zeroize)` and `@derive(ZeroizeOnDrop)` synthesize non-eliminable in-place secret wiping (`std.zeroize`, surviving `--release` across x86-64, AArch64, and Wasm32, including enums, `Option[T]`/`Box[T]` unique-owner wipes, tuples, and composition with user `impl Drop`) usable inside `@forbid(unsafe)` crates.
  - `@derive(Binary)` generates Postcard 1.x–compatible wire encoders/decoders (`to_bin`/`from_bin` over `std.bin`'s `BinWriter`/`BinReader`) with LEB128/zigzag varints, strict trailing-byte/overlong-varint/overflow/depth-64/allocation-cap hardening, and full 3-target parity.
- **Hardened Allocator, ELF `PF_R` `.rodata`, & AVX-512F Auto-Vectorization:** Slab & large-block double-free, corrupted-class, non-page-aligned size, and RC UAF traps (`rc=101`), `PF_R` `.rodata` segment isolation (x86-64 & AArch64), runtime-CPUID AVX-512F NT streaming (`vmovntpd`), masked-zero sieve (`vpandq`), and 512B/iter page-safe `_SW_str_eq`.
- **Tier 1–3 Zero-Libc Standard Library Modules (all `0 PT_INTERP`, demand-loaded & DCE'd):**

| Module | Capabilities |
| --- | --- |
| `std.unix`, `std.proc`, `std.os` | Zero-libc `AF_UNIX` sockets + `SCM_RIGHTS` (`MSG_CMSG_CLOEXEC`), `std.os.write_fd(fd, data, offset)` for resumable writes on borrowed descriptors, RAII `Epoll` (`epoll_create1`/`epoll_ctl`/`epoll_pwait`), `inotify`, `signalfd`/`timerfd`/`eventfd`, `memfd_create`, `pipe2`/`dup2`/`fcntl`/`flock`/`stat`/`ioctl`/`prctl` (`unsafe`), `Command` spawning + pipes + PTY + signals + `waitpid` |
| `std.ffi` | `CString`, `CStr`, `DynLib` (`dlopen`/`dlsym`/`dlclose` + RAII `Drop`), indirect `c_call*` intrinsics, C callbacks, `sweat bindgen --dlopen` |
| `std.hotreload` | Zero-libc in-process loader for `sweat build --dylib` modules (bounds-checked ELF `ET_DYN`, RELATIVE/ABS64/GLOB_DAT/JUMP_SLOT/RELR relocations, W^X `mmap`/`mprotect`), `inotify`/`stat` `Reloader` with `@layout_hash` state-compatibility check (section 18.4) |
| `std.pqc`, `std.zeroize`, `std.bin` | Pure zero-libc **BLAKE3** (hash/keyed/derive-key/XOF/streaming), **ChaCha20-Poly1305** & **XChaCha20-Poly1305** (RFC 8439, constant-time Donna-32), **BLAKE2b** (RFC 7693), **Argon2id** (RFC 9106 + PHC encode/verify with DoS caps); `std.zeroize` volatile-barrier secret wiping; `std.bin` Postcard 1.x `BinWriter`/`BinReader` |
| `std.compress`, `std.archive` | Pure zero-libc CRC32 (slice-by-8), Adler-32, **DEFLATE/zlib/gzip** (RFC 1950–1952, streaming & one-shot with bomb caps), **Zstandard** (RFC 8878 + XXH64), **TAR** (USTAR/GNU/PAX) & **ZIP/ZIP64** readers/writers with traversal/symlink-safe `O_NOFOLLOW` extraction |
| `std.datetime`, `std.unicode`, `std.xml`, `std.toml` | Proleptic Gregorian calendar, RFC 3339/2822/`strftime`, zero-libc IANA **TZif v1–v3** + POSIX TZ footer; **Unicode 16.0.0** NFC/NFD, UAX #29 grapheme/word breaks, display width, `SpecialCasing` (7 DCE'd table groups); XXE/billion-laughs-proof **XML 1.0** pull parser/DOM/writer; **TOML 1.0.0** parser & round-trip serializer |
| `std.sqlite` | Zero-libc **SQLite Format v3** engine with a B-tree pager, rollback journal, indexes, joins, aggregates, subqueries, DML and `RETURNING`. Supports shared access with stock SQLite in rollback-journal mode on Linux. |
| `std.wayland`, `std.dbus` | Zero-libc **Wayland** wire protocol + `WlShmBuffer` (`memfd` + `SCM_RIGHTS`) + `WlConnection` (clipboard `wl_data_device`/`wl_data_source`/`wl_data_offer` + `wl_pipe_cloexec`, `wl_surface_frame`, `xdg_toplevel_set_min_size`/`max_size`, `wl_pointer_set_cursor`, `evdev_keycode_to_utf8`) + `sweat wl-scan`; zero-libc **D-Bus** `SASL EXTERNAL` + LE/BE binary marshaling (`a{sv}`, `UNIX_FD`, strict padding/UTF-8/path/signature checks) |
| `std.dsp` | Zero-libc audio DSP: RBJ cookbook `BiquadCoeffs` (lowpass/highpass/bandpass/notch/peaking/low & high shelf/allpass) + transposed direct form II `Biquad`, `OnePole` smoother, `DcBlocker`; radix-2 `Fft`/`FftF32` and real-input `RealFft`/`RealFftF32` (numpy `fft`/`rfft`/`irfft` conventions); Hann/Hamming/Blackman/Blackman-Harris/Kaiser windows; streaming polyphase windowed-sinc `Resampler` (quality 0–3); deterministic TPDF `Dither` to int16/int24; dB/gain, mix (+clip), hard/soft clip, interleave. Constructors allocate; every `process*`/`forward`/`inverse`/`flush`/dither/mix call is allocation-free. The scalar API is `@realtime` (checked): `BiquadCoeffs.*`/`magnitude*`, `Biquad`/`OnePole`/`DcBlocker` `new`/`reset`/`set_*`/`process`/`process_f64`, `Dither.tpdf`/`quantize_i16`/`quantize_i24`, dB/gain, `i16_to_f32`/`i24_to_f32`, `hard_clip_sample`/`soft_clip_sample`, `bessel_i0`, read-only `peak`/`rms` and the `bins`/`latency`/`max_output_len` getters. Block functions that write a `List[F32]` (`process_block`, FFTs, `Resampler.process`/`flush`/`reset`, `apply_gain`, `mix_into*`, `hard_clip`/`soft_clip`, `apply_window`, interleaving, `quantize_block_*`) are not: E1901 rejects `List` element writes (§11.1) |
| `std.image`, `std.font`, `std.pdf` | Pure zero-libc **PNG** (RFC 2083, all color types/filters/Adam7), baseline **JPEG** (SOF0 4:4:4/4:2:2/4:2:0), & 2D RGBA primitives (`fill_rounded_rect`, `stroke_rect`, `draw_line`, `blit_clipped`, `draw_alpha_mask`); **TrueType/OpenType** (`.ttf`/`.otf`) SFNT/cmap/glyf parser, bounded **`GlyphCache`**, AA scanline rasterizer, & `draw_text_into`; **PDF 1.7** writer & FlateDecode reader |
| `std.vecmath` | Zero-libc **F32 game/graphics math**: `Vec2`/`Vec3`/`Vec4`, `Quat`, column-major `Mat3`/`Mat4` with `+ - * /` operator traits, `dot`/`cross`/safe `normalize` (zero for degenerate input, `try_normalize` → `Option`), `lerp`/`nlerp`/`slerp` (shortest arc, antipodal-safe), transpose, F64-accumulated `determinant` and `try_inverse` (`none` when \|det\| ≤ `INVERSE_EPS`·∏‖col‖ or the inverse overflows F32), TRS composition, right-handed `look_at_rh`, `perspective_rh_gl`/`orthographic_rh_gl` (OpenGL depth [-1, 1]) and `perspective_rh_zo`/`orthographic_rh_zo` (Vulkan/Metal/D3D depth [0, 1]), quaternion ↔ axis-angle/YXZ Euler/rotation matrix, `transform_point3` vs `transform_vector3`, `Ray`/`Plane`/`Sphere`/`Aabb` intersections, Gribb–Hartmann `Frustum.from_matrix_gl`/`_zo` culling, and `Color` with exact sRGB ↔ linear transfer and `std.image` 0xRRGGBBAA packing. Lengths, trig and pow are evaluated in F64 (hardware `f64_sqrt`, `std.math` `sincos`/`atan2`/`pow`; `sincos_f32` for direct F32 angle results) and rounded once to F32. See [`examples/spin-cube`](examples/spin-cube/) |
| `std.audio` | Zero-libc Linux **ALSA PCM** playback/capture straight through `/dev/snd/pcmC*D*{p,c}` ioctls (no alsa-lib): `/proc/asound` device enumeration, `HW_REFINE`/`HW_PARAMS`/`SW_PARAMS` negotiation (`S16_LE`/`S32_LE`/`FLOAT_LE`, channels, rate, period size/count, reported actual config), `WRITEI`/`READI_FRAMES` with `-EPIPE`/`-ESTRPIPE` xrun recovery and counters, EBUSY sound-server diagnostics; real-time `AudioStream` thread fed by a lock-free SPSC `std.ring.ByteRing` or a pure per-period callback (no heap/locks per period after `start`); opt-in best-effort `AudioStream.request_realtime(priority, lock_memory)` asks the audio thread for `SCHED_FIFO` (+`SCHED_RESET_ON_FORK`, priority clamped 1..99) and `mlockall(MCL_CURRENT)` via `std.thread` before its first transfer — `start` never fails because of it and `realtime_status() -> AudioRealtime` reports granted/locked or the errno (typically `EPERM` without `RLIMIT_RTPRIO`/`CAP_SYS_NICE`); `audio_request_realtime` applies the same request to the calling thread; clipping F32↔S16/S32 conversion; strict RIFF/WAVE codec (8/16/24/32-bit PCM, 32/64-bit float, `WAVE_FORMAT_EXTENSIBLE`) |
| `std.flac` | Pure zero-libc **FLAC** (RFC 9639): streaming `FlacDecoder` (`feed`/`decode_into`/`next_frame`) & `flac_decode` with CRC-8/CRC-16 and STREAMINFO **MD5** verification, VORBIS_COMMENT/PICTURE/SEEKTABLE metadata, all subframe types, Rice/Rice2 + escape partitions, every stereo mode, 4–32-bit, 1–8 channels, fixed & variable block sizes; `FlacEncoder`/`flac_encode` (fixed + Levinson-Durbin LPC, Rice parameter search, stereo decorrelation, levels 0–8, tags); interleaved little-endian integer PCM + `FlacFormat` |
| `std.quic` | `QuicClient.connect_verified_ipv4` checks the server certificate chain, hostname, negotiated ALPN and Finished. `QuicStreamListener.bind_ipv4` takes an Ed25519 identity and ALPN configuration. Its first successful `accept` transfers the socket to a `QuicStreamConnection`. Both roles use TLS 1.3 with X25519 and AES-128-GCM. Each endpoint can initiate up to eight bidirectional streams per connection, subject to peer credit. `open_bidi_stream` reserves a stream ID and its first `write_stream` announces it to the peer. `read_stream` reads a specific ID and `read_any` returns the next ready stream with its ID, ordered bytes, offset and FIN flag. The `write_all` and `read` methods use stream 0. Writes wait for acknowledgments. Blocking calls take timeouts in milliseconds. Receive windows start at 4,096 bytes per stream and 8,192 bytes per connection. Up to four data packets can be in flight. Authenticated sockets rotate AES-128-GCM 1-RTT keys after 2²² packets when eligible and stop at 2²³ packets per key. Either peer can initiate with `update_keys()`. A later local update waits for a current-phase acknowledgment and three probe timeouts. The receiver accepts reordered previous-key packets for up to three probe timeouts after a transition. The datagram APIs expose `QuicClientHandshake`, `QuicServerHandshake`, 1-RTT packet keys and the next send packet number. `QuicServerInitial` collects and acknowledges reordered or duplicated ClientHello fragments across tokenless v1 Initial datagrams, up to a 65,535-byte TLS body. The client splits ClientHello CRYPTO across padded Initial datagrams and uses peer ACK ranges to advance its eight-packet window. The blocking socket drives this automatically. Datagram callers send `initial_packet`, drain `next_initial()` until it yields `none` after each send flight or received datagram, and call `probe()` on a retransmission timeout. A Retry restarts CRYPTO at offset zero with the token and fresh packet numbers. The experimental `QuicClient.connect_ipv4` and `QuicServer.accept` use a custom unauthenticated handshake and are restricted to IPv4 loopback. |
| `std.mail` | The mail library includes RFC 5322/MIME, SMTP, and IMAP4rev1. SMTP STARTTLS uses the shared TLS 1.3 verifier. Use `starttls(server_name)` for system trust or `starttls_with_config(cfg)` for a private CA. SMTP and IMAP password authentication requires TLS by default. The `*_allow_cleartext` methods opt into password authentication over plain TCP for a single call. |

`std.vulkan` is not zero-libc. It loads the system Vulkan loader (`libvulkan.so.1`) with `std.ffi.DynLib`, so programs build with `--link-c` (x86-64 Linux; other targets can `--emit-obj` and link with a C toolchain). Only `vkGetInstanceProcAddr` comes from `dlsym`; other entry points come from `vkGetInstanceProcAddr`/`vkGetDeviceProcAddr`. The `Vk*` structs mirror the LP64 C ABI of `vulkan_core.h`, and `tests/test_vulkan.py` checks every field offset against the Khronos headers with gcc. The module provides `Instance` (validation layer and debug-utils messenger), `PhysicalDevice`, and a `Device` with one queue and a first-fit suballocator (64 MiB blocks, or 16 MiB on heaps under 1 GiB; host-visible blocks stay mapped). It also covers `Buffer`, `GpuImage`, shader modules from SPIR-V words or bytes, descriptor sets, compute pipelines, and graphics pipelines using dynamic rendering. Command buffers, fences and semaphores are included. Each object holds a reference to its device or instance record, so handles are destroyed in a valid order regardless of drop order. Only `Swapchain` waits for the GPU on drop. Call `device.wait_idle()` before dropping other objects that may still be in use. `WaylandWindow` opens an `xdg_toplevel` through `libwayland-client.so.0`. That is required because `VK_KHR_wayland_surface` needs a libwayland `wl_display*`, which `std.wayland` does not provide. `Instance.create_wayland_surface` and `Swapchain` (FIFO/MAILBOX, recreate on resize or `OUT_OF_DATE`) present to that window. Errors are `VkError`; `is_unavailable()` reports a missing loader, driver or compositor. `tools/spirv_to_sweat.swt` embeds SPIR-V as Sweat modules. The triangle and Sweat UI ship these modules and build independently of the [reference shader fixtures](tests/fixtures/shaders/README.md). Limitations: there is one queue and the refcounts are not thread-safe. Windows use xdg-shell v1 with no input or decorations, and run only on Linux with a Wayland compositor that accepts linux-dmabuf Vulkan clients. There is no XCB, Win32 or Metal surface.

On Linux filesystems that support open-file-description locks, `std.sqlite` coordinates with stock SQLite on both rollback-journal and WAL-mode databases. Deferred transactions keep a shared lock from their first database read. `BEGIN IMMEDIATE` reserves a writer and `BEGIN EXCLUSIVE` also excludes readers. A busy explicit commit keeps the transaction active for retry or rollback. Close clients built with older Sweat compilers before switching lock implementations. `PRAGMA journal_mode=WAL` switches a database to SQLite v3007000 write-ahead logging (header bytes 18–19 set to `2, 2`) backed by `-wal` frame chains and memory-mapped 32 KiB `-shm` wal-index regions (`iVersion=3007000`, dual checksummed 48-byte headers, `WalCkptInfo`, 8192-slot `aHash` tables, and `fcntl` OFD byte-range locks on bytes 120–128). Concurrent readers hold `WAL_READ_LOCK(0..4)` snapshots alongside an active writer while writers serialize on `WAL_WRITE_LOCK`, validate snapshot freshness, sync per `PRAGMA synchronous`, and publish committed frames atomically. Automatic recovery rebuilds `-shm` under exclusive recovery locks from the valid `-wal` checksum chain and discards torn uncommitted tails; `ROLLBACK` and `SAVEPOINT` rollbacks discard uncommitted dirty pages without writing frames. `PRAGMA wal_checkpoint(PASSIVE|FULL|RESTART|TRUNCATE)` and `Db.wal_checkpoint` return `(busy, log, checkpointed)` / `(log, checkpointed)` counts (`-1, -1` outside WAL mode), respecting active reader marks, with `RESTART`/`TRUNCATE` resetting salt and index when idle and `PRAGMA wal_autocheckpoint` (default 1000) triggering passive checkpoints after commit. `backup_to` reads committed WAL frames directly, `PRAGMA journal_mode=DELETE` checkpoints and unlinks `-wal`/`-shm` before switching header bytes 18–19 back to `1, 1`, and clean close of the last attached connection checkpoints and removes sidecars. When a child rollback journal names a super-journal, Sweat uses its presence to determine whether to restore that database. Other participating databases recover independently on open. An unreferenced super-journal can remain on disk after all participants recover.

The default constraint action rolls back the failed statement and preserves earlier statements in an explicit transaction. `OR FAIL` retains completed rows of the statement. `OR ROLLBACK` cancels the transaction. An error during journal cleanup closes the handle. Reopen the database to recover the last durable commit.

`VACUUM` runs outside explicit transactions. For a writable rollback-mode file it rebuilds into a private temporary file in the database directory, then journals and replaces the contents of the original inode. Allow space in that directory for both the compacted database and the rollback journal. The rebuild uses bounded page caches, with additional memory for page metadata and the current record. An in-memory database rebuilds into a second memory pager and exchanges page tables on success. `ALTER TABLE ... RENAME TO` updates table and index definitions, foreign-key references and sequence metadata. Table renames update nested and correlated SELECTs, compound queries and common table expressions in supported views and triggers. A rename that would capture a name or change an implicit output column can fail and roll back.

`WITHOUT ROWID` tables store records in primary-key order. Ordinary SELECTs can read these tables alongside rowid tables in one database, including records on internal pages, overflow values and defaults added by ALTER TABLE. A declared column named `rowid` is available by its name. Sweat supports INSERT, UPDATE, DELETE and supported UPSERT forms, including primary-key updates and secondary unique indexes. Equality predicates on consecutive leading primary-key columns with compatible collations seek to the first matching record. The scan stops at the end of that prefix or when LIMIT is satisfied. A constraint on the entire primary key locates at most one record. `VACUUM` preserves these primary trees and their secondary indexes.

SQL date and time functions resolve the process timezone for the `localtime` and `utc` modifiers. Each database connection caches the first successfully loaded zone. The default comes from `/etc/localtime`. The `TZ` environment variable can select a zoneinfo name, a TZif file or an explicit POSIX rule, and `TZDIR` can select the zoneinfo directory. Stored CHECK and index expressions reject nondeterministic timezone conversions when evaluated.

Automatic indexes follow constraint declaration order. For a verified older Sweat rowid-table layout, a subsequent DML or DDL statement can rebuild the affected indexes in its journal. Rollback restores the original layout. AUTOINCREMENT uses the persistent sqlite_sequence table. On the first write to a database created by an older Sweat release without sqlite_sequence, Sweat seeds each sequence from the largest ID still in its table. Earlier deleted IDs cannot be reconstructed. Ordinary rowid tables enforce column and table CHECK constraints on INSERT, UPDATE and UPSERT. Numeric zero fails a check and NULL passes. Adding a column with a CHECK validates existing rows. The checker supports SQL operators and the scalar functions abs, length, octet_length, typeof, hex, lower, upper, sign, quote, unicode, char, round, zeroblob, printf, format, likely, unlikely, likelihood, ifnull, nullif, instr, coalesce, min, max, trim, ltrim, rtrim, replace, substr, substring and the short-circuiting iif/if forms. Tables with unsupported CHECK functions remain readable. Sweat maintains supported unique, expression and partial indexes during writes and applies the declared affinity and collation. Partial predicates can combine comparisons and NULL tests with AND and OR. Expression indexes support the scalar functions listed for CHECK constraints, arithmetic and bit shifts, CAST, COLLATE, CASE, IN and BETWEEN. When Sweat cannot maintain a schema object, it reports an error on the affected write.

`PRAGMA foreign_keys=ON` enables foreign keys on that connection, including composite keys on rowid and WITHOUT ROWID tables. Both UPDATE and DELETE support NO ACTION, RESTRICT, CASCADE, SET NULL, and SET DEFAULT. A constraint declared DEFERRABLE INITIALLY DEFERRED is checked at COMMIT, and `PRAGMA defer_foreign_keys=ON` defers all foreign keys until the current transaction ends. A failed deferred COMMIT leaves the transaction open for repair or rollback.

A row trigger can run `BEFORE` or `AFTER` an `INSERT`, `UPDATE [OF column, …]`, or `DELETE`. Omitting the timing selects BEFORE. `CREATE TRIGGER [IF NOT EXISTS]` and `DROP TRIGGER [IF EXISTS]` participate in transactions. An UPDATE OF trigger fires when the SET list names one of its columns, even if the value stays the same. UPDATE exposes both `OLD.column` and `NEW.column`. INSERT exposes NEW, and DELETE exposes OLD. BEFORE triggers see the proposed values before constraint handling. Read an automatically assigned rowid in AFTER INSERT. Rowid aliases are available on rowid tables. WITHOUT ROWID tables expose their declared columns, including composite primary keys.

Triggers created by Sweat and by stock SQLite use the same execution path. An optional `WHEN` condition can use row values, literals, operators, `CASE`, casts and deterministic scalar functions. False and NULL skip the body. A body can mix multiple INSERT, UPDATE and DELETE statements on unqualified target tables. Each INSERT supplies one row through `VALUES (...)` or a `SELECT` expression list without a source or filter. In UPDATE and DELETE expressions, ordinary columns refer to the target row. `OLD.column` and `NEW.column` refer to the trigger's source row. Body UPDATE and DELETE support a target alias and an optional WHERE clause. Each action inherits the outer statement's conflict policy. SQL date/time functions and CURRENT_DATE, CURRENT_TIME and CURRENT_TIMESTAMP share one clock reading across the statement's rows, subqueries and triggers. Executing a reset prepared statement takes a fresh reading. Multiple triggers can watch the same table. The UPDATE branch of an UPSERT and rows changed by foreign-key actions fire the corresponding triggers.

`INSTEAD OF`, chained or recursive user triggers, subqueries, body-specific conflict clauses, and body RETURNING clauses remain unsupported. Sweat rejects creation of unsupported programs. Tables with unsupported triggers from a stock database remain readable and reject writes until those triggers are dropped.

Sweat can read and back up auto-vacuum databases and files with reserved per-page data. Use stock SQLite to modify those files. An existing rollback-mode backup destination keeps its inode and permissions. Idle clients can stay open and see the new schema on their next transaction. An active reader or writer can cause the backup to return SQLITE_BUSY. A destination must have one filename and be distinct from its source.

After a disk I/O error during commit, reopen the database and check the transaction outcome before retrying. Recovery uses the retained journal when available. An error syncing the directory after journal removal can be reported after the new data is already visible. `Db.backup_to` creates new backup files with mode `0600` and journals changes to existing SQLite destinations.

```sweat2
@forbid(unsafe)
@deny(unused_must_use)
module app

use std.pqc (blake3_256, chacha20poly1305_encrypt)

@derive(ZeroizeOnDrop, Binary)
struct SealedKey {
  id: U64
  key: Bytes
}
```




