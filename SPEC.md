# Sweat language specification

Alpha 1.1 (1.1.2). The self-hosted compiler lives in [compiler/](compiler/). Language and library compatibility may change during the preview.

The language name is Sweat. Source files use `.swt`. The command is `sweat`, the cache directory is `.sweat/`, the manifest is `sweat.json`, and the lockfile is `sweat.lock`. Symbols use the prefix `_SW`.

The license of an implementation, and of this text, is MIT (SPDX `MIT`). The text is [`LICENSE`](LICENSE). "Sweat" and `sweat.sh` are trademarks of Tase Technologies (see [`TRADEMARK.md`](TRADEMARK.md)). Copyright (c) 2026 Tase Technologies.

This document is normative for lexing, semantics, canonical form, and compiler obligations. Concrete syntax over tokens is normative in [`docs/grammar.lark`](docs/grammar.lark), copied in section 8. Diagnostic JSON is normative in [`docs/diagnostics.md`](docs/diagnostics.md). An example in a `sweat` block that does not parse with that grammar is a bug in the draft.

**Must**, **must not**, and **may** constrain a conforming implementation.

## 1. Goals

Sweat has three readers of one source file: a person, an agent writing the next edit, and a compiler that checks the edit and runs it without a garbage collector.

1. A person can read a function cold. The surface is functions, structs, enums, `if`, `match`, and braces.
2. An agent can emit it under a constrained decoder. The token grammar is context-free. Every construct has one canonical formatting. Keywords are short. Programmers do not write statement terminators.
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
- Subtyping, except `Never` coercing to any type, and a static string literal coercing to `String`.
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

Type arguments use square brackets, never angle brackets, so `<` stays a comparison. Explicit type application is a dot before the brackets: `List.empty.[Int]()`. Indexing stays `xs[i]`. Parameter types and the return type are required on `fn` items. Types of locals are inferred. `!` binds tighter than `==` and looser than a call chain, so `!xs.at(i).eq(item)` means `!(xs.at(i).eq(item))`.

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
as assert async break const continue default dyn effect else ensures
enum example export extern fail fails fn for if impl in inout io let
loop match module pass pkg pub ref requires resource return scope select
self Self spawn struct test trait type unsafe use var where while with
true false
```

`pass` is reserved and has no production. A leftover `pass` is a parse error, not a binding. Empty blocks are `{}`.

`pkg` is a keyword. It appears in `pub(pkg)`.

`io` is a keyword and a path segment, so `std.io` and the effect `io` are both written `io`. No other keyword is a path segment. `Self` is a path segment. `self` is only the method receiver.

`old` and `result` are keywords only while the lexer is inside an `ensures` condition (section 6.3). Everywhere else they are ordinary identifiers.

There is no raw-identifier escape. A keyword cannot be a name. `io` and `Self` are path segments, never names: a declaration, field, variant, parameter, binding, or import alias named `io` or `Self` is `E0205`. The grammar writes every such name as `IDENT` and keeps `path_seg` for paths, postfix `.name`, and effects. There is no `move` keyword.

### 5.4 Literals

**Integers.** Decimal, `0x` hex, or `0b` binary. Underscores may separate digits but do not change the value. A suffix selects the type: `i8 i16 i32 i64 u8 u16 u32 u64 usize isize`. Unsuffixed integers take the expected integer type, or `Int` if there is none. `Int` is signed 64-bit. `I64` is the same type. The formatter does not rewrite one spelling into the other. Canonical form in examples is `Int`, with no underscores, a lowercase prefix and suffix, and no leading zeros on a decimal except the number 0. A suffix is omitted when the type is `Int`.

**Floats.** Digits, a dot, and at least one digit, optionally an exponent `e` / `E` with an optional sign. A dot followed by a second dot is the start of `..`, not a float. A dot followed by a non-digit is a field access, not a float. Suffix `f32` or `f64`; default `F64`. Canonical floats are decimal, with a digit on both sides of the dot, using `e` not `E` when an exponent is required to be exact. A value that is not exactly representable in decimal in a short spelling keeps the user's digits; the formatter must not "prettify" `0.1` into another numeral.

**Characters.** `'a'`, with escapes `\n \r \t \\ \' \0` and `\u{hex}` of 1 to 6 hex digits naming a Unicode scalar that is not a surrogate. An unknown escape is `E0004`. An unclosed literal is `E0007`.

**Strings.** `"..."` with escapes `\n \r \t \\ \" \0` and the same `\u{...}` form. A raw string is one or more `#`, then `"`, then bytes, then `"`, then the same number of `#`. Raw strings have no escapes. The canonical raw string uses the smallest hash count that does not collide with its contents. A byte string is `b` followed by either form of string; its type is `Bytes`.

**Unit and booleans.** `()` is the unit value. `true` and `false` are keywords.

**Hashes in source.** A content hash is a string literal of 64 lowercase hex digits in `use "<hex>" as name`. A `#` character that does not open a raw string is `E0005`. It is reserved so a later draft can add a hash sigil without breaking ASCII identifiers.

### 5.5 Operators and delimiters

```
( ) { } [ ] , . : = -> ?
+ - * / %
== != < <= > >=
&& || ! & | ^ << >>
+= -= *= /= %=
.. ..=
```

The character `;` is the token `TYPESEMI`. It is legal only inside `[T; N]`. A `;` used as a statement terminator does not parse.

`+` is not a prefix. `-` and `!` are prefixes. Comparisons do not chain: `a < b < c` does not parse (`E0210`). `spawn` is a prefix and binds tighter than `+`, so `spawn a + b` is `(spawn a) + b`.

## 6. Lexing and statement terminators

Programmers never write statement terminators. The lexer inserts `SEMI`. It is a deterministic scan: one integer for the depth of `()` and `[]`, and a stack of the depths at which `{` was opened. It does not call the parser. The parser's grammar over those tokens is context-free (section 8). `{}` do not change the parenthesis depth. Indentation is not a token.

### 6.1 Brackets and braces

- `(` and `[` increment parenthesis depth. `)` and `]` decrement it. A negative depth is `E0204`.
- `{` pushes the current parenthesis depth. `}` pops it, after the semicolon rule below.
- A newline inside a string or character literal is part of the literal. Canonical formatted strings do not contain raw newlines unless the literal is raw.
- A newline inside a block comment is not a line ending for `SEMI`.

### 6.2 Where `SEMI` is inserted

The file itself is treated as a block opened at parenthesis depth 0.

At a newline, and also immediately before `}`:

- If the current line has produced a token other than `DOC`, and
- the parenthesis depth equals the depth recorded for the current brace block, and
- the last token is not `{`, `}`, or `SEMI`,

emit `SEMI`.

Consequences:

- A newline after a finished statement emits `SEMI`. `}` on its own line does not need a semicolon before it, because the previous line already ended.
- A one-line block `{ 1 }` also parses: the lexer emits `SEMI` before that `}`. Canonical form still puts `}` on its own line. Both parse. `sweat fmt` prints the multiline form.
- `{}` emits no `SEMI`. The last token is `{`.
- A newline inside `()` or `[]` does not emit `SEMI` while the depth is above the enclosing block. Argument lists break across lines.
- A `{` that opens inside parentheses, such as a closure argument, records that deeper parenthesis depth. Statements inside the braces still terminate. The surrounding call stays open.

Blank lines and comment-only lines do not emit `SEMI`. There is no implicit line continuation past an operator: a trailing `+` at depth 0 ends the statement, and the next line does not parse as a continuation.

A compound statement (`if`, `match`, `while`, `for`, `loop`, `scope`, `with`, `select`, `unsafe`, and a block closure used as a statement) ends at its closing `}` and has no `SEMI` after it. The grammar is a concatenation of `simple SEMI` and `compound`, not a separator between all statements.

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

`if`, `match`, `loop`, `scope`, `with`, `select`, and `unsafe` are statements or right-hand sides, not arguments. A closure is an argument. Bind any other compound, then pass the name. The diagnostic `E0220` offers that extraction as a fix. It is not machine-applicable, because it introduces a name.

## 7. Canonical form

`sweat fmt` prints the canonical form. It parses. It does not typecheck. It does not rewrite a function call into a method call, and it does not rewrite `I64` into `Int` or the reverse. Formatting is idempotent. Interface hashes and body hashes are computed on canonical form (section 19.3).

- Line ending LF, no trailing space, final newline at end of file.
- The opening `{` is the last token on the header line.
- The matching `}` is on its own line, except the forms `} else {` and `} else if`, which occupy one line.
- Indent is exactly two spaces per brace level. The parser ignores a different indent; the formatter does not.
- One statement per line. A compound statement uses the shapes in the tour.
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
// Programmers do not write statement terminators. The lexer inserts SEMI.
// The character ";" is the token TYPESEMI and is legal only in [T; N].
//
// file is a program. snippet is the entry the spec checker uses for tests.

start: file

file: module_decl? import_decl* item*
snippet: module_decl? import_decl* (item | stmt)+

module_decl: DOC* MODULE path SEMI
import_decl: DOC* vis? USE import_spec SEMI
import_spec: path AS IDENT
           | path LPAR import_name (COMMA import_name)* COMMA? RPAR
           | path
           | STRING AS IDENT
import_name: path_seg (AS IDENT)?

attr: AT path_seg LPAR (STRING | path_seg (COMMA path_seg)* COMMA?)? RPAR SEMI?
item: DOC* attr* (test_item | export_item | extern_item | vis? item_body)
item_body: fn_item
         | struct_item
         | error_item
         | enum_item
         | trait_item
         | impl_item
         | type_item
         | type_function
         | const_item
         | param_item

vis: PUB (LPAR PKG RPAR)?

fn_item: fn_sig fn_body
fn_sig: FN IDENT type_params? (LPAR params? RPAR)? effects? (ARROW type)? where_clause?
fn_body: LBRACE contract* stmt* RBRACE

test_item: TEST STRING block
export_item: EXPORT STRING? fn_sig fn_body

struct_item: RESOURCE? STRUCT IDENT type_params? where_clause? LBRACE struct_member* RBRACE
error_item: IDENT IDENT type_params? where_clause? (LBRACE struct_member* RBRACE | SEMI)
struct_member: DOC* attr* vis? fn_item
             | field
field: DOC* vis? IDENT COLON type SEMI

enum_item: RESOURCE? ENUM IDENT type_params? where_clause? LBRACE variant* RBRACE
variant: DOC* IDENT (LPAR variant_fields RPAR)? SEMI
variant_fields: named_fields | type_list
named_fields: IDENT COLON type (COMMA IDENT COLON type)* COMMA?

trait_item: UNSAFE? TRAIT IDENT type_params? (COLON bounds)? where_clause? LBRACE trait_member* RBRACE
trait_member: DOC* vis? assoc_type
            | DOC* vis? fn_sig (SEMI | fn_body)
assoc_type: TYPE IDENT (EQ type)? SEMI

impl_item: UNSAFE? IMPL type_params? impl_head LBRACE impl_member* RBRACE
impl_head: type FOR type where_clause?
         | type where_clause?
impl_member: DOC* vis? assoc_type
           | DOC* vis? fn_sig fn_body

type_item: TYPE IDENT type_params? EQ type SEMI
type_function: COMPTIME FN IDENT LPAR type_input (COMMA type_input)* COMMA? RPAR ARROW TYPE type_block
type_input: IDENT COLON TYPE
type_block: LBRACE (type | type_if) SEMI? RBRACE
type_if: IF line_expr type_block ELSE (type_block | type_if)
const_item: CONST IDENT COLON type EQ line_expr SEMI
          | CONST IDENT COLON type EQ COMPTIME (block | if_expr)
param_item: PARAM IDENT COLON type EQ line_expr (WHERE line_expr)? SEMI

extern_item: EXTERN STRING LBRACE extern_member* RBRACE
extern_member: DOC* vis? FN IDENT LPAR eparams? RPAR ARROW type SEMI
             | DOC* vis? STRUCT IDENT LBRACE field* RBRACE
eparams: eparam (COMMA eparam)* COMMA?
eparam: IDENT COLON type

type_params: LSQB type_param (COMMA type_param)* COMMA? RSQB
type_param: EFFECT IDENT
          | IDENT (COLON bounds)?
bounds: bound (PLUS bound)*
bound: path (LSQB generic_args RSQB)?
where_clause: WHERE where_pred (COMMA where_pred)* COMMA?
where_pred: type COLON bounds

params: param (COMMA param)* COMMA?
param: (REF | INOUT)? (SELF | IDENT COLON type)

effects: effect+
effect: UNSAFE | ASYNC | FAILS type | path_seg

type: fn_type | atom_type
    | AT TYPE_OF LPAR line_expr RPAR
    | AT FIELD_TYPE LPAR type COMMA field_key RPAR
field_key: STRING | IDENT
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
path_seg: IDENT | IO | CAPSELF

contract: REQUIRES line_expr SEMI
        | ENSURES line_expr SEMI
        | EXAMPLE line_expr SEMI
        | EXAMPLE block

block: LBRACE stmt* RBRACE
stmt: let_line
    | let_closure
    | let_compound
    | var_line
    | var_closure
    | var_compound
    | RETURN SEMI
    | RETURN line_expr SEMI
    | RETURN closure_line SEMI
    | RETURN compound
    | FAIL line_expr SEMI
    | FAIL compound
    | BREAK SEMI
    | BREAK line_expr SEMI
    | CONTINUE SEMI
    | ASSERT line_expr SEMI
    | line_expr assign_tail? SEMI
    | compound

assign_tail: assign_op line_expr
assign_op: EQ | PLUSEQ | MINUSEQ | STAREQ | SLASHEQ | PERCENTEQ

let_line: LET pattern type_ann? EQ line_expr SEMI
let_closure: LET pattern type_ann? EQ closure_line SEMI
let_compound: LET pattern type_ann? EQ compound
var_line: VAR IDENT type_ann? EQ line_expr SEMI
var_closure: VAR IDENT type_ann? EQ closure_line SEMI
var_compound: VAR IDENT type_ann? EQ compound
type_ann: COLON type

compound: if_expr
        | COMPTIME if_expr
        | COMPTIME FOR IDENT IN AT name_query block
        | COMPTIME block
        | match_expr
        | while_expr
        | for_expr
        | loop_expr
        | scope_expr
        | with_expr
        | select_expr
        | unsafe_expr
        | closure_block

if_expr: IF line_expr block else_clause?
       | IF LET pattern EQ line_expr block else_clause?
else_clause: ELSE if_expr
           | ELSE block

match_expr: MATCH line_expr LBRACE arm+ RBRACE
arm: pattern (IF line_expr)? block

while_expr: WHILE line_expr block
          | WHILE LET pattern EQ line_expr block
for_expr: FOR pattern IN line_expr block
loop_expr: LOOP block
scope_expr: SCOPE block
with_expr: WITH line_expr AS pattern block
unsafe_expr: UNSAFE block
select_expr: SELECT LBRACE select_arm+ RBRACE
select_arm: DEFAULT block
           | pattern EQ line_expr block
           | line_expr block

closure_line: FN LPAR cparams? RPAR line_expr
closure_block: FN LPAR cparams? RPAR closure_head block
closure_head: effects ARROW type
            | ARROW type
            |
cparams: cparam (COMMA cparam)* COMMA?
cparam: (REF | INOUT)? IDENT (COLON type)?

line_expr: or_expr (ELSE (block | line_expr))?
or_expr: and_expr (OROR and_expr)*
and_expr: cmp_expr (ANDAND cmp_expr)*
cmp_expr: range_expr cmp_tail?
cmp_tail: cmp_op range_expr
cmp_op: EQEQ | BANGEQ | LT | LE | GT | GE
range_expr: bit_or range_tail?
range_tail: (DOTDOT | DOTDOTEQ) bit_or
bit_or: bit_xor (PIPE bit_xor)*
bit_xor: bit_and (CARET bit_and)*
bit_and: shift (AMP shift)*
shift: add (shift_op add)*
shift_op: LSHIFT | RSHIFT
add: mul (add_op mul)*
add_op: PLUS | MINUS
mul: prefix (mul_op prefix)*
mul_op: STAR | SLASH | PERCENT
prefix: BANG prefix
      | MINUS prefix
      | REF prefix
      | SPAWN prefix
      | postfix
postfix: atom post_op*
post_op: LPAR args? RPAR
       | LSQB line_expr RSQB
       | DOT path_seg
       | DOT LSQB generic_args RSQB
       | QMARK

atom: path_seg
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
    | LPAR RPAR
    | LPAR INOUT place RPAR
    | LPAR line_expr RPAR
    | LPAR line_expr COMMA line_expr (COMMA line_expr)* COMMA? RPAR
    | array_lit
    | RESULT
    | OLD LPAR line_expr RPAR

literal: INT | FLOAT | STRING | CHAR | BYTES | TRUE | FALSE
array_lit: LSQB (line_expr (COMMA line_expr)* COMMA?)? RSQB
place: place_atom (LSQB line_expr RSQB | DOT path_seg)*
place_atom: path_seg | SELF | LPAR place RPAR

args: arg (COMMA arg)* COMMA?
    | DOTDOT arg_expr (COMMA named_arg)+ COMMA?
arg: named_arg | positional_arg
named_arg: IDENT COLON arg_expr
positional_arg: INOUT? arg_expr
arg_expr: closure_block | closure_line | line_expr

pattern: or_pat
or_pat: cons_pat (PIPE cons_pat)*
cons_pat: DOT IDENT (LPAR pat_args RPAR)?
        | literal
        | MINUS INT
        | IDENT
        | LPAR pattern COMMA pattern (COMMA pattern)* COMMA? RPAR
        | LPAR pattern RPAR
pat_args: named_pats | pos_pats
named_pats: IDENT COLON pattern (COMMA IDENT COLON pattern)* COMMA?
pos_pats: pattern (COMMA pattern)* COMMA?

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
ASYNC: "async"
IO: "io"
// Contextual after function-type parameters and before a parenthesized cleanup effect.
DROPS: "drops"
FAILS: "fails"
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
PLUSEQ: "+="
MINUSEQ: "-="
STAREQ: "*="
SLASHEQ: "/="
PERCENTEQ: "%="
DOT: "."
DOTDOT: ".."
DOTDOTEQ: "..="
QMARK: "?"
COLON: ":"
COMMA: ","
LPAR: "("
RPAR: ")"
LBRACE: "{"
RBRACE: "}"
LSQB: "["
RSQB: "]"
AT: "@"
// Contextual tokens after @, or before a compile-time block or branch.
COMPTIME: "comptime"
PARAM: "param"
TYPE_OF: "type_of"
FIELD_TYPE: "field_type"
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
REFLECT: "size_of" | "align_of" | "field_count" | "type_name" | "layout_hash"
```

Two notes on reading the grammar:

- `select_arm` has two forms, `pattern EQ line_expr block` and `line_expr block`. They share prefixes such as literals, names, and parenthesized lists, so an LR(1) or LL(1) parser cannot pick one from the next token. Earley parses the grammar as written. The self-hosted parser scans ahead at bracket depth 0: an `EQ` before the next `{`, `}`, or `SEMI` selects the receive form. A rewrite of `select_arm` into LR(1) form would obscure the rule, so the grammar keeps it.
- The terminals `INT`, `FLOAT`, `STRING`, `CHAR`, and `BYTES` are illustrative. They omit hex and binary integers, suffixes, escapes, and raw strings. Section 5.4 and the lexer in section 6 define the real tokens.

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

`Int` is the spelling examples use. `I64` remains available so an `extern` struct can say the width. They are not two types. The formatter, which does not typecheck, leaves whichever spelling the file used. For larger values, [packages/numeric](packages/numeric/README.md) provides the bounded `BigInt` library type.

`Int.min` and `Int.max` exist, as do `min` and `max` on every sized integer spelling. They are constants, so `abs` can reject `Int.min` without writing a literal that does not fit.

Integer overflow, division by zero, and a shift whose count is not in `0 .. bitwidth` trap in debug and in release. `wrapping_add` and the other `wrapping_*` methods do not trap. `unsafe` intrinsics `std.rt.unchecked_add` and friends exist for code that has already proved the operation cannot overflow. Silent wrap is not the default. A release build must not change the meaning of `+`.

Indexing a `List` or an array with `xs[i]` traps when `i` is out of range, in debug and in release. `xs.get(i)` returns `Option`. Bounds checks are not a contract. The optimizer may delete one only when it proves the index is in range, including by using a `requires` that is actually checked on that path. It must not delete one because of `--assume-requires`.

`String` has no integer indexing. `s.bytes()` and `s.chars()` are iterators. Byte indexing goes through `Bytes`.

### 10.2 Products and sums

A struct is a product. An enum is a closed sum. A tuple `(A, B, C)` is an anonymous product of two or more fields. `(A)` is a parenthesized type. `()` is `Unit`. A tuple is read by destructuring, `let (a, b) = t`, or by a tuple pattern in `match`. Indexing a tuple field, `t.0`, is not supported and is `E0206`. Struct values have no destructuring pattern either: `let Point(x: a, y: b) = p` is `E0206`, so bind the value and read `p.x`. `()` is not a pattern. Bind a `Unit` value to `_`.

Fixed arrays `[T; N]` have a const integer length. `N` is a line expression the checker evaluates as a constant. There are no user-defined const-generic parameters in this draft. `[T; N]` is the only place a type depends on a number. An array literal `[e, ...]` has type `[T; N]` when every element has type `T` and `N` is the number of elements. `[]` is illegal without a type ascription: `let xs: [Int; 0] = []`. There are no varargs. A function that wants a sequence takes a `List`, a `Slice`, or an array. This draft does not provide `List.from_array` for every `N`, because that would be a user const-generic. Build a list with `List.empty()` and `push`.

```sweat
module arr

fn zeros() -> [Int; 4] {
  let xs: [Int; 0] = []
  let _ = xs
  [0, 0, 0, 0]
}
```

`Slice[T]` and `Str` are bound types (section 14). They are not stored in fields.

### 10.3 Generics

The self-hosted compiler resolves type aliases in the declaring module, including forward references. Within a generic declaration, each data or effect parameter name must be unique. An alias can have up to four parameters in total. Data parameters can have inline trait bounds. An `effect E` parameter accepts an effect row. For example, `type Flipped[A, B] = Pair[B, A]` has the layout, fields, and methods of `Pair[B, A]`. Generic functions can infer the parameters that appear in the expanded type. Use explicit arguments for parameters erased by an alias. A generic impl can use an alias that expands to a generic struct or enum. Its parameters can be reordered, repeated, or nested in named types, tuples, arrays with compile-time lengths, and callback signatures with an optional typed failure. Alias-body names resolve in the declaring module. An alias may discard arguments whose types are valid in the impl scope. Each impl parameter must still be inferable from the receiver. Alias bounds remain requirements on the underlying impl, including bounds declared in a different module. For example, `type Action[effect E] = fn(Int) E -> Int` preserves the effect of its callback. `Action[io]`, `Action[async]`, and `Action[Notice]` select individual effects. Forwarding an enclosing effect parameter preserves its entire inferred row, including an empty row. Named effects support up to four data or effect parameters in total. For example, `Outer[effect E]` can use `E` in a callback signature, and `Outer[Outer[io]]` is a distinct effect instance. Operation signatures can refer to the same effect or refer to each other through callbacks. The compiler reports `E0601` if resolving operation signatures requires more than 64 nested, distinct specializations.

A function value must preserve its failure calling convention. A callback declared with `fails E` can be passed where the same failure type is expected. Adding or removing that failure result is a type error, including inside a container or another callback signature. Generic functions and methods can infer a type parameter from a callback's failure type. An indirect call requires the callback's `io`, `async`, and named effects. A pure callback can be passed to a parameter that permits additional effects. The caller of `Thread.start` needs `io` when the submitted callback uses it. Use `Thread.start_io` when the worker owns captures whose destruction may perform I/O. Its `io` contract covers invocation and the final release of the worker environment.

The compiler reports `E0601` for a circular alias, an infinite by-value layout, or an object larger than 2,147,483,647 bytes. Recursive structs and enums can use fixed-size handles such as `Box[T]` and `List[T]`. A fixed array or repeat expression supports up to 16,777,216 elements. A repeat expression `[value; count]` requires a bitwise `Copy` element, including every field of an aggregate.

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

A function item must write every parameter type and the return type. A local `let` or `var` may omit the type. The formatter leaves it omitted. A `var` without an initial value is illegal. There is no uninitialized binding.

Inference is Hindley-Milner inside a body, with expected types pushed inward from the signature, from `let` ascriptions, and from function-parameter types. It does not invent a signature. If a local has no unique solution, the diagnostic asks for an ascription (`E0630`).

Generics are monomorphized. The debug pipeline monomorphizes and then uses the fast path. It does not type-erase to get compile speed. Each monomorph is cached by its body hash, so `List[Int]` is compiled once per package graph. Trait methods are statically dispatched through the unique impl. Dynamic dispatch is explicit: `dyn Trait` or `dyn fn(...) -> ...`.

`dyn Trait` is a structural value: a pointer to the object plus a vtable. It does not carry generic methods. It is `Send` only when the trait is a supertrait of `Send` and the concrete impl is `Send`. `dyn fn(A) e -> B` is an escaping closure (section 14.6).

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

`if let pattern = expr` and `while let pattern = expr` exist so a refutable pattern does not need a one-arm `match`. `let` and `var` patterns must be irrefutable (`E0902`).

`match` is exhaustive (`E0901`). Guards (`pattern if expr`) do not count toward exhaustiveness. Arm order is the order tested. The first success wins. Integer and string patterns need `_` or an explicit finite cover the checker can see. This draft only requires the checker to prove exhaustiveness for enums, `Bool`, and tuples and structs built from those. A `match` on `Int` without `_` is `E0901`.

`while` and `for` have type `Unit`. `loop` has type `Never` when it contains no `break`, type `Unit` when every `break` is bare, and the type of the break expressions when any `break` carries a value. Mixing bare `break` and `break expr` in one loop is `E0904`. `break` and `continue` target the innermost `loop`, `while`, or `for`, not `match` or `scope`.

The self-hosted compiler accepts `for x in [1, 2, 3] { ... }` and loops over named fixed arrays. It evaluates the sequence once and borrows it for the loop. Elements bind in index order, with the same irrefutable patterns and sharing rules as `List` iteration. An empty array runs the body zero times. Mutation through the borrowed place is `E1048`, and copying a resource element is `E1044`. The compiler uses the array length directly and needs no intermediate list. The macOS, Windows and UEFI backends currently require elements with a copyable layout for this loop.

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

The real desugaring uses a fresh name, not `iter`, and preserves `break` and `continue` as targeting this loop. `IntoIter` and `Iterator` are lang items (section 23). Stage 0 accepts `for` only when the scrutinee is an integer range `a .. b` or `a ..= b`.

`return expr` returns success from the innermost function or closure, not from a `loop`. A bare `return` is `return ()`. `fail expr` leaves through the `fails` channel of that same function or closure. A short closure has no `return` or `fail` statement. It is a single line expression and uses `?` for failure. A block closure may `return` and `fail`.

Assignment parses as a line expression, then `=` or a compound assignment, then a line expression. The checker accepts the left side only when it is a mutable place (`E0660` otherwise). Mutable places are `var` locals, owned parameters, `inout` parameters, and fields and indexes of those. `let` locals and `ref` parameters are not mutable places. Assignment does not use the `inout` keyword. `p.x = 3`, `xs[i] = v`, and `xs[i].field = v` are assignments. The parser does not distinguish a place from any other left-hand expression.

### 12.1 `?`

`expr?` is postfix and binds tighter than prefix `!`.

- When `expr` has type `Option[T]`, `?` is legal if the enclosing function's success type is `Option[U]`. It desugars to an early `return Option.none` on `none`, and to the inner value on `some`. The inner value is what the surrounding expression sees.
- When `expr` has type `Result[T, E]`, `?` is legal if the enclosing function has `fails F` and `E: Into[F]`. On `err`, it `fail`s the converted error. On `ok`, the expression's type is `T`. A call that `fails` has type `Result`, so this is the ordinary way to propagate.
- Any other type is `E0623` unless it implements the lang-item trait `Try`, in which case it uses the `Result` rule and the `fails` channel. `Option` is not routed through `Try`, because its failure is a normal return of `none`, not a `fail`.

A function whose success type is `Option[T]` and that also `fails F` may use both forms. They are different types, so the checker does not guess. `L2201` warns when a `fails` function's success type is itself `Result`, which is almost always a nested error.

Both of these are legal repairs for a `Result` used in a function that returns `Result` as data, and therefore neither is machine-applicable (`E0622`):

- add `fails` and change the written return type to the success type
- match on `.ok` and `.err` explicitly

### 12.2 Ranges

`a .. b` is exclusive. `a ..= b` is inclusive. The type is `Range[T]` from `std.ops`, for integer `T`. Range is the only production that uses `..`, so it does not collide with floats (section 5.4).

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
| Structural | No resource fields, and not `Copy`. `String`, `List[Int]`, `Box[T]` for structural `T` | Reference-count increment (O(1) share) | Copy-on-write of that object, then in place. Nested structural fields stay shared until they themselves are written |
| Resource | Any field is a resource, or the type is `resource struct` / `resource enum`. `File`, `Task`, a `List` of resources | Illegal. The use moves | In place. Sharing does not exist, so the object is unique |
| Bound | `ref T`, `inout T`, `Slice[T]`, `Str`, a non-escaping `fn(...)`, a `with` guard | Not a value that is copied. The borrow is reborrowed only for a call that does not store it | `inout` is exclusive |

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
- Returning one is `E1042`. Storing one in a struct, enum, `List`, or `dyn` value is `E1042`. Capturing one in `spawn` or in a `dyn fn` is `E1042`.
- A second-class `fn(...)` parameter (no `dyn`) is itself bound. The callee may call it and may not store it or return it. The closure may capture local `ref` and `inout` bindings, because the call ends before those bindings do.
- The checker is intraprocedural plus this signature rule. It does not infer lifetimes. It rejects any program where a bound value would have to be named in a return type or a field. Revisit lifetimes only if writing Stage 1 shows that owned values, callbacks, and writing through a place are not enough.

`inout` is not a general expression prefix. It appears in exactly two places: immediately before an argument place, and inside `(inout place)` so a method can be called on that place.

- `inc(inout n)` marks the argument.
- `(inout p).translate(3, 4)` marks the receiver. `inout p.translate` is not a form in the grammar.
- A call that omits `inout` on an `inout` parameter is `E1049`. The fix that inserts the keyword is machine-applicable.
- `p.manhattan()` takes `ref self` with no keyword at the call.
- `let r = ref xs` creates a local bound name. `r` dies at the end of the block, and `xs` cannot be moved or passed `inout` while `r` is live (`E1048`).

A call may borrow distinct direct fields of one inline struct separately. For example, `panel.controls.refresh(inout panel.children)` can take an exclusive receiver and a second exclusive argument. The same field twice, a field and its parent, and projections through boxes or collection indexes retain the shared-root restriction.

Arguments are evaluated left to right into temporaries. An `inout` argument records its place during that walk and does not start the exclusive borrow until every argument has been evaluated. Borrows are then taken left to right. A structural `inout` place is made unique with the copy-on-write rule at that moment. Then the call runs.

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

Interior pointers are not returned. The pattern that would return a borrow of an element is one of:

- `xs.at(i)`, which returns `T` by copy or by structural share
- `xs.get(i)`, which returns `Option[T]`
- a non-escaping callback, `xs.with(i, fn(ref elem) elem.len())`
- an assignment into the place, `xs[i] = v`

`Slice[T]` is produced only as a bound parameter or as the binding of `with`. `fn head(xs: Slice[Int]) -> Int` is legal. `fn head(xs: Slice[Int]) -> Slice[Int]` is `E1042`.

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

Tasks are stackful. Each task has a fixed virtual stack of about 256 KiB. Pages are committed on first touch. A task that exceeds that stack panics. Suspend swaps stacks. The runtime does not copy a stack and does not scan one to find reference-count roots: roots are the locals the compiler already named, spilled to the task stack at the suspend. The runtime is M:N. Each OS worker has a run queue.

`async` stays in the signature even though the tasks are stackful. A later stackless implementation must accept the same source. A program with no `async` function in its reachable graph does not include the scheduler.

A function that is not `async` cannot call an `async` function. Blocking `io` inside `async` is `E0807`. The bridge is `std.task.blocking` (section 16.4).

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

Queries take hashes so a rename does not invalidate an agent's notes. The hash in `use "<hash>"` and in these arguments is the body hash unless the tool says otherwise.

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

- Write the return type and every parameter type. Omit local types when the right-hand side determines them.
- Put effects between `)` and `->`, in canonical order. Put `where` after the return type.
- Put `{` at the end of the header. Put `}` on its own line, except `} else {` and `} else if`. Indent two spaces. Do not write a statement terminator. The only `;` is the one in `[T; N]`.
- Do not write `pass` or `move`. An empty block is `{}`.
- Mark a free `inout` argument as `inc(inout n)`. Mark an `inout` receiver as `(inout p).method(...)`. Call a `ref` method as `p.method(...)`.
- Write variant patterns with a leading dot: `.some(v)`, `.none`. Write constructors outside `match` as `Option.some(x)` and `Option.none`.
- A call that `fails` has type `Result`. Propagate with `?`. Do not assume the call's type is the success type.
- Prefer `fail` and `?` over a hand-rolled `Result` return when the function is the thing that fails. Do not invent a `Cancelled` error.
- Do not return a `ref`, a `Slice`, or a guard. Return an owned value, or take a non-escaping closure.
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
  - `std.rt.syscall` with a syscall number and up to six integer arguments, effect `unsafe io`.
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

**Parsed, then rejected with `E1601`.** Generics, traits, impls, closures, `async`, `spawn`, `scope`, `select`, `with`, `fails`, `fail`, `?`, contracts, `test`, `example`, `dyn`, content-hash imports, and structural heap types (`String` operations, `List`).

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
- **Shorthand `error` declarations:** `error EmptyInput` declares a unit error struct (or `error ParseErr { line: Int }` for structured errors).
- **Inline struct methods & default struct field values:** `fn` items may appear directly inside `struct` bodies and are lowered to a companion `impl` (zero-argument methods may omit `()` and implicitly bind `ref self`). Struct fields may declare default values (`struct ServerCfg { host: String = "127.0.0.1", port: Int = 8080 }`), supporting empty, partial, and generic construction with full deterministic RC cleanup.
- **String interpolation, raw strings, & dedented multiline strings:** `"{expr}"` formats `String`, `Bytes` (lowercase hex), integers, floats, `Bool`, `Char`, and any type implementing `debug(ref self) -> String` (desugared into a balanced `O(log N)` concat tree). Raw strings (`r"..."`, `r#"..."#`, `r##"..."##`) suppress escape processing, and triple-quoted multiline strings (`"""..."""`, `r"""..."""`, `r#"""..."""#`) strip common leading indentation at lex time.
- **Checked slice syntax:** `xs[lo..hi]`, `xs[..hi]`, `xs[lo..]`, `xs[..]`, `xs[lo..=hi]`, and `xs[..=hi]` produce checked owned slices on `List[T]`, `String` (enforcing UTF-8 character boundaries), and `Bytes` with runtime bounds/boundary traps (`rc=101`) and zero heap leaks (uniformly implemented across x86-64, AArch64, and Wasm32).
- **`else` unwrap operator:** `expr else fallback` unwraps `Option[T]` or `Result[T, E]` without ceremony; `expr else { return }` supports diverging control flow.
- **Direct generic constructors & auto-borrow:** `Channel[String](4)`, `List[Int]()`, `Box[Int](42)`, and `Weak[Int]()` construct directly, and `ref`/`inout` method receivers auto-borrow at call sites.
- **Generic trait bounds, `where` clauses, default trait methods, & conditional generic impls:** inline bounds (`[T: Ord]`, `[T: Eq + Debug]`) and inline/multiline `where` clauses (`where T: Eq + Hash, U: Debug`) are statically enforced at instantiation and call sites (`E0610`), enabling bounded operators (`<`/`<=`/`>`/`>=`/`==`/`!=`, including `String` `Ord`) and trait methods inside generic bodies. Traits may provide default method implementations inherited by concrete, generic, and `dyn Trait` impls unless overridden; conditional impls (`impl[T: Debug] Debug for Wrapper[T]` and `impl[T] Debug for Boxed[T] where T: Debug`) enforce bounds recursively.
- **Custom destructors (`Drop`) & RAII `with` blocks:** user types may implement `Drop` (`fn drop(inout self)`) and optional `Enter` (`fn enter(inout self) -> H`). `Drop` types are tracked as `CLASS_RESOURCE` (propagating through structs, enums, tuples, arrays, and `List[T]` to prevent accidental duplication with `E1044`) and drop deterministically with dynamic drop-flags on scope exit, overwrite, early `return`/`?`/`fail`, and `with expr as pat { ... }` exits (including wildcards `as _`).
- **Heap indirection (`Box[T]` & `Weak[T]`):** built-in split strong/weak RC heap pointers (`Box.new`/`get`/`set`/`downgrade`/`strong_count`/`weak_count`, `Weak.empty`/`upgrade`/`strong_count`/`weak_count`) with automatic field/method deref enabling recursive structs/enums and leak-free cyclic graphs (`heap_live_count() == 0`).
- **Operator overloading & custom `Iterator`:** user types implementing `Add`, `Sub`, `Mul`, `Div`, `Rem`, `Neg`, `Eq`, or `Ord` overload `+`, `-`, `*`, `/`, `%`, unary `-`, `==`/`!=`, `<`/`<=`/`>`/`>=`, and compound `+=`/`-=`/`*=`/`/=`/`%=`; user types implementing `Iterator` (`fn next(inout self) -> Option[T]`) iterate directly via `for x in iter` and `for x in inout iter`.
- **Compile-time `@derive(Eq, Hash, Json, Debug)` on `struct`s and `enum`s:** generates structural `.eq()`, `.hash()`, RFC 8259 `.to_json()`, and `.debug()` on concrete, generic, nested, and recursive (`Box`) structs and enums.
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

- **User-defined algebraic effects & handlers:** `effect State { fn get() -> Int ... }` and generic `effect Ask[T] { fn ask() -> T }` declare algebraic effects checked statically alongside `io`/`async`/`unsafe`/`fails E` (`E0801` on unhandled `perform`, unhandled effectful calls, or coercing effectful functions/closures into pure function types). `handle { body } with Effect { fn op(args..., resume) { ... } }` executes over a demand-emitted zero-libc runtime (0 bytes when unused; O(1)-stack tail-resumptive dispatch, deep non-tail handlers, one-shot continuation enforcement, cooperative abort unwinding with deterministic RC/`Drop` cleanup, and lock-free per-TID `.bss` TLS when combined with OS threads).
- **Effect-polymorphic closures & HOFs:** closures support explicit user effects (`fn(x: Int) Log -> Int`, `fn(x: Int) Log { ... }`), body effect inference, and sound effect subtyping (`fn(T) -> U` coerces to `fn(T) Log -> U`, never vice versa). All `List` HOFs (`map`, `filter`, `fold`, `sort_by`, `any`, `all`, `find`) and user generic HOFs (`fn apply[T, U, effect E](x: T, f: fn(T) E -> U) E -> U`) propagate callback effect rows statically (`E0801` if unhandled) and unwind cleanly with 0 leaks on aborting handlers.
- **Multi-shot algebraic continuations on Linux x86-64 and AArch64 (`multishot`):** `handle { ... } with Eff multishot { ... }` supports calling `resume(...)` zero, one, or multiple times (including arbitrarily nested one-shot and `multishot` handlers) using refcounted segmented fiber-stack snapshots and exact per-call-site RC stack maps (`MsFrame`), guaranteeing 0 heap leaks, balanced `mmap`/`munmap` fiber-stack reclamation, multi-threaded per-TID TLS isolation, and runtime rejection (`rc=101`) if a live `CLASS_RESOURCE` (`Drop`) value spans a captured multi-shot continuation. One-shot handlers remain zero-overhead and trap on double `resume`.
- **Native handler stack depth.** On x86-64 and AArch64 each `handle` runs its body on a separately `mmap`ed fiber stack: 256 KiB, demand-paged, with a 4 KiB `PROT_NONE` guard page below it (the same layout as `Thread.start` stacks). `RLIMIT_STACK` (`ulimit -s`) does not change this budget. Recursion inside a handled body therefore has about 1/32 of the depth available to unhandled code on a default 8 MiB main stack. Frames are constant per level and do not grow per `perform`/`resume`. Measured on x86-64 (debug and `--release` are equal): a 48 B frame for `descend(n - 1) + 1` gives 5,457 levels, and mutually recursive `odd`/`even` with a `String` local (128 B + 208 B per pair) gives 1,558 levels. AArch64 gives 5,455 and 1,721 levels. A non-tail `resume(v) + k` nests the next operation clause on the caller's stack, which grows with `RLIMIT_STACK` (about 144 B per operation on x86-64). Overflowing a fiber hits its guard page and the process dies with `SIGSEGV`. This is the same policy as ordinary stack overflow in Sweat. There is no `sigaltstack` handler that converts an overflow into a panic. Use iteration, or an explicit work list, for recursion depths above about 1,500 levels inside a `handle`.
- A handler body and its operation clauses borrow captured locals from the enclosing scope. Reading an affine capture or passing it by reference preserves its owner. Moving it out of the capture is diagnosed as `E1048`.
- **Wasm32 continuations.** A non-tail or repeated `resume` can cross a statically resolved, acyclic call chain. A Boolean `if` with single-expression arms can suspend in its guard or in its arms. One frame along the call chain may select among mutually exclusive suspension sites. The selected arms can perform different operations or call different functions, including paths with different depths and live values. A straight-line function can suspend in successive statements. Its direct callers may have work before and after their waiting call. The call chain may carry owned parameters and locals through those suspensions, including across different result types. Along a path with successive suspension sites, parameters must be owned and arguments to waiting calls must be named values or literals. Each resume restores the values live at that site and reinstalls the handler for later operations. Effects before the site run once per entry into that part of the computation. Resuming inside an arm preserves the original branch choice without evaluating the guard again. Each resume continues from the suspended operation, preserves owned locals and arguments, and runs the remaining statements once. On a path with one suspension per frame, a `ref` or `inout` parameter may borrow a named place or an inline field. A borrow into a suspended caller points into that resume’s frame. A borrow from outside the handler retains its original address. The operation and handler may return different types. A second one-shot resume traps. Multishot capture traps before entering the clause if a live affine resource spans the suspension. A resource moved before suspension permits capture.
- Wasm32 reports `E1401` before emitting a module when a non-tail or multishot continuation requires recursion, indirect calls, several potentially suspending calls within one caller, alternative suspension sites in several frames on the same path, unsupported control flow such as loops or pattern matching, or borrowed temporaries and other intermediate values the backend cannot preserve. A one-shot tail resume uses the existing Wasm call stack. An abortive clause unwinds suspended calls and runs their cleanup.
- **Compile-time evaluation (`comptime`):** `comptime fn`, `comptime { ... }`, and `comptime <expr>` evaluate pure Sweat code (checked integer arithmetic across all widths, control flow, recursion, strings, arrays, lists, structs, tuples, enums) at compile time and fold results into zero-overhead constants (`E1302` on runtime values, `io`/`unsafe`/effects, overflow, or depth/step limits).
- **Compile-time reflection** includes `@type_name(T)`, `@size_of(T)`, `@align_of(T)`, `@field_count(T)`, `@field_names(T)` and `@layout_hash(T)`. For a visible struct field, `@field_offset(T, "name")` yields the target byte offset including padding, `@field_type(T, "name")` denotes its declared type and `@field(value, "name")` reads it under ordinary field-access rules. A quoted selector can be replaced by a comptime field binding.
- **Type functions** declare one to four compile-time type arguments with `comptime fn Larger(A: type, B: type) -> type { if @size_of(A) >= @size_of(B) { A } else { B } }`. Apply them as `Larger[U16, U64]` in type positions. Each result is a type or a conditional with a constant Bool and an explicit else branch. Type equality uses resolved type identity, including transparent aliases. Only the selected result is instantiated. No type value is stored at runtime.
- **Unevaluated types** use `@type_of(expr)` in local annotations and reflection operands. The expression is checked without running it or consuming a value. In a function signature the operand must name a preceding parameter.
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
- **`List[T]` higher-order operations:** built-in `map` (supporting fallible `fails` callbacks -> `List[Result[U, E]]`), `filter`, `fold`, `sort`, `sort_by` (stable O(n log n) merge sort, with managed working lists when a comparator can suspend), `any`, `all`, and `find` accepting first-class function references, capturing closures, and effectful callbacks across x86-64, AArch64, and Wasm32 with zero heap leaks.

### 25.4 Pure Zero-Libc Post-Quantum Cryptography, TLS 1.3, & Standard Library

All standard library modules compile directly into zero-libc static PIE binaries with zero `PT_INTERP`:

| Module | Capabilities |
| --- | --- |
| `std.collections` | Growable `Deque[T]`, min/max `BinaryHeap[T]`, ordered list bounds, binary search, partition point, sortedness and reversal |
| `std.strings` | Reusable `Builder` with a byte budget, lazy field and line cursors with half-open byte ranges |
| `std.core` | `String` (incl. `Ord` & checked UTF-8 slicing), `List[T]` (incl. 8 effect-polymorphic HOFs & checked slicing), `Bytes`, `Option[T]`, `Result[T, E]`, `Map[K, V]`, `Set[T]`, `Slice[T]` |
| `std.pqc` | Pure zero-libc FIPS 180-4 (`SHA-256`/`SHA-384`/`SHA-512`/HMAC/HKDF), FIPS 202 (`SHA3-256`/`SHA3-512`/`SHAKE-128`/`SHAKE-256`), RFC 7748 `X25519` (`x25519_shared_secret_checked`), RFC 8032 `Ed25519`, NIST SP 800-38D `AES-128-GCM` & `AES-256-GCM` (**AES-NI + PCLMULQDQ** + software fallback), FIPS 203 `ML-KEM-1024` (`mlkem1024_validate_ek`/`dk`), FIPS 204 `ML-DSA-87`, plus constant-time `ct_eq`/`ct_bytes_eq`/`ct_eq_mask`/`ct_select`/`ct_is_all_zero` & compiler-opaque 64-bit `secure_zero` |
| `std.tls`, `std.dns`, `std.url` | Pure zero-libc RFC 8446 TLS 1.3 **client & server** (`X25519`, `MLKEM1024`, `X25519MLKEM1024`, `AES-256-GCM-SHA384`, `AES-128-GCM-SHA256`, `Ed25519` & `ML-DSA-87` `CertificateVerify`, client verification of RSAE and PSS-restricted keys with RSA-PSS and SHA-256/384/512, PKCS#1 v1.5 chain signatures, and ECDSA verification with uncompressed P-256, P-384 and P-521 public keys, X.509 CA/`BasicConstraints`/`pathLen`/`Validity`/SAN/hostname/strict-DER validation), IPv4/IPv6 UDP RFC 1035 `A`/`AAAA` DNS resolver, and RFC 3986/5952 URL & IPv6 parser |
| `std.http`, `std.ws` | Pure zero-libc HTTP/1.1 & **HTTPS (TLS 1.3)** client & concurrent keep-alive server (`HttpRouter`, chunked transfer, `413`/`431` caps) and RFC 6455 **WebSockets** (`WsConn`, `ws://` & `wss://`) |
| `std.thread` | Zero-libc OS threads (`Thread.start`/`join`), `AtomicInt`, `cpu_count`, futex `SyncMutex[T]`, bounded MPMC `SyncChannel[T]`, and multi-core M:N work-stealing executor (`TaskPool`, `TaskHandle`, `EpollReactor`, `async_executor_run`, `parallel_for`) |
| `std.math` | Pure IEEE-754 math (`sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2`, `exp`, `exp2`, `ln`, `log2`, `log10`, `pow`, `sqrt` (hardware, correctly rounded), `cbrt`, `floor`, `ceil`, `round`, `trunc`, `fract`, `abs`, `min`, `max`, `clamp`, `lerp`, `copysign`, `hypot`, `sincos`, `is_nan`, `is_inf`, `PI`, `E`, `TAU`; zero `-lm`). **F32** counterparts use the `_f32` suffix (no overloading): `sin_f32` … `fma_f32`, `sincos_f32`, `PI_F32`…; F64 kernels rounded once to F32, max error ≤ 0.5001 ULP (sqrt/fma/rounding exact), bit-identical on x86-64, AArch64 and Wasm32 |
| `std.thread` | Zero-libc OS threads (`Thread.start`/`join`), `AtomicInt`, `cpu_count`, real-time scheduling (`set_realtime_priority` SCHED_FIFO/RR, `set_deadline_scheduler`, `get_scheduler`, `set_nice`, `set_cpu_affinity`/`get_cpu_affinity`, `lock_memory`, `set_current_thread_name`, `rtprio_limit`; `IoError` code 1 = EPERM when unprivileged, 38 = ENOSYS on wasm32), futex `SyncMutex[T]`, bounded MPMC `SyncChannel[T]`, and multi-core M:N work-stealing executor (`TaskPool`, `TaskHandle`, `EpollReactor`, `async_executor_run`, `parallel_for`) |
| `std.math` | Pure IEEE-754 math (`sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2`, `exp`, `ln`, `log2`, `log10`, `pow`, `sqrt`, `cbrt`, `floor`, `ceil`, `round`, `trunc`, `abs`, `min`, `max`, `hypot`, `is_nan`, `is_inf`, `PI`, `E`, `TAU`; zero `-lm`) |
| `std.io`, `std.path`, `std.fs` | `print`/`println`/`read_line`/`BufReader`/`BufWriter`; path `join`/`dirname`/`basename`/`extension`/`normalize`/`is_abs`/`with_ext`; fsync-backed `atomic_write`/`atomic_write_bytes` + `read_dir`/`walk_dir` via Linux `getdents64` |
| `std.base64`, `std.uuid` | RFC 4648 standard & URL-safe Base64 encode/decode; UUID v4 (`getrandom`) & v7 (timestamp+`getrandom`) generate/format/parse/validate |
| `std.net`, `std.regex`, `std.cli`, `std.log` | Blocking & `epoll`-async IPv4/IPv6 TCP, UDP, and Unix sockets; ReDoS-proof `O(N*M)` Thompson NFA regex; declarative CLI parser; structured RFC 8259 JSON logger |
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

On Linux filesystems that support open-file-description locks, `std.sqlite` coordinates with stock SQLite on rollback-journal databases. Deferred transactions keep a shared lock from their first database read. `BEGIN IMMEDIATE` reserves a writer and `BEGIN EXCLUSIVE` also excludes readers. A busy explicit commit keeps the transaction active for retry or rollback. Close clients built with older Sweat compilers before switching lock implementations. Open a WAL database with stock SQLite and switch it to rollback-journal mode before using Sweat. When a child rollback journal names a super-journal, Sweat uses its presence to determine whether to restore that database. Other participating databases recover independently on open. An unreferenced super-journal can remain on disk after all participants recover.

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




