# Compile-time programming

Use the Sweat SDK or build the compiler from source with
`make bootstrap` and use `./build/sweat-stage2` to try the examples.

## Check a native layout

A struct can keep the same size and alignment while two fields trade places.
Check the offsets that matter to your native library or shader.

```sweat
module packet
@forbid(unsafe)

@repr(C)
struct Packet {
  tag: U8
  length: U32
  flags: U16
}

type Length = @field_type(Packet, "length")

fn read(ref packet: Packet) -> Length {
  comptime if @field_offset(Packet, "length") != 4 {
    @compile_error("Packet.length must be at byte 4")
  }
  packet.length
}

fn main() {
  let packet = Packet(tag: 1, length: 32, flags: 0)
  let size: @type_of(packet.length) = read(packet)
  assert size == 32
}
```

`@field_offset` returns a byte offset for the compilation target. It uses
the same padding, packing and generic substitutions as a direct field load.
`@field_type` supplies a type in an annotation, type alias or another
reflection query. Both require a visible field on a struct.

`@layout_hash(T)` includes the offsets and types of tuple elements, including
tuples nested in structs. When upgrading to 1.2.9, rebuild both sides of a hot
reload interface that uses these layouts. A layout hash or exported hot reload
signature can visit up to 2,000,000 type nodes and name bytes in total. Each
visit counts, including repeated uses of an alias. In a `comptime` expression
this work counts toward the expression's step limit. Exceeding the limit
reports `E1302`.

`@type_of(expr)` checks a local expression without executing it or consuming
its value. It works in local type annotations and reflection operands. In a
function signature, use a preceding parameter name, as in
`fn second(x: U32, y: @type_of(x)) -> @type_of(x) { y }`.
For a `ref` or `inout` parameter the result is its declared value type.
You can also use `@len_of(@type_of(xs))` in a return type, local array
annotation or repeat count. The query produces no runtime value.

## Size a boxed payload from its enclosing type

Here the payload stores one byte for each byte in `Envelope`. The box
occupies eight bytes. The tag and trailing padding bring the envelope to
16 bytes, so the payload contains 16 elements.

```sweat
module envelope
@forbid(unsafe)

struct Payload { bytes: [U8; @size_of(Envelope)] }
struct Envelope { payload: Box[Payload], tag: U8 }

fn main() {
  let p = Payload(bytes: [7u8; 16])
  let e = Envelope(payload: Box.new(p), tag: 4)
  assert @size_of(Envelope) == 16 && @size_of(Payload) == 16
  assert @field_offset(Envelope, "tag") == 8
  assert e.tag == 4 && e.payload.bytes[15] == 7
}
```

The compiler can calculate the space occupied by `Box[Payload]` before
it knows the array length. The same rule applies to other fixed-size
handles and to callbacks. All payloads must still be valid types. A list
of resources keeps its move rules even if its element type is resolved
later. Array lengths in a generic declaration use that declaration's
names and the current specialization's arguments. A field selector in a
length keeps its binding across nested `comptime for` loops. When a
generic method returns an array, its signature uses the method's names.
An array passed to the method keeps the names and inferred operand types
from the call site, even if the method first needs its length.

For a type function, `@size_of(T) == 8 || T == U8` can select a branch
as soon as the compiler knows that `T` is a box. If the size test fails,
the comparison needs the exact type, including any computed array lengths.
For example, `U8` and `Bool` have the same size but compare unequal. A
comparison that needs the size of the very layout it selects creates a
cycle (`E0601`).

Storing `Payload` directly in `Envelope` would make the size depend on
itself. The compiler reports `E0601` for that cycle. A layout hash also
requires the complete layout. If a recursive generic keeps producing
distinct types, check whether each step adds a wrapper to its argument.
One layout request can visit 128 nested unresolved nominal layouts,
create 65,536 new generic applications during resolution and use
2,000,000 measurement steps. Repeated uses of a completed specialization
share its layout.

## Derive storage from a fixed array (1.1.7)

Use `@element_type(A)` in a type and `@len_of(A)` in a constant expression.
For `A = [String; 3]` this example makes three empty string slots. It never
constructs or copies a string to fill them.

```sweat
module slots
@forbid(unsafe)

type Slots[A] = [Option[@element_type(A)]; @len_of(A)]

fn vacant[A]() -> Slots[A] {
  [Option.none; @len_of(A)]
}

fn main() {
  let items = vacant.[[String; 3]]()
  assert items.len() == 3usize && items[0].is_none()
}
```

Both queries require a fixed array. `List` and `Bytes` have runtime lengths.
The compiler resolves each specialization independently. An empty option
holds no payload, so the direct repeat spelling also works for resources.
Repeating a variable or a call still requires a bitwise `Copy` element.
Keep `@element_type` out of generic `impl` patterns. Array lengths in
these patterns must be independent of the type parameters, including
through aliases.
For a ready-to-use container, see [FixedStack](COLLECTIONS.md#store-a-bounded-stack-inline).

## Use a function's result type without calling it

This table needs one flag per input byte plus a final sentinel. The compiler
can read `flags`' return type from its signature. It substitutes the caller's
array type for `T` and uses the length of `xs` to compute the result length.

```sweat
module flags_table
@forbid(unsafe)

type Table = [U8; COUNT]
const COUNT: Int = comptime {
  let bytes = [1u8, 2u8, 3u8]
  @len_of(@type_of(flags(bytes)))
}

fn flags[T](ref xs: T) -> [Bool; @len_of(@type_of(xs)) + 1] {
  [false; @len_of(@type_of(xs)) + 1]
}

fn main() {
  assert @len_of(Table) == 4
}
```

`@type_of` leaves `bytes` available for later use. The signature sees
the names in the module that declares `flags`. To inspect an element,
use `@element_type(A)` or `@type_of(xs[0])`. The second form does no
indexing at runtime. A query for the length of `Table` inside the
definition of `COUNT` would create a circular dependency (`E0404`).

## Choose the width before arithmetic

An annotation on an array supplies a type to all its elements. Without
one, earlier elements give unsuffixed expressions their arithmetic width.
The compiler can widen a result for storage after the operation.

```sweat
module widths

fn main() {
  let inferred = comptime { [1u8, 128 << 1, 3u16] }
  let typed = comptime {
    let row: [U16; 3] = [1u8, 128 << 1, 3u16]
    row
  }
  assert inferred[1] == 0
  assert typed[1] == 256
}
```

In the first array the shift discards the high bit of a `U8`. In the
second it operates on a `U16`. To choose a width for a single operation,
suffix the operand, as in `128u16 << 1`. Checked operations such as
`255u8 + 1` still report overflow even if the result would fit a wider
destination.

The compiler follows type aliases and field declarations to determine
these widths, even when the expression that supplies the type is in an
unselected arm. If a single inference pass exceeds 2,000,000 steps, the
compiler reports `E1302`. You can give the result an explicit type to
avoid inferring it from a large set of alternatives.

The first `return` that produces a value in a `comptime` block supplies
context to later result expressions. For example, both arrays below have
type `[U16; 3]`. In `before`, the earlier arm already computed the shift
as a `U8`. In `after`, the return type is known when the compiler reaches
the array, so the shift uses `U16`.

```sweat
module return_widths

fn row() -> [U16; 3] { [1, 2, 3] }

fn main() {
  let before = comptime { if true { [1u8, 128 << 1, 3u16] } else { return row() } }
  let after = comptime { if false { return row() } else { [1u8, 128 << 1, 3u16] } }
  assert before[1] == 0 && after[1] == 256
}
```

## Pass and return types

A type function takes one to four `type` parameters and returns a type.
Apply it with brackets anywhere a type is expected. The compiler resolves
each combination of arguments once. The function and its type arguments
occupy no space in the executable.

```sweat
module storage
@forbid(unsafe)

comptime fn Wider(A: type, B: type) -> type {
  if @size_of(A) >= @size_of(B) { A } else { B }
}

comptime fn Storage(T: type) -> type {
  if T == Bool { U8 } else { Wider[T, U32] }
}

type Counter = Storage[U16]

fn main() {
  let counter: Counter = 300u32
  let flag: Storage[Bool] = 1u8
  let total: Wider[@type_of(counter), U64] = 500u64
  assert counter == 300 && flag == 1 && total == 500
}
```

The last type in the body is the result. A conditional result requires a
constant Bool and an `else` branch. You can chain `else if` and nest calls.
Only the selected type is instantiated. The compiler checks type names
and arity in both branches. For example, a branch can query a field specific
to one input with `@field_type` without requiring that field on other inputs.

Use `==` and `!=` to compare types. A transparent alias compares equal to
its target. Two different structs with the same layout remain distinct.
Type functions use the declaring module's scope and the same visibility
rules as generic aliases. They cannot take runtime arguments, perform I/O
or return values. Recursive type aliases and type functions are rejected.

## Specialize a function

```sweat
module specialize

fn label[T](x: T) -> String {
  comptime if @type_name(T) == "Int" {
    if x < 0 { "negative" } else { "nonnegative" }
  } else if @type_name(T) == "Bool" {
    if x { "yes" } else { "no" }
  } else {
    @compile_error("label expects an Int or a Bool")
  }
}

fn main() {
  assert label(-3) == "negative"
  assert label(true) == "yes"
}
```

Every branch must parse. The condition must fold to a constant Bool for the
current specialization. Only the selected block is type-checked and emitted,
so it can use operations specific to its type. It may still compute a result
at runtime. Use ordinary `if` for runtime branching and `@cfg` for selecting
declarations by target or feature. Use `comptime { ... }` to evaluate a whole
pure block during compilation. Ordinary branches in that block must all
type-check.

An active `@compile_error` takes a string literal and reports `E1302` at the
call site. Use a static condition to guard it in a runtime function.
A runtime condition cannot defer a compiler diagnostic.

## Expand a block once per field

```sweat
module fields

struct Point { x: Int, y: Int }

fn sum[T](ref record: T) -> Int {
  var result = 0
  comptime for key in @field_names(T) {
    let value: @field_type(T, key) = @field(record, key)
    result += value
  }
  result
}

fn main() {
  let p = Point(x: 15, y: 27)
  assert sum(p) == 42
}
```

The compiler expands a separate block for each field in declaration order.
The name is a constant string. A bare selector such as `key` uses that binding,
while `"key"` always means a field named `key`. Field reads retain ordinary
access and ownership checks. Every field must be visible and support the
operations in the body. An empty struct generates no blocks.

Use a distinct binding for each nested loop. Rebinding the key inside its
body is an error. The limit is 100,000 cloned syntax nodes per compilation.
Expansion can increase code size, especially for nested loops. Check
`sweat asm` and `sweat bloat` on the specializations you ship.

Sweat Motion uses this pattern to pack [32 scalar push constants](../packages/sweat-motion/src/lib.swt).
The [regression suite](../tests/test_static_reflection.py) checks every field
against the compute shader declarations.

## Inspect and test bindings

- `sweat inspect file.swt --json` and the Linux MCP tool `sweat_inspect` expose
  `size`, `alignment` and `trailing_padding` on concrete structs. Each field
  includes `offset`, `size` and `padding_before`. All values are in bytes.
  Generic declarations have no single concrete layout.
- `sweat bindgen header.h --check-layout -o bindings.swt` emits compile-time
  assertions for struct size, alignment and named field offsets. Check the
  result with `sweat check bindings.swt`. Bindgen derives the expected values
  from its C header parser. Verify complex platform headers, bitfields and
  unions against the platform C compiler as well.
- Run `python3 tests/test_static_reflection.py` after bootstrapping. The suite
  builds Linux x86-64, Linux ARM64 and Wasm programs. ARM64 execution uses
  QEMU and Wasm execution uses Node.

## Inspect declarations

`@variants(Color)` lists enum cases. `@methods(T)` lists visible inherent
methods. `@params(T, "method")` omits the receiver. `@attributes(T)` and
`@attributes(T, "method")` list annotation names and custom labels added
with `@attr("label")`. A loop binding can select a method in a nested
query. Each query also returns a list of strings when used directly.

```sweat
module endpoints
use std.io (println)

struct Api {
  @attr("GET")
  fn get(ref self, id: Int) -> Int { id }
}

fn main() io {
  comptime for method in @methods(Api) {
    println(method)
    comptime for param in @params(Api, method) { println(param) }
    comptime for tag in @attributes(Api, method) { println(tag) }
  }
}
```

This prints `get`, `id` and `GET` on separate lines. A method lookup with
an unknown or inaccessible name is a compile error.

## Copy a struct and trace an expression

```sweat
module point
struct Point { x: Int, y: Int }

fn main() io {
  let start = Point(x: 1, y: 2)
  let next = Point(..start, x: @dump(start.x + 3))
  assert next.x == 4
  assert next.y == start.y
  assert start.x == 1
}
```

The base runs once. Named overrides run in order on a copy. Fields retain
ordinary visibility and type checks. Resource types and duplicate overrides
are rejected. `@dump` evaluates its argument once, writes its location,
source and formatted value to stderr and returns that value. Use
`@derive(Debug)` for printable records. Tracing requires the `io` effect.

## Embed local files

```sweat
const WELCOME: String = @embed_str("assets/welcome.txt")
const LOGO: Bytes = @embed_bytes("assets/logo.png")
const CSS_GZIP: Bytes = @embed_bytes("assets/site.css", "gzip")
```

Paths are relative to the containing source file. Keep assets below its
directory and use forward slashes. The compiler rejects symbolic links,
parent traversal, inputs above 16 MiB and malformed UTF-8 text. The gzip
form returns compressed bytes suitable for a precompressed HTTP response.
Use `std.compress.gzip_decompress` to obtain the original bytes at runtime.

The compiler reads assets during source analysis, so files must be present
even if a declaration is unused. Asset changes invalidate incremental
builds, checks and affected test results. Release builds omit unused
constant payloads. Assets are part of the binary and can be extracted.
