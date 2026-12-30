#!/usr/bin/env python3
"""Verify Sweat SPEC.md examples against docs/grammar.lark and docs/diagnostics.md."""

import re
import sys
from pathlib import Path
from lark import Lark, Token, Tree
from lark.lexer import Lexer

ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "SPEC.md"
GRAMMAR_PATH = ROOT / "docs/grammar.lark"
DIAG_PATH = ROOT / "docs/diagnostics.md"

KEYWORDS = {
    "module": "MODULE", "use": "USE", "as": "AS", "pub": "PUB", "pkg": "PKG",
    "fn": "FN", "struct": "STRUCT", "enum": "ENUM", "trait": "TRAIT",
    "impl": "IMPL", "type": "TYPE", "const": "CONST", "extern": "EXTERN",
    "export": "EXPORT", "test": "TEST", "unsafe": "UNSAFE",
    "resource": "RESOURCE", "if": "IF", "else": "ELSE", "match": "MATCH",
    "while": "WHILE", "for": "FOR", "loop": "LOOP", "in": "IN",
    "break": "BREAK", "continue": "CONTINUE", "return": "RETURN",
    "fail": "FAIL", "let": "LET", "var": "VAR", "inout": "INOUT",
    "ref": "REF", "spawn": "SPAWN", "scope": "SCOPE", "with": "WITH",
    "select": "SELECT", "default": "DEFAULT", "requires": "REQUIRES",
    "ensures": "ENSURES", "example": "EXAMPLE", "assert": "ASSERT", "defer": "DEFER",
    "async": "ASYNC", "io": "IO", "fails": "FAILS", "effect": "EFFECT",
    "dyn": "DYN", "where": "WHERE", "true": "TRUE", "false": "FALSE",
    "pass": "PASS", "self": "SELF", "Self": "CAPSELF",
}

MULTI_OPS = [
    ("...", "ELLIPSIS"), ("..=", "DOTDOTEQ"), ("..", "DOTDOT"), ("->", "ARROW"), ("==", "EQEQ"),
    ("!=", "BANGEQ"), ("<=", "LE"), (">=", "GE"), ("&&", "ANDAND"),
    ("||", "OROR"), ("<<", "LSHIFT"), (">>", "RSHIFT"), ("+=", "PLUSEQ"),
    (":=", "COLONEQ"), ("%%", "PERCENTPERCENT"), ("^=", "CARETEQ"),
    ("-=", "MINUSEQ"), ("*=", "STAREQ"), ("/=", "SLASHEQ"), ("%=", "PERCENTEQ"),
]

SINGLE_OPS = {
    ";": "TYPESEMI", "=": "EQ", "<": "LT", ">": "GT", "!": "BANG",
    "&": "AMP", "|": "PIPE", "^": "CARET", "+": "PLUS", "-": "MINUS",
    "*": "STAR", "/": "SLASH", "%": "PERCENT", ".": "DOT", "?": "QMARK",
    ":": "COLON", ",": "COMMA", "(": "LPAR", ")": "RPAR", "{": "LBRACE",
    "}": "RBRACE", "[": "LSQB", "]": "RSQB", "@": "AT",
}

INT_SUFFIXES = ("i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "usize", "isize")
FLOAT_SUFFIXES = ("f32", "f64")


REFLECTION_TOKENS = {
    "embed_str": "EMBED_STR", "embed_bytes": "EMBED_BYTES",
    **{key: "REFL_" + key.upper() for key in ("variants", "methods", "params", "attributes", "dump")},
    "field": "FIELD_READ", "field_type": "FIELD_TYPE", "field_offset": "FIELD_OFFSET",
    "type_of": "TYPE_OF", "element_type": "ELEMENT_TYPE",
    "compile_error": "COMPILE_ERROR", "field_names": "FIELD_NAMES",
    **dict.fromkeys(("size_of", "align_of", "type_name", "field_count", "layout_hash", "len_of"), "REFLECT"),
}

GRAMMAR_CASES = [
    ("dispatch", "dispatch route(k, n) -> v {\n  var x = n\n  -1 x\n  0 v+=k\n  _ 1\n}\n", True),
    ("default range", "dispatch d(k, n) {\n  each i = n\n  0 sum:i\n  _ 0\n}\n", True),
    ("window pairs", "dispatch d(k, s: ArgView) {\n  each i, x = s\n  each j, y = s\n  0 count for ..i:y<x\n  _ count for i+1..:x>y\n}\n", True),
    ("window filters", "dispatch d(k, s: ArgView) {\n  each i, x = s\n  each j, y = s\n  span rest = 1..#s\n  0 count:all 1..i:x!=y\n  _ sum for rest if i<j:x*y\n}\n", True),
    ("window bounds", "dispatch d(k,n) -> v {\n  each i = n\n  each j = n\n  0 sum ..4 for i+1..4 by 2:i+j\n  1 while 1..=n {while i-1..i {v+=j}}\n  _ for 1.. v+=i\n}\n", True),
    ("window maximum levels", "dispatch d(k,n) {\n" + "".join(f"  each i{i} = n\n" for i in range(8)) + "  _ sum" + " for" * 7 + ":i7\n}\n", True),
    ("too many windows", "dispatch d(k,n) {\n" + "".join(f"  each i{i} = n\n" for i in range(9)) + "  _ 0\n}\n", False),
    ("window nonliteral offset", "dispatch d(k,n) {\n  each i = n\n  _ sum k+n..:i\n}\n", False),
    ("window trailing bound", "dispatch d(k,n) {\n  each i = n\n  _ sum 1..-k:i\n}\n", False),
    ("checked counter", "fn f(n: Int) { while i=0..=n by 2 { if i==4 continue } }\n", True),
    ("live counter condition", "f n->v=while i=1, i*i<=n v+=i\n", True),
    ("missing counter test", "fn f() { while i=0 {} }\n", False),
    ("unnamed counter", "fn f() { while _=0..4 {} }\n", False),
    ("zero counter step", "fn f() { while i=0..4 by 0 {} }\n", False),
    ("negative counter step", "fn f() { while i=0..4 by -1 {} }\n", False),
    ("dynamic counter step", "fn f() { while i=0..4 by k {} }\n", False),
    ("invalid counter step", "fn f() { while i=0..4 stride 1 {} }\n", False),
    ("counter default", "dispatch d(k,n)->v {\n  each i = n\n  0 while:i++ v+=i\n  _ while 2..=:v+=i\n}\n", True),
    ("counter trim", "dispatch d(k,n)->v {\n  each i = n\n  _ while 1..-1 by 2:v+=i\n}\n", True),
    ("counter outside dispatch", "f n->v=while:v+=i\n", False),
    ("bare default update", "dispatch d(k,n)->v {\n  each i = n\n  _ for v+=i\n}\n", True),
    ("bare default store", "dispatch d(k,n)->v {\n  var bins[4]\n  each i = n\n  _ for bins[i]=i\n}\n", True),
    ("bare default postfix", "dispatch d(k,n)->v {\n  each i = n\n  _ for v++\n}\n", True),
    ("bare default extremum", "dispatch d(k,n)->v {\n  each i = n\n  _ for v max=i\n}\n", True),
    ("explicit conditional test", "dispatch d(k,n)->v {\n  each i = n\n  _ while if v<2 {true} else {false} {v++}\n}\n", True),
    ("bare default nested", "dispatch d(k,n)->v {\n  each i = n\n  _ for while v<i v++\n}\n", True),
    ("bare assignment needs braces", "dispatch d(k,n)->v {\n  each i = n\n  _ for v=i\n}\n", False),
    ("bare counter needs separator", "dispatch d(k,n)->v {\n  each i = n\n  _ while v+=i\n}\n", False),
    ("bare outside dispatch", "f n->v=for v+=n\n", False),
    ("wide window", "dispatch d(k, s: ArgView) {\n  each i, [a, _, x, _, b] = s\n  _ sum 2..-2:a-2*x+b\n}\n", True),
    ("window views", "dispatch d(k, s: ArgView) {\n  each i, [a, x, b] = s\n  view first = i == 0\n  view delta = x - a\n  _ count:first||delta>0\n}\n", True),
    ("indexed view", "dispatch d(k, s: ArgView) {\n  var bins[10]\n  each i, x = s\n  view digit = x - 48\n  view bucket = bins[digit]\n  _ max:bucket++ bucket\n}\n", True),
    ("unnamed index", "dispatch d(k, n) {\n  var bins[10]\n  each i = n\n  view bucket = bins[i+1]\n  _ 0\n}\n", False),
    ("named stride", "dispatch d(k,n) {\n  each i = n\n  span odd = 1..=n by 2\n  0 sum odd:i\n  _ find(n) odd if i>2:i>4\n}\n", True),
    ("named window", "dispatch d(k,s: ArgView)->v {\n  each i, [a, x, b] = s\n  view delta = x - a\n  span inside = 1..#s-1\n  0 for inside:v+=delta\n  _ count inside for j=i:b>s[j]\n}\n", True),
    ("explicit over span", "dispatch d(k,n) {\n  each i = n\n  span subset = 1..n\n  _ sum subset=n:subset\n}\n", True),
    ("unnamed span", "dispatch d(k,n) {\n  each i = n\n  _ sum missing:i\n}\n", False),
    ("no extent", "dispatch d(k,n) {\n  each i = n\n  span odd = 1.. by 2\n  _ 0\n}\n", False),
    ("wrong extent", "dispatch d(k,n) {\n  each i = n\n  span odd = 1..#n by 2\n  _ 0\n}\n", False),
    ("wrong source", "dispatch d(k,n) {\n  each i = n\n  span odd = 1..k by 2\n  _ 0\n}\n", False),
    ("duplicate spans", "dispatch d(k,n) {\n  each i = n\n  span odd = 1..n\n  span odd = 0..n\n  _ 0\n}\n", False),
    ("invalid span step", "dispatch d(k,n) {\n  each i = n\n  span odd = 1..n step 2\n  _ 0\n}\n", False),
    ("zero span step", "dispatch d(k,n) {\n  each i = n\n  span odd = 1..n by 0\n  _ 0\n}\n", False),
    ("invalid span head", "dispatch d(k,n) {\n  each i = n\n  range odd = 1..n\n  _ 0\n}\n", False),
    ("too many spans", "dispatch d(k,n) {\n  each i = n\n" + "".join(f"  span s{i} = 1..n\n" for i in range(32)) + "  _ 0\n}\n", False),
    ("parameter view", "dispatch d(k,n) {\n  view last = n - 1\n  _ last\n}\n", True),
    ("length views", "dispatch d(k,s: ArgView) {\n  view size = #s\n  view half = #s/2\n  each i, x = s\n  0 sum if i<half:x\n  _ size\n}\n", True),
    ("view over parameters", "dispatch d(k,n) {\n  view equal = k==n\n  _ equal?1:0\n}\n", True),
    ("parameter view identity", "dispatch d(k,n) {\n  view copy = n\n  _ copy\n}\n", False),
    ("parameter view compound", "dispatch d(k,n) {\n  view a = n+1+2\n  _ a\n}\n", False),
    ("parameter view misspelling", "dispatch d(k,n) {\n  see a = n+1\n  _ a\n}\n", False),
    ("too many parameter views", "dispatch d(k,n) {\n" + "".join(f"  view v{i} = n + 1\n" for i in range(32)) + "  _ 0\n}\n", False),
    ("invalid view head", "dispatch d(k,n) {\n  each i = n\n  alias unit = i - 1\n  _ 0\n}\n", False),
    ("compound view", "dispatch d(k,n) {\n  each i = n\n  view unit = i - 1 + 3\n  _ 0\n}\n", False),
    ("excess views", "dispatch d(k,n) {\n  each i = n\n" + "".join(f"  view v{i} = i + 1\n" for i in range(32)) + "  _ 0\n}\n", False),
    ("even window", "dispatch d(k, s: ArgView) {\n  each i, [a, b, c, d] = s\n  _ 0\n}\n", False),
    ("oversized window", "dispatch d(k,n) {\n  each i, [" + "_, " * 32 + "x] = n\n  _ 0\n}\n", False),
    ("default seeded max", "dispatch d(k, n) {\n  each i = n\n  0 max(-1) 1..:i\n  _ 0\n}\n", True),
    ("default window", "dispatch d(k, s: ArgView) -> v {\n  each i, [a, x, b] = s\n"
                       "  0 for by 2:v+=x\n  1 count 1..-1:a<x&&x>b\n  _ 0\n}\n", True),
    ("missing iteration", "dispatch d(k, n) {\n  0 sum:i\n  _ 0\n}\n", False),
    ("default outside dispatch", "f n = sum:x\n", False),
    ("dispatch misspelling", "route d(k) {\n  _ 0\n}\n", False),
    ("dispatch fallback", "dispatch d(k) {\n  0 k\n  other 1\n}\n", False),
    ("dispatch missing fallback", "dispatch d(k) {\n  0 k\n}\n", False),
    ("dispatch multiline case", "dispatch d(k) {\n  0 if k>0 {\n    return 3\n  } 4\n  _ 0\n}\n", False),
    ("dispatch range", "dispatch d(k) {\n  -1..=0x1 {\n    k\n    // zero\n    3\n    4\n  }\n  _ 0\n}\n", True),
    ("dispatch single row", "dispatch d(k) {\n  2..=2 {\n    -1\n  }\n  _ 0\n}\n", True),
    ("dispatch short range", "dispatch d(k) {\n  1..=2 {\n    1\n  }\n  _ 0\n}\n", False),
    ("dispatch excess row", "dispatch d(k) {\n  1..=1 {\n    1\n    2\n  }\n  _ 0\n}\n", False),
    ("dispatch descending", "dispatch d(k) {\n  3..=2 {\n    1\n  }\n  _ 0\n}\n", False),
    ("dispatch overlap", "dispatch d(k) {\n  -1..=0 {\n    1\n    2\n  }\n  -0 3\n  _ 0\n}\n", False),
    ("dispatch key suffix", "dispatch d(k) {\n  0u8 0\n  _ 1\n}\n", False),
    ("dispatch oversized", "dispatch d(k) {\n  9223372036854775808 0\n  _ 1\n}\n", False),
    ("dispatch inline row", "dispatch d(k) {\n  1..=1 { 0\n  }\n  _ 1\n}\n", False),
    ("scoped join", "fn f() io { let (x, y) = all(p) { read(ref a)?, a.len() } }\n", True),
    ("scoped join lines", "fn f() io {\n  all(pool) {\n    one(),\n    two(),\n  }\n}\n", True),
    ("scoped join contextual", "fn f() { if all(xs) { use_all(xs) } }\n", True),
    ("scoped join spelling", "fn f() { let _ = other(p) { one(), two() } }\n", False),
    ("scoped join needs two calls", "fn f() { let _ = all(p) { one() } }\n", False),
    ("scoped join needs comma", "fn f() { let _ = all(p) { one()\ntwo() } }\n", False),
    ("scoped join arity", "fn f() { let _ = all(p) { " + "a()," * 33 + " } }\n", False),
    ("scoped join rejects value", "fn f() { let _ = all(p) { a, b() } }\n", False),
    ("dispatch multiline row", "dispatch d(k) {\n  1..=1 {\n    if k>0 {\n      return 3\n    } 4\n  }\n  _ 1\n}\n", False),
    ("enum reflection", 'fn f() {\n  comptime for v in @variants(Color) {\n    print(v)\n  }\n}\n', True),
    ("method selectors", 'fn f() {\n  let items = @params(Service, "get")\n  let tags = @attributes(Service)\n}\n', True),
    ("named update", 'fn f(p: Point) io {\n  let copy = Point(..p, x: @dump(5))\n}\n', True),
    ("asset paths", 'fn f() {\n  let b = @embed_bytes("hello", "gzip")\n  let s = @embed_str("hello")\n}\n', True),
    ("dynamic path", 'fn f() {\n  let b = @embed_bytes(path)\n}\n', False),
    ("missing method", 'fn f() {\n  let p = @params(Service)\n}\n', False),
    ("array reflection", "type Slots[A] = [Option[@element_type(A)]; @len_of(A)]\n", True),
    ("array element requires a type", "type Bad = @element_type(1)\n", False),
    ("static field iteration", 'fn f(x: Point) {\n  comptime for key in @field_names(Point) {\n'
     '    let value: @field_type(Point, key) = @field(x, key)\n  }\n}\n', True),
    ("type function", "pub comptime fn Wide(A: type, B: type) -> type { if A == B { A } else { List[B] } }\n", True),
    ("incomplete type function", "comptime fn Missing(T: type) -> type { if true { T } }\n", False),
    ("static branch", 'fn f(x: Int) -> @type_of(x) {\n  comptime if @field_offset(Point, "x") == 0 {\n'
     '    x\n  } else {\n    @compile_error("layout")\n  }\n}\n', True),
    ("missing selector", 'fn f() {\n  let x = @field_offset(Point)\n}\n', False),
    ("doc on module", "/// Module doc.\nmodule m\n", True),
    ("doc on item", "/// Item doc.\nfn f() -> Unit {}\n", True),
    ("orphan doc", "/// orphan\n", False),
    ("doc on variant", "enum E {\n  /// First.\n  a\n  /// Second.\n  b(x: Int)\n}\n", True),
    ("extern member doc and vis",
     'extern "C" {\n  /// Write.\n  pub fn write(fd: I32) -> ISize\n'
     '  /// Pair.\n  pub(pkg) struct P {\n    a: Int\n  }\n}\n', True),
    ("ensures field named result",
     "fn f(s: S) -> Int {\n  ensures s.result == 0 && s.old == result\n  0\n}\n", True),
    ("io as variant", "enum E {\n  io\n}\n", False),
    ("Self as fn name", "fn Self() -> Unit {}\n", False),
    ("Self as let binding", "fn f() -> Unit {\n  let Self = 1\n}\n", False),
    ("io as param", "fn f(io: Int) -> Unit {}\n", False),
    ("io as field", "struct S {\n  io: Int\n}\n", False),
    ("io as path and effect", "use std.io\n\nfn f() io -> Unit {\n  io.println(Self.x)\n}\n", True),
    ("tuple index", "fn f() -> Unit {\n  let x = t.0\n}\n", True),
    ("nested tuple fields", "fn f() { t.0.1 = 0.1; g(inout t.1.10, ref t.0.x) }\n", True),
    ("tuple range", "fn f() { for i in t.0..t.1 { t.2++ } }\n", True),
    ("shorthand variant fields", "fn f(s: Shape) { match s { .rect(h, w: x) { x + h } .empty() { 0 } } }\n", True),
    ("tuple leading zero", "fn f() { let x = t.01 }\n", False),
    ("tuple suffix", "fn f() { let x = t.1u32 }\n", False),
    ("tuple separator", "fn f() { t.1_0 = 2 }\n", False),
    ("module path segment", "use m.0\n", False),
    ("typed param with where", "pub param MAX_BUF: U32 = 4096u32 where MAX_BUF > 0u32 && MAX_BUF <= 65536u32\n", True),
    ("param as identifier", "fn f(param: Int) -> Int {\n  let x = param\n  x\n}\n", True),
    # Short functions, unary/param/ref/inout signatures, default Int types.
    ("short function defaults", "module m\npub add(x, y: Int) -> Int = z := x + y z * 2\n", True),
    ("short function modes", "module m\nf(ref x, inout y: U8) = x\n", True),
    ("short function attribute", "module m\n@realtime pure_sum(n: Int) -> Int = s := 0 for i in n { s += i } s\n", True),
    ("short function attribute args", "module m\n@inline(always) f(x) = x\n", True),
    ("short function nested control", "module m\nnested(x) = if x > 0 { y := x y * 2 } else { y := -x y * 3 }\n", True),
    ("short function count loop", "module m\nf(n: Int) -> Int = s := 0 for i in n { s += i } s\n", True),
    ("short function semicolons", "module m\ns(x) = assert x > 0; return x; x\n", True),
    ("short function closure block", "module m\nf(x) = g := fn(y: Int) { z := y z + 1 } g(x)\n", True),
    ("short function unary", "module m\nf x: U8 -> U8 = x\n", True),
    ("short function unary modes", "module m\nf ref x: Int = x\n", True),
    ("short function unary inout", "module m\nf inout x: Int = x\n", True),
    ("short function unary comma rejected", "module m\nf x, y = x\n", False),
    ("short function unary no param rejected", "module m\nf = 1\n", False),
    ("short function self rejected", "module m\nf(self) = self\n", False),
    ("short function effect rejected", "module m\nf(x) io -> Int = x\n", False),
    ("short function where rejected", "module m\nf(x) -> Int where Int: Eq = x\n", False),
    ("short function export rejected", "module m\nexport f(x) = x\n", False),
    ("short param function parenthesized", "module m\nparam(x: Int) -> Int = x\n", True),
    ("short param function unary", "module m\nparam x = x\n", True),
    ("param item still parses", "module m\nparam x: Int = 1\n", True),
    ("param item with doc", "module m\n/// doc\nparam x: Int = 1\n", True),
    ("param item with attribute", "module m\n@realtime param x: Int = 1\n", True),
    ("param typed unary rejected as short", "module m\nparam x: Int -> Int = x\n", False),
    ("short binding in block", "module m\nfn f() -> Int { x := 1; x }\n", True),
    ("zero local in block", "module m\nfn f() -> Int {\n  var x\n  var y; x + y\n}\n", True),
    ("zero short locals", "module m\nf n = var a var b for i in n {var c c=i a+=c b+=a} b\n", True),
    ("zero separator", "module m\nf n = var v; (v+1)*n\n", True),
    ("zero minus needs separator", "module m\nf n = var v -n\n", False),
    ("zero call needs separator", "module m\nf n = var v (n)\n", False),
    ("zero index needs separator", "module m\nf n = var v [n]\n", False),
    ("zero typed local rejected", "module m\nfn f() { var v: Int }\n", False),
    ("zero let rejected", "module m\nfn f() { let v }\n", False),
    ("zero top level rejected", "module m\nvar x\n", False),
    ("short binding in block newline semicolon", "module m\nfn f() -> Int {\n  x := 1;\n  x\n}\n", True),
    ("semicolon in block", "module m\nfn f(n: Int) -> Int { s := 0; for i in n { s += i; s += 1 }; s }\n", True),
    # Short body boundaries, else/compound tails, and physical lines.
    ("short binding else block", "module m\nf(x: Option[Int]) -> Int = let a = x else { y := 0 y } a\n", True),
    ("short return else block", "module m\nf(x: Option[Int]) -> Int = return x else { 0 }\n", True),
    ("short return else block semicolon rejected", "module m\nf(x: Option[Int]) -> Int = return x else { 0 };\n", False),
    ("short standalone else semicolon rejected", "module m\nf(x: Option[Int]) -> Int = x else { 0 };\n", False),
    ("short return compound", "module m\nf(x: Int) -> Int = return if x > 0 { 1 } else { 2 }\n", True),
    ("short return compound semicolon rejected", "module m\nf(x: Int) -> Int = return if x > 0 { 1 } else { 2 };\n", False),
    ("short compound trailing semicolon", "module m\nf(x: Int) -> Int = if x > 0 { 1 } else { 2 };\n", True),
    ("short compound then assignment", "module m\nf(inout x: Int) -> Unit = if x > 0 { } x = 1\n", True),
    ("short compound then assignment semicolon", "module m\nf(inout x: Int) -> Unit = if x > 0 { }; x = 1\n", True),
    ("short compound then next short function", "module m\nf(x) -> Int = if x > 0 { 1 } else { 2 }\ng(y) = y + 1\n", True),
    ("short comptime semicolon rejected", "module m\nf() -> Int = comptime if true { 1 } else { 2 };\n", False),
    ("short expression break", "module m\nf(x) = x y\n", False),
    ("short return semicolon-free", "module m\nf(x) = return x y\n", True),
    ("short let colon-eq", "module m\nf(x) = let y := x y\n", False),
    ("short typed binding", "module m\nf(x) = x: Int := 1 x\n", False),
    ("short generic", "module m\nf[T](x) = x\n", False),
    ("top-level short binding", "module m\nx := 1\n", False),
    ("short empty body", "module m\nf(x) =\n", False),
    ("short semicolon only", "module m\nf(x) = ;\n", False),
    ("short double semicolon", "module m\nf(x) = a := x;; a\n", False),
    ("short brace required", "module m\nf(x) = if x > 0 1\n", False),
    ("short multiline continuation", "module m\nf(x) = x\n  + 1\n", False),
    ("short multiline braced", "module m\nf(x) = if x > 0 {\n  1\n} else {\n  2\n}\n", False),
    ("short multiline comment", "module m\nf(x) = x /* a\nb */ + 1\n", False),
    ("short trailing comment", "module m\nf(x) = x /* a\nb */\n", True),
    ("short trailing separator", "module m\nf(x) = x /* a\nb */;\n", True),
    ("short trailing compound comment", "module m\nf(x) = if x > 0 { x } else { 0 }; /* a\nb */\n", True),
    ("short intervening separator", "module m\nf(x) = var y /* a\nb */; y+x\n", False),
    ("short multiline string", 'module m\nf(x) = "a\nb"\n', False),
    ("short multiline parameter list", "module m\nf(x,\n  y) = x + y\n", False),
    ("short multiline signature comment", "module m\nf x /* a\nb */ = x\n", False),
    ("short signature after attribute", "module m\n@inline(never)\nf x = x\n", True),
    ("short parenthesized tail", "module m\nf x = y:=x; (y+1)*2\n", True),
    ("ordinary implicit Unit", "module m\nfn f(x: Int) { assert x > 0 }\n", True),
    ("ordinary untyped parameter", "module m\nfn f(x) -> Int { x }\n", False),
    ("ordinary parameter list required", "module m\nfn f -> Int { 1 }\n", False),
    ("implicit method receiver", "module m\nstruct S { fn one -> Int { 1 } }\n", True),
    # Unary precedence and same-line statement boundaries.
    ("short unary minus", "module m\nf(x: Int) -> Int = -x\n", True),
    ("short safe bang boundary", "module m\nf(x: Bool) -> Bool = a := x; !x\n", True),
    ("short minus continues rhs", "module m\nf(x: Int) -> Int = a := x - 1 a\n", True),
    ("short unary minus needs semicolon", "module m\nf(x: Int) -> Int = a := x; -1\n", True),
    ("short safe closure line boundary", "module m\nf(x: Int) -> Unit = a := x fn(y: Int) y + 1\n", True),
    ("short bind assignment op rejected", "module m\nf(x: Int) -> Int = a := x = 1\n", False),
    # Block and newline semicolon rules.
    ("block compound semicolon same line", "module m\nfn f() { if true { }; let x = 1 }\n", True),
    ("block compound semicolon end line rejected", "module m\nfn f() { if true { }; }\n", False),
    ("block compound semicolon newline rejected", "module m\nfn f() {\n  if true { };\n  let x = 1\n}\n", False),
    ("block leading semicolon rejected", "module m\nfn f() { ; let x = 1 }\n", False),
    ("block double semicolon rejected", "module m\nfn f() { let x = 1;; let y = 2 }\n", False),
    ("contract semicolon rejected", "module m\nfn f() -> Int {\n  requires true; 1\n}\n", False),
    ("module semicolon rejected", "module m;\n", False),
    ("top-level item semicolon rejected", "module m\nfn f() {};\n", False),
    ("short nested block semicolon rejected", "module m\nf(x: Int) -> Int = if x > 0 { if x > 1 { 1 }; } else { 2 }\n", False),
    # Field and trait separators.
    ("struct field semicolon", "module m\nstruct S { x: Int; y: Int }\n", True),
    ("struct field comma", "module m\nstruct S { x: Int, y: Int }\n", True),
    ("struct field default", "module m\nstruct S { x: Int = 1, y: Int = 2 }\n", True),
    ("struct field multiline semicolon", "module m\nstruct S {\n  x: Int;\n  y: Int\n}\n", True),
    ("error field semicolon", "module m\nerror E { x: Int; y: Int }\n", True),
    ("trait method semicolon", "module m\ntrait T { fn f(ref self) -> Int; fn g(ref self) -> Int }\n", True),
    ("trait method semicolon newline", "module m\ntrait T {\n  fn f(ref self) -> Int;\n  fn g(ref self) -> Int\n}\n", True),
    ("extern field semicolon rejected", 'module m\nextern "C" { struct S { x: Int; y: Int } }\n', False),
    ("trait method body semicolon rejected", "module m\ntrait T { fn f(ref self) -> Int { 1 }; fn g(ref self) -> Int }\n", False),
    ("enum variant semicolon rejected", "module m\nenum E { a; b }\n", False),
    # Count-loop syntax, inout for operand, and read-only subscripts.
    ("for count loop block", "module m\nfn f(n: Int) -> Int {\n  s := 0\n  for i in n { s += i }\n  s\n}\n", True),
    ("for range loop", "module m\nfn f(n: Int) -> Int {\n  s := 0\n  for i in 0..n { s += i }\n  s\n}\n", True),
    ("for inout operand", "module m\nfn f() -> Unit {\n  var n = 3\n  for i in inout n { let _ = i }\n}\n", True),
    ("index method subscript", "module m\nstruct S { v: [Int; 2] }\nimpl S { fn index(ref self, i: Int) -> Int { self.v[i] } }\nread(s: S) -> Int = s[0]\n", True),
    # Statement-only postfix updates, adjacency, and legacy subtraction.
    ("postfix block statements", "module m\nfn f(inout x: Int) { x++; x-- }\n", True),
    ("postfix boundaries", "module m\nfn f(inout x: Int) { x++ }\n", True),
    ("postfix places", "module m\nfn f(s: S, a: [Int; 4], inout x: Int) { s.v++; a[0]--; (x)++ }\n", True),
    ("postfix short function", "module m\nf(inout x: Int) = x++; x--\n", True),
    ("postfix short block", "module m\nf(inout x: Int) = if true { x++ }\n", True),
    ("postfix bare before else", "module m\nf(c: Bool, inout x: Int) = if c x-- else x++\n", True),
    ("postfix semicolon before else", "module m\nfn f(c: Bool, inout x: Int) { if c x--; else x++ }\n", True),
    ("legacy subtraction", "module m\nfn f(x: Int, y: Int) -> Int { x--y }\n", True),
    ("legacy subtraction variants", "module m\nfn f(x: Int, y: Int) -> Int {\n  x---y\n  x--1\n  x--(y)\n  x-- /* c */ y\n  --x\n  x - --y\n}\n", True),
    ("postfix spaced operators rejected", "module m\nfn f(inout x: Int) { x + + }\n", False),
    ("postfix comment-separated rejected", "module m\nfn f(inout x: Int) { x -/* c */- }\n", False),
    ("postfix expression rejected", "module m\nfn f(inout x: Int) { x = x++ }\n", False),
    ("postfix return rejected", "module m\nfn f(inout x: Int) -> Int { return x++ }\n", False),
    ("postfix prefix rejected", "module m\nfn f(inout x: Int) { ++x }\n", False),
    ("postfix same-line tail rejected", "module m\nfn f(inout x: Int) { x++ x++ }\n", False),
    ("postfix short tail semicolon-free", "module m\nf(inout x: Int) = x++ x++ x\n", True),
    ("tuple field decrement", "f n = x:=(n,0) x.0-- x.0\n", True),
    ("tuple field consecutive stores", "f n = x:=(n,0) x.0-- x.0+=1 x.0\n", True),
    ("tuple field subtraction", "f n = x:=(n,0) x.0--x.0\n", True),
    ("grouped field decrement", "f n = x:=(n,0); ((x).0)-- x.0\n", True),
    ("grouped name decrement", "f n = x:=n; (x)-- x\n", True),
    ("grouped arithmetic", "f n = (n+1)-- n\n", True),
    ("grouped arithmetic update rejected", "f n = (n+1)++ n\n", False),
    ("postfix requires separator before minus", "f n = x:=n x++ -1\n", False),
    ("postfix requires separator before paren", "f n = x:=n x-- (x)\n", False),
    ("postfix requires separator before bracket", "f n = x:=n x++ [x][0]\n", False),
    ("postfix explicit separator", "f n = x:=n x--; (x)\n", True),
    # Bare single-statement control bodies and their separators.
    ("loop with bare if-else", "fn f() { for i in n if i == 0 x++ else x-- }\n", True),
    ("nested loop with break", "fn f() { while let p = next() if p break }\n", True),
    ("nested loop and if", "fn f() { for i in n for j in i if j > 0 x += j }\n", True),
    ("short nested loop", "f(n) = x:=0 for i in n while x<i x++; x\n", True),
    ("nested multiline braces", "fn f() { for i in n if c {\n  x++\n} else x-- }\n", True),
    ("nested trailing comment", "fn f() { for i in n if c x++ /* a\nb */ else x-- }\n", True),
    ("nested condition inside if rejected", "fn f() { if c if d x++ else x-- }\n", False),
    ("nested loop inside if rejected", "fn f() { if c for i in n x += i }\n", False),
    ("nested loop inside else rejected", "fn f() { if c x++ else while d x-- }\n", False),
    ("nested loop missing separator", "fn f() { for i in n if c x++ y++ }\n", False),
    ("nested loop extra else", "fn f() { for i in n if c x++ else y++ else z++ }\n", False),
    ("nested control next line rejected", "fn f() { for i in n\n if c x++ }\n", False),
    ("nested control split header", "fn f() { for i in n /* a\nb */ if c x++ }\n", False),
    ("nested control split statement", "fn f() { for i in n if c /* a\nb */ x++ }\n", False),
    ("bare assign else", "module m\nfn f(c: Bool, inout x: Int) {\n  if c x = 1 else x = 2\n}\n", True),
    ("bare field and index", "fn f(c: Bool) { if c self.v[0]-- else a[i].x = 0 }\n", True),
    ("bare call target rejected", "fn f(c: Bool) { if c g() = 0 }\n", False),
    ("bare computed target rejected", "fn f(c: Bool) { if c x + y++ }\n", False),
    ("bare grouped target rejected", "fn f(c: Bool) { if c (x)++ }\n", False),
    ("bare compound else", "module m\nfn f(c: Bool, inout x: Int) {\n  if c x += 1 else x -= 1\n  if c x *= 2 else x /= 2\n  if c x %= 3 else x = 0\n}\n", True),
    ("bare return optional", "module m\nfn f(c: Bool) -> Int {\n  if c return\n  if c return else return\n  if c return 1 else return 2\n}\n", True),
    ("bare break continue", "module m\nfn f(c: Bool) {\n  if c break else continue\n  while c break\n  while c continue\n}\n", True),
    ("bare while for", "module m\nfn f(c: Bool, n: Int, inout x: Int) {\n  while c x += 1\n  for i in n x += i\n  for i in 0..n x += i\n}\n", True),
    ("bare if let while let", "module m\nfn f(o: Option[Int], inout x: Int) {\n  if let p = o x = 1\n  while let p = o x = 1\n}\n", True),
    ("bare else-if chain", "module m\nfn f(c: Bool, d: Bool, inout x: Int) {\n  if c x = 1 else if d x = 2 else x = 3\n}\n", True),
    ("bare parenthesized fallback", "module m\nfn f(c: Bool, inout x: Int) -> Int {\n  if c x = (g() else 7)\n  if c return (g() else 7)\n  return 0\n}\n", True),
    ("bare mixed braces", "module m\nfn f(c: Bool, inout x: Int) {\n  if c { x = 1 } else x = 2\n  if c x = 1 else { x = 2 }\n}\n", True),
    ("bare short explicit separator", "module m\nf(c: Bool, inout x: Int) = if c x = 1; x = 2\n", True),
    ("bare short else separator", "module m\nf(c: Bool, inout x: Int) = if c x = 1 else x = 2; x = 3\n", True),
    ("bare short else-if separator", "module m\nf(c: Bool, d: Bool, inout x: Int) = if c x = 1 else if d x = 2; x = 3\n", True),
    ("bare short while for", "module m\nf(c: Bool, n: Int, inout x: Int) = if true { while c x += 1; for i in n x += i }\n", True),
    ("bare ordinary separator", "module m\nfn f(c: Bool, inout x: Int) {\n  if c x = 1; x = 2\n  if c x = 1\n  x = 2\n}\n", True),
    ("bare braced multiline retained", "module m\nfn f(c: Bool, inout x: Int) {\n  if c {\n    x = 1\n  } else {\n    x = 2\n  }\n}\n", True),
    ("bare unparenthesized fallback assign rejected", "module m\nfn f(c: Bool, inout x: Int) {\n  if c x = g() else 7\n}\n", False),
    ("bare unparenthesized fallback return rejected", "module m\nfn f(c: Bool) -> Int {\n  if c return g() else 7\n}\n", False),
    ("bare nested control body rejected", "module m\nfn f(c: Bool, d: Bool, inout x: Int) {\n  if c if d x = 1\n}\n", False),
    ("bare nested control rhs rejected", "module m\nfn f(c: Bool, d: Bool, inout x: Int) {\n  if c x = if d { 1 } else { 2 }\n}\n", False),
    ("bare binding rejected", "module m\nfn f(c: Bool) {\n  if c let y = 1\n}\n", False),
    ("bare short binding rejected", "module m\nfn f(c: Bool) {\n  if c y := 1\n}\n", False),
    ("bare expression statement rejected", "module m\nfn f(c: Bool) {\n  if c g()\n}\n", False),
    ("bare break value rejected", "module m\nfn f(c: Bool) {\n  if c break 1\n}\n", False),
    ("bare same-line missing separator rejected", "module m\nfn f(c: Bool, inout x: Int) {\n  if c x = 1 x = 2\n}\n", False),
    ("bare else missing separator rejected", "module m\nfn f(c: Bool, inout x: Int) {\n  if c x = 1 else x = 2 x = 3\n}\n", False),
    ("bare chain missing separator rejected", "module m\nfn f(c: Bool, d: Bool, inout x: Int) {\n  if c x = 1 else if d x = 2 x = 3\n}\n", False),
    ("bare short missing separator accepted", "module m\nf(c: Bool, inout x: Int) = if c x = 1 x = 2\n", True),
    ("bare short chain missing separator accepted", "module m\nf(c: Bool, d: Bool, inout x: Int) = if c x = 1 else if d x = 2 x = 3\n", True),
    ("bare multiline body rejected", "module m\nfn f(c: Bool, inout x: Int) {\n  if c\n    x = 1\n}\n", False),
    ("bare multiline comment rejected", "module m\nfn f(c: Bool, inout x: Int) {\n  if c /* a\n  b */ x = 1\n}\n", False),
    ("bare trailing comment", "fn f(c: Bool, inout x: Int) { if c x++ /* a\nb */\n}\n", True),
    ("bare comment before else", "fn f(c: Bool, inout x: Int) { if c x++ /* a\nb */ else x-- }\n", True),
    ("bare comment before separator", "fn f(c: Bool, inout x: Int) { if c x++ /* a\nb */; x-- }\n", True),
    ("comment alone cannot separate statements", "fn f(c: Bool, inout x: Int) { if c x++ /* a\nb */ x-- }\n", False),
    ("bare continued expression", "fn f(c: Bool, inout x: Int) { if c x = 1 /* a\nb */ + 2 }\n", False),
    ("bare colon rejected", "module m\nfn f(c: Bool, inout x: Int) {\n  if c: x = 1\n}\n", False),
    # Sweat 1.1.5: min=/max=, var lists/arrays, for forms, named results,
    # colon bodies, #expr, semicolon-free short bare statements.
    ("arithmetic chain", "f n = var h for i=n {h*=31 +=i %=17} h\n", True),
    ("bare arithmetic chain", "f n = x:=n if n>0 x*=n+1 /=n x\n", True),
    ("plain assignment in chain", "f n = x:=n x+=1 =2 x\n", False),
    ("chain indexed destination", "f n = var x[7] x[n]+=1 %=2 x[n]\n", True),
    ("bare chain computed index", "f n = var x[7] if n>0 x[x[n]]+=1 %=2 x[n]\n", True),
    ("chain nested destination", "f n = x[n][n]+=1 %=2 n\n", False),
    ("bare chain field destination", "f n = if n>0 x.y+=1 %=2 n\n", False),
    ("chain as expression", "f n = x:=n return (x+=1 %=2)\n", False),
    ("minmax assign", "module m\nfn f() -> Int {\n  var v: Int = 10\n  v min= 3\n  v max= 8\n  v\n}\n", True),
    ("minmax short", "module m\nf(inout v: Int) = v min= 3 v max= 8 v\n", True),
    ("minmax index place", "module m\nfn f(a: [Int; 4]) -> Int {\n  var b = a\n  b[0] min= 1\n  b[0]\n}\n", True),
    ("minmax bare body", "module m\nfn f(c: Bool, inout v: Int) {\n  if c v min= 1 else v max= 2\n}\n", True),
    ("minmax spaced rejected", "module m\nfn f() {\n  var v: Int = 1\n  v min = 2\n}\n", False),
    ("min max as names", "module m\nfn f() -> Int {\n  var min: Int = 10\n  var max: Int = 3\n  max min= 2\n  min max= 9\n  min + max\n}\n", True),
    ("var array shorthand", "module m\nfn f() -> Int {\n  var table[257]\n  table[0] = 1\n  table[0]\n}\n", True),
    ("var array typed", "module m\nfn f() -> Int {\n  var buf[16]: U8\n  buf[15] = 3u8\n  1\n}\n", True),
    ("var array short", "module m\nfilltab n = var table[257] table[0] = n table[256]\n", True),
    ("var array spaced rejected", "module m\nfn f() {\n  var v [3]\n}\n", False),
    ("var array spaced short rejected", "module m\nf n = var v [n] v\n", False),
    ("var list", "module m\nfn f() -> Int {\n  var a, b\n  a = 1\n  b = 2\n  a + b\n}\n", True),
    ("var list short", "module m\nqsum n = var i, v for i in n v += i v\n", True),
    ("var list mixed array first", "module m\nfn f() -> Int {\n  var table[257], best\n  table[3] = 4\n  best = table[3]\n  best\n}\n", True),
    ("var list mixed array second", "module m\nfn f() -> Int {\n  var best, table[257]\n  best = 1\n  best\n}\n", True),
    ("var list init rejected", "module m\nfn f() {\n  var a, b = 1\n}\n", False),
    ("var list trailing comma rejected", "module m\nfn f() {\n  var a,\n}\n", False),
    ("var list annotation rejected", "module m\nfn f() {\n  var a, b: Int = 1\n}\n", False),
    ("for direct element", "module m\nfn f(s: ArgView) -> Int {\n  var t: Int = 0\n  for x in s { t += x }\n  t\n}\n", True),
    ("for direct element eq", "module m\nfn f(s: ArgView) -> Int {\n  var t: Int = 0\n  for x = s { t += x }\n  t\n}\n", True),
    ("for indexed", "module m\nfn f(s: ArgView) -> Int {\n  var t: Int = 0\n  for i, x in s { t += i + x }\n  t\n}\n", True),
    ("for indexed eq short", "module m\nqidx s = t := 0 for i, x = s t += i * 100 + x t\n", True),
    ("for tuple pattern retained", "module m\nfn f(ps: List[(Int, Int)]) -> Int {\n  var t: Int = 0\n  for (a, b) in ps { t += a + b }\n  t\n}\n", True),
    ("for eq range", "module m\nfn f(n: Int) -> Int {\n  var t: Int = 0\n  for i = 1..=n { t += i }\n  t\n}\n", True),
    ("for eq count hash", "module m\nfn f(s: ArgView) -> Int {\n  var t: Int = 0\n  for i = #s { t += 1 }\n  t\n}\n", True),
    ("for stepped range", "module m\nfn f(n: Int) -> Int {\n  var t: Int = 0\n  for i in 0..n by 2 { t += i }\n  t\n}\n", True),
    ("for stepped inclusive", "module m\nfn f() -> Int {\n  var t: Int = 0\n  for i = 1..=10 by 3 { t += i }\n  t\n}\n", True),
    ("for stepped count", "module m\nfn f(n: Int) -> Int {\n  var t: Int = 0\n  for i in n by 2 { t += i }\n  t\n}\n", True),
    ("for assignment to by", "f n = var by for i=n by=i by\n", True),
    ("for update to by", "f n = var by for i=0..n by+=i by\n", True),
    ("counter compound by", "f n = var by while i=0..n by max=i by\n", True),
    ("counter decrement by", "f n = var by while i=0, i<n by-- by+1\n", True),
    ("by decrement before conditional", "f n = var by for i=n by-- by<0?by:9\n", True),
    ("by decrement before another update", "f n = var by for i=n by-- by-- by++ by\n", True),
    ("by decrement before parallel store", "f n = var by q:=2 for i=n by-- by,q=q,by by-q\n", True),
    ("by decrement before if", "f n = var by for i=n by-- if n>0 {by} else {0}\n", True),
    ("by decrement before reduction", "f n = var by for i=n by-- sum j=n:j+by\n", True),
    ("by decrement before nested control", "f n = var by for i=n by-- by-- if n>1 by++ by\n", True),
    ("by decrement then branches", "f n = var by while i=0..n by-- if n>0 {by++} else {by--} by+=n by\n", True),
    ("by decrement then stores", "f n = var by for i=n by-- if n>0 {by+=n; by+=1} else {by=7} by+=n by\n", True),
    ("by decrement then match", "f n = var by for i=n by-- match n {4 {by+=n.abs()} _ {by--}} by+=n by\n", True),
    ("by decrement then nested if", "f n = var by for i=n by-- if n>0 {if n>1 {by++} else {by=3}} else {by--} by+=1 by\n", True),
    ("by decrement then reduction update", "f n = var by for i=n by-- if n>0 {by+=sum j=n {j}} else {by--} by+=1 by\n", True),
    ("by decrement before early return", "f n = var by for i=n by-- if n>0 {return by} else {by+=1} by+=n by\n", True),
    ("by decrement then negative pattern", "f n = var by for i=n by-- match n {4 {by+=1} -2 {return 2} _ {return n}} by+=n by\n", True),
    ("by decrement then inner loop", "f n = var by for i=n by-- if n>0 {while by<1 {by++}} else {return n} by+=1 by\n", True),
    ("by decrement then nested match", "f n = var by for i=n by-- if n>0 {match n {4 {by+=1} _ {return by}}} else {return 3} by+=n by\n", True),
    ("by decrement missing gap", "f n = var by for i=n by--by\n", False),
    ("by decrement before continuation", "f n = var by for i=n by-- (by)\n", False),
    ("for indexed by", "f n = var by[1] for i=n by[0]=i by[0]\n", True),
    ("for parallel by", "f n = var by v:=1 for i=n by,v=v,by+v by\n", True),
    ("for step negations", "f n = var v for i=n by -- n v+=i v\n", True),
    ("for step negated reduction", "f n = var v for i=n by -- sum j=2 {j+1} v+=i v\n", True),
    ("for step negated if", "f n = var v for i=n by -- if n>0 {v+=1; 2} else {1} v+=i v\n", True),
    ("for step negated match", "f n = var v for i=n by -- match n {0 {1} _ {2}} v+=i v\n", True),
    ("for step negated if with return", "f n = var v for i=n by -- if n>0 {return 7} else {2} v+=i v\n", True),
    ("for step store then return", "f n = var v for i=n by -- if n>4 {v+=1 return v+n} else {2} v+=i v\n", True),
    ("for step binding then return", "f n = var v for i=n by -- match n {4 {z:=n return z} _ {2}} v+=i v\n", True),
    ("for step negated match and block", "f n = var v for i=n by -- match n {0 {1} _ {v+=1; 2}} {v+=i} v\n", True),
    ("for step before max", "f n = var max for i=n by -- n max=i max\n", True),
    ("for step with subtraction", "f n = var v for i=n by -- n--1 v+=i v\n", True),
    ("counter step rejects negations", "f n = var v while i=0..n by -- n v+=i v\n", False),
    ("for indexed step", "f n = var v for i=n by [2][0] v+=i v\n", True),
    ("for indexed step before max", "f n = var max for i=n by [2][0] max=i max\n", True),
    ("for updating element of by", "f n = var by[1] for i=n by[0] max=i by[0]\n", True),
    ("by after open range", "dispatch d(k,n) -> v {\n  each i=n\n  0 var by for 1.. by=i by\n"
                            "  1 var by while 1.. by++ by\n  _ for by=n v+=by\n}\n", True),
    ("for by as names", "module m\nfn f() -> Int {\n  var by: Int = 3\n  var acc: Int = 0\n  for i in by { acc += i }\n  for i in 0..by by by { acc += i }\n  for i in 0..6 by by { acc += i }\n  acc\n}\n", True),
    ("for simd prefix", "module m\nfn f(n: Int) -> Int {\n  var t: Int = 0\n  simd for i in 0..n by 2 { t += i }\n  t\n}\n", True),
    ("for par prefix eq", "module m\nfn f(n: Int) -> Int {\n  var t: Int = 0\n  par for i = n { t += i }\n  t\n}\n", True),
    ("for par simd prefix indexed", "module m\nfn f(s: ArgView) -> Int {\n  var t: Int = 0\n  par simd for i, x in s { t += i + x }\n  t\n}\n", True),
    ("for simd short", "module m\nqsum n = s:=0 simd for i=n s+=i s\n", True),
    ("for par simd nested bare", "module m\nfn f(n: Int) -> Int {\n  var t: Int = 0\n  for i in n par simd for j in n t += j\n  t\n}\n", True),
    ("for prefix names preserved", "module m\nfn f() -> Int {\n  var simd: Int = 1\n  var par: Int = 2\n  simd + par\n}\n", True),
    ("comptime par simd for field", 'module m\nfn f() {\n  comptime par simd for v in @variants(Color) {\n    print(v)\n  }\n}\n', False),
    ("for simd par order rejected", "module m\nfn f(n: Int) {\n  simd par for i in n { }\n}\n", False),
    ("for simd repeated rejected", "module m\nfn f(n: Int) {\n  simd simd for i in n { }\n}\n", False),
    ("for par par rejected", "module m\nfn f(n: Int) {\n  par par for i in n { }\n}\n", False),
    ("for wrong prefix word rejected", "module m\nfn f(n: Int) {\n  foo for i in n { }\n}\n", False),
    ("for no separator rejected", "module m\nfn f(n: Int) {\n  for i n { }\n}\n", False),
    ("for step wrong keyword rejected", "module m\nfn f(n: Int) {\n  for i in n foo 2 { }\n}\n", False),
    ("named long zero", "module m\nfn f(n: Int) -> out: Int {\n  out = n * 2\n}\n", True),
    ("named long init", "module m\nfn f(n: Int) -> v: Int = 10 {\n  v += n\n}\n", True),
    ("named long init before where", "module m\nfn f[T](x: T) -> v: T = x where T: Eq {\n  v\n}\n", True),
    ("named long init after where", "module m\nfn f[T](x: T) -> v: T where T: Eq = x {\n  v\n}\n", True),
    ("named long plain init rejected", "module m\nfn f() -> Int = 1 {\n  1\n}\n", False),
    ("named shorthand method init", "module m\nstruct S { x: Int }\nimpl S { fn get -> v: Int = 40 { v += self.x } }\n", True),
    ("named trait init rejected", "module m\ntrait T { fn f() -> v: Int = 1; }\n", False),
    ("named short zero untyped", "module m\nq0 n->v=x:=n while x>0:x/=5 v+=x\n", True),
    ("named short zero typed", "module m\nq1 n->v: Int=v=n*2\n", True),
    ("named short init untyped", "module m\nq81 n->v=1:i:=2 while i<=n:v=v*i i++\n", True),
    ("named short init typed", "module m\ntyped1 x->v: Int=100:v+=x\n", True),
    ("named short init expr", "module m\nadd1 x->v=x+1:v*=2\n", True),
    ("named short zero for owns colon", "module m\nsumf1 x->v=for i=1..=x:v+=i\n", True),
    ("named short init uppercase rejected", "module m\nf x->Int=1:v++\n", False),
    ("colon while", "module m\nq0 n->v=x:=n while x>0:x/=5 v+=x\n", True),
    ("colon for", "module m\nq6 n->a=b:=1 for i=n:t:=(a+b)%1000003 a=b b=t\n", True),
    ("colon if else", "module m\nf s->v=var left while left < 1: if left < 0: left++ else: left--\n", True),
    ("colon loop", "module m\nqloop n->v=i:=0 loop:v+=i i++ if i>=n break\n", True),
    ("colon nested", "module m\nq33 s->v=for i=#s:var total for j=i..#s:total+=s[j]-53 if total==0 v++\n", True),
    ("colon in braces", "module m\nnest(a: [Int; 2]) -> v: Int = 0:for i=#a {t:=0 for j=1..=i:t+=a[j-1] v+=t}\n", True),
    ("colon bare if inside", "module m\nq7 n->v=x:=n while x>1:if x%2==0 x/=2 else x=3*x+1 v++\n", True),
    ("colon semicolons inside", "module m\nf n->v=0:while n>0: n--; v++\n", True),
    ("empty control tail rejected", "f n->v=for i=n:\n", False),
    ("empty then tail rejected", "f n->v=if n>0: else:v=1\n", False),
    ("empty reduction tail rejected", "f n = sum j=n:\n", False),
    ("empty bisection tail rejected", "f n = bisect j=n:\n", False),
    ("colon normal fn rejected", "module m\nfn f(n: Int) -> Int {\n  var v = 0\n  while n > 0: v++\n  v\n}\n", False),
    ("colon multiline rejected", "module m\nq n->v=while n>0\n:v++ n--\n", False),
    ("colon assert space rejected", "module m\nf n->v=0:while n>0: assert n>0 n-- v++\n", False),
    ("colon break space rejected", "module m\nf n->v=0:while n>0: break v++\n", False),
    ("hash length", "module m\nfn f(s: ArgView) -> Int {\n  #s\n}\n", True),
    ("hash arithmetic", "module m\nfn f(s: ArgView) -> Int {\n  #s / 2 + #s - 1\n}\n", True),
    ("hash string interp", "module m\nfn f(s: ArgView) -> String {\n  \"{#s}\"\n}\n", True),
    ("hash raw strings", "module m\nfn f() -> String {\n  let a = r#\"raw #s {x}\"#\n  let b = #\"raw\"#\n  a + b\n}\n", True),
    ("hash char literal", "module m\nfn f() -> Char {\n  '#'\n}\n", True),
    ("hash double rejected", "module m\nfn f(s: ArgView) -> Int {\n  ##s\n}\n", False),
    ("short bare postfix sequence", "module m\ninc2(inout x) = x++ x++ x\n", True),
    ("short bare if else postfix tail", "module m\ncondE(inout x) = if false x++ else x-- x\n", True),
    ("short bare assign tail", "module m\nassignT(inout x) = if true x = 1 x\n", True),
    ("short bare return tail", "module m\nsign(x) = if x < 0 return -1 x\n", True),
    ("short bare while postfix tail", "module m\nwdn n = i := n while i > 0 i-- i\n", True),
    ("short bare for nested if tail", "module m\nnecnt n = s := 0 for i in n if i % 2 == 0 s++ s\n", True),
    ("short bare minus continuation rejected", "module m\nf(inout x) = if true x++ -1 x\n", False),
    ("short bare paren continuation rejected", "module m\nf(inout x) = if true x++ (x)\n", False),
    ("normal postfix space rejected", "module m\nfn f(inout x: Int) { x++ x }\n", False),
    ("normal bare assign space rejected", "module m\nfn f(c: Bool, inout x: Int) { if c x = 1 x }\n", False),
    ("short expr space rejected", "module m\nf(x) = x x\n", False),
    ("numeric predicate", "module m\nf n = flag n>0&&all i=n:i<10\n", True),
    ("numeric predicate in sum", "module m\nf n = sum i=n:flag i>0\n", True),
    ("flag variable", "module m\nf flag = x:=flag x\n", True),
    ("flag call", "module m\nf n = flag(n)\n", True),
    ("flag predicate terminator", "module m\nf n = flag n>0 n\n", False),
    ("short assert space rejected", "module m\nf(x) = assert x > 0 x\n", False),
    ("suite q47 line", "module m\nq47 s=var table[257] half:=#s/2 width:=#s-half for j=width+1 table[j]=j for i=1..=half {diag:=table[0] table[0]=i for j=1..=width:old:=table[j] v:=diag if s[i-1]!=s[half+j-1] v++ v min=old+1 v min=table[j-1]+1 table[j]=v diag=old} table[width]\n", True),
    ("suite q66 line", "module m\nq66 s->v=10:var table[257] for i=10 table[i]=i for i=#s by 2:a:=table[s[i]-48] b:=table[s[i+1]-48] if a!=b:v-- for j=10 if table[j]==b table[j]=a\n", True),
    ("comptime fn named init", "module m\ncomptime fn csum(n: Int) -> v: Int = 0 {\n  for i = 1..=n { v += i }\n}\n", True),
    ("comptime call expr", "module m\nfn f() -> Int {\n  let a = comptime g(5)\n  a\n}\n", True),
    ("comptime as name", "module m\nfn f() -> Int {\n  let comptime = 1\n  comptime\n}\n", True),
    ("comptime fn plain", "module m\ncomptime fn f() -> Int {\n  1\n}\n", True),
    ("suite q28 line", "module m\nq28 s->v=var left right:=#s-1 var lo,hi while left<=right:x:=s[left] y:=s[right] if x<y:lo max=x v+=lo-x left++ else:hi max=y v+=hi-y right--\n", True),
    # Sweat 1.1.5 V6: ternary conditional, containment, reductions/quantifiers.
    ("ternary basic", "module m\nfn f(c: Bool) -> Int { return c ? 10 : 20 }\n", True),
    ("ternary precedence", "module m\nfn f(x: Int, y: Int) -> Int { return x > 0 && y > 0 ? 1 : 0 }\n", True),
    ("ternary right assoc", "module m\nfn f(a: Int) -> Int { return a == 1 ? 100 : a == 2 ? 200 : 300 }\n", True),
    ("ternary nested then", "module m\nfn f(c: Bool, d: Bool) -> Int { return c ? d ? 1 : 2 : 3 }\n", True),
    ("ternary parenthesized", "module m\nfn f(x: Int) -> Int { return (x > 0 ? x : 0 - x) * 2 }\n", True),
    ("postfix question still propagates", "module m\nfn inner() io fails E -> Int { return 5 }\nfn f() io fails E -> Int { return inner()? + 1 }\n", True),
    ("ternary branch propagates", "module m\nfn inner() io fails E -> Int { return 5 }\nfn f(c: Bool) io fails E -> Int { return c ? inner()? : 0 }\n", True),
    ("ternary short binding", "module m\nf(c) = v := c ? 1 : 0 v\n", True),
    ("ternary missing colon rejected", "module m\nfn f(c: Bool) -> Int { return c ? 1 }\n", False),
    ("ternary missing else rejected", "module m\nfn f(c: Bool) -> Int { return c ? 1 : }\n", False),
    ("bare ternary else stolen rejected", "module m\nfn f(c: Bool, inout x: Int) { if c x = c ? 1 : 2 else x = 3 }\n", False),
    ("contain range excl", "module m\nfn f(x: Int) -> Bool { return x in 1..5 }\n", True),
    ("contain range incl", "module m\nfn f(x: Int) -> Bool { return x in 1..=5 }\n", True),
    ("contain list", "module m\nfn f(x: Int) -> Bool { return x in [1, 7, 9] }\n", True),
    ("contain empty list", "module m\nfn f(x: Int) -> Bool { return x in [] }\n", True),
    ("contain strings", "module m\nfn f() -> Bool { return \"x\" in [\"a\", \"x\", \"z\"] }\n", True),
    ("contain arithmetic lhs", "module m\nfn f(x: Int) -> Bool { return x + 1 in 1..=5 }\n", True),
    ("contain in if", "module m\nfn f(x: Int) -> Int {\n  var a = 0\n  if x in 1..=9 { a++ }\n  a\n}\n", True),
    ("contain scalar rejected", "module m\nfn f(x: Int) -> Int { if x in 5 { return 1 } return 0 }\n", False),
    ("contain name rejected", "module m\nfn f(x: Int, xs: Int) -> Bool { return x in xs }\n", False),
    ("contain chained rejected", "module m\nfn f(x: Int) -> Bool { return x in 1..5 in 1..9 }\n", False),
    ("abs method shapes", "module m\nfn f(x: Int) -> Int { return (0 - x).abs() + Int.min.abs() }\n", True),
    ("reduction sum colon", "module m\nfn f() -> Int { return sum i=1..=10: i }\n", True),
    ("reduction count guard", "module m\nfn f() -> Int { return count i=1..100 if i % 2 == 0: i % 2 == 0 }\n", True),
    ("reduction max unseeded", "module m\nfn f() -> Int { return max i=-5..0: i }\n", True),
    ("reduction max seed", "module m\nfn f() -> Int { return max(-3) i=5..5: i }\n", True),
    ("reduction min seed", "module m\nfn f() -> Int { return min(55) i=1..5: i }\n", True),
    ("reduction product", "module m\nfn f() -> Int { return product i=2..=6: i }\n", True),
    ("scaled product", "f n = product i=n over i+1: i+2\n", True),
    ("scaled sum", "f n = sum i=n for j=i if j>0 mod j: i+j\n", True),
    ("live sum", "f n = sum while i=1, i<n by 2 mod 7:i\n", True),
    ("live product", "f n = product while i=1..=n { i }\n", True),
    ("implicit scales", "dispatch f(k,n) {\n  each i=n\n  0 product over i+1:i+2\n  1 sum while 2..= mod i:7\n  _ product 1..=4 over i:i+1\n}\n", True),
    ("nested scales", "dispatch f(k,n) {\n  each i=n\n  each j=n\n  0 sum while if i>0 mod n:i\n  1 sum while by 2 mod n:i\n  _ product for mod 7:i+j\n}\n", True),
    ("scale as binding", "f n = sum mod=n:mod\n", True),
    ("scale on count", "f n = count i=n mod 3:i>0\n", False),
    ("scale unknown", "f n = sum i=n under 3:i\n", False),
    ("live count", "f n = count while i=0..n:i>0\n", False),
    ("reduction product seed rejected", "module m\nfn f() -> Int { return product(2) i=1..3: i }\n", False),
    ("reduction find index", "module m\nfn f(s: ArgView) -> Int { return find(#s) i,x=s: x==32 }\n", True),
    ("reduction streak", "module m\nfn f() -> Int { return streak i=6 if i!=1: i<4 }\n", True),
    ("reduction projection", "module m\nfn f() -> Int { return sum.square i=5:i-2 }\n", True),
    ("exclusive prefix", "module m\nfn f() -> Int { return max exclusive sum i=5:i-2 }\n", True),
    ("bad prefix", "module m\nfn f() -> Int { return max exclusive size i=5:i-2 }\n", False),
    ("relative pairs", "module m\ndispatch f(k,n) {\n each i=n\n span evens=0..n by 2\n each j=n\n 0 sum evens after:i*j\n 1 count before:i>j\n _ argmin(0) ..9:i\n}\n", True),
    ("missing pair extent", "module m\ndispatch f(k,n) {\n each i=n\n _ sum after:i\n}\n", False),
    ("reduction chain", "f s = chain i,x=s: s[i-1]<x\n", True),
    ("chain filtered", "f n = chain i=n for j=i if j!=0 { j<i }\n", True),
    ("chain seed rejected", "f n = chain(1) i=n:i>2\n", False),
    ("steps with counter", "f n = steps i while i*i<=n\n", True),
    ("steps seeded", "f n = steps(2) p while p<n { p++ }\n", True),
    ("steps anonymous", "f n = x:=n steps while x>0:x/=2\n", True),
    ("steps seeded anonymous", "fn f() -> Int { var n=10; steps(1) while n>1 { n/=2 } }\n", True),
    ("steps nested", "f n = max i=n:steps j while j<i\n", True),
    ("steps window", "dispatch f(k,n) {\n  each i=n\n  _ steps .. while i<n\n}\n", True),
    ("steps missing window", "f n = steps .. while i<n\n", False),
    ("fixed window", "dispatch f(k,n) {\n  each i=n\n  _ at 2:i+1\n}\n", True),
    ("bound window", "dispatch f(k,n) {\n  each i=n\n  each j=n\n  _ sum:at j=i+1:j*i\n}\n", True),
    ("position needs window", "f n = at 2:n\n", False),
    ("position call", "f n = at(n)+1\n", True),
    ("live all", "f n = all p=2 while p*p<=n:n%p!=0?1:0\n", True),
    ("live any", "f n = var k any inout k while k<n:k==2?1:0\n", True),
    ("descending search", "f n = find(0) k=n down 0:k%4==0\n", True),
    ("find projection", "f n = find i=n:i>2 -> i+1\n", True),
    ("bad projection", "fn f() -> Int { return sum i=4:i -> i+1 }\n", False),
    ("bad direction", "fn f() -> Int { return find i=4 sideways 0:true }\n", False),
    ("steps call", "f n = steps(n)+1\n", True),
    ("steps missing body", "fn f() -> Int { return steps while false }\n", False),
    ("steps bad name", "fn f() -> Int { return steps _ while false }\n", False),
    ("steps bad head", "fn f() -> Int { return count i while false }\n", False),
    ("steps for rejected", "fn f() -> Int { return steps i=10:i }\n", False),
    ("bisect short", "f n = bisect m=n:m<4\n", True),
    ("bisect bounds", "f n = bisect last m in -8..n { m*m<=n }\n", True),
    ("bisect name last", "f n = bisect last=10:last<n\n", True),
    ("bisect call", "f n = bisect(n)+4\n", True),
    ("bisect wildcard", "fn f() -> Int { return bisect _=4: true }\n", False),
    ("bisect inclusive", "fn f() -> Int { return bisect m=1..=4: true }\n", False),
    ("bisect wrong modifier", "fn f() -> Int { return bisect seek m=4: true }\n", False),
    ("bisect stride", "fn f() -> Int { return bisect m=4 by 2: true }\n", False),
    ("bisect guard", "fn f() -> Int { return bisect m=4 if m!=2: true }\n", False),
    ("bisect extra", "fn f() -> Int { return bisect m=4 for j=m: true }\n", False),
    ("bisect seed", "fn f() -> Int { return bisect(3) m=10: true }\n", False),
    ("digit loops", "module m\nfn f(n: Int) { var x; for bits(8) b in n { x+=b }; for digits d=n x+=d }\n", True),
    ("reduction digits", "f n = sum digits d=n for bits b=d if d>2:b\n", True),
    ("seeded digits", "f n = find(0) digits(6) d in n:d>3\n", True),
    ("bare bits", "f n = var x for bits b=n x+=b x\n", True),
    ("digits as names", "f n = sum digits=n for bits=digits:bits\n", True),
    ("pack bits", "f n = pack bits(24) of n\n", True),
    ("pack radix", "f n = pack 10 i=1..n mod 13:i\n", True),
    ("pack named base", "f n = pack n i=2 for j=2 if i!=j over n:j\n", True),
    ("pack digits clause", "f n = pack 10 digits d=n:d\n", True),
    ("pack each", "dispatch d(k,n) {\n  each i=n\n  span part=1..n\n  0 pack 7 mod 3:i\n  1 pack 10 part mod n:i\n  _ pack n ..2:i\n}\n", True),
    ("pack call", "f n = pack(n)\n", True),
    ("pack missing base", "f n = pack i=1..n:i\n", False),
    ("pack no live clause", "f n = pack 10 while i=n:i\n", False),
    ("invalid pack scale", "f n = pack 10 i=3 byten n:i\n", False),
    ("sum digits", "f n = sum digits of (n+1)\n", True),
    ("explicit of", "f n = sum bits of=n:of\n", True),
    ("sum quotients", "f n = sum quotients(3) of n\n", True),
    ("quotient clause", "f n = sum quotients(4) q=n:q\n", True),
    ("bad divisor", "f n = sum quotients(1) of n\n", False),
    ("missing divisor", "f n = sum quotients of n\n", False),
    ("pack quotients", "f n = pack quotients(2) of n\n", False),
    ("digit defaults", "dispatch d(k,n) {\n  var x=n\n  digits of x\n  each i=n\n  0 sum bits\n  1 pack digits(3)\n  _ sum quotients(4) q:q\n}\n", True),
    ("division seed", "f n = steps(1) divisions(7) of n\n", True),
    ("exact divisions", "f n = steps exact divisions(7) of n\n", True),
    ("exact update", "f n = x:=n while x/=3 exactly x\n", True),
    ("live exact update", "f n = d:=2 x:=n if d divides x {while x/=d exactly} x\n", True),
    ("wrong marker", "f n = x:=n while x/=2 roughly x\n", False),
    ("comparison chain", "f n = 2 divides n==0\n", False),
    ("divides call", "f n = x:=n divides(x)\n", True),
    ("divides variable", "f divides = x:=1 divides-1\n", True),
    ("divides then named assignment", "f n = var max if 2 divides n max=n max\n", True),
    ("is pattern chain", "fn f(e: E) -> Bool { if e is .post(u, b) && parse_cmd(b) is .join(r) { true } else { false } }\n", True),
    ("is pattern standalone", "fn f(e: E) -> Bool { let ok = e is .post(_, _); !(e is .login(_)) && ok }\n", True),
    ("is contextual identifier", "fn is(x: Int) -> Int { let is = x + 1; is }\n", True),
    ("is call in short body", "f n = x:=n is(x)\n", True),
    ("is field in short body", "f is = x:=1 is.a\n", True),
    ("is sub in short body", "f is = x:=1 is-1\n", True),
    ("is tuple in short body", "f(p: (Int, Int)) -> Bool = p is (1, 2)\n", True),
    ("is neg int in short body", "f(x: Int) -> Bool = x is -9\n", True),
    ("is chaining rejected", "fn f(e: E) -> Bool { e is .post(_, _) == true }\n", False),
    ("list comprehension single line", "fn f(xs: List[Int]) -> List[Int] { [x * 2 for x in xs if x > 0] }\n", True),
    ("list comprehension multiline is chain", "fn f(events: List[E]) -> List[String] {\n  [\n    \"{u} -> #{r}\"\n    for e in events\n    if e is .post(u, b)\n    && parse_cmd(b) is .join(r)\n  ]\n}\n", True),
    ("list comprehension indexed step", "fn f(xs: List[Int]) -> List[Int] { [i + x for i, x = xs for j in 0..10 by 2 if j > 0] }\n", True),
    ("list comprehension if before for rejected", "fn f(xs: List[Int]) -> List[Int] { [x if x > 0 for x in xs] }\n", False),
    ("steps parallel body", "f n = var a b:=1 steps i while i<n:a, b=b, a+b\n", True),
    ("reduction subscript", "f n = var t[8] t[(sum i=n:i)]\n", True),
    ("wrong division mode", "f n = steps fuzzy divisions(7) of n\n", False),
    ("division by one", "f n = steps divisions(1) of n\n", False),
    ("missing digit default", "dispatch d(k,n) {\n  each i=n\n  _ sum bits\n}\n", False),
    ("bad digit default", "dispatch d(k,n) {\n  digits on n\n  _ sum bits\n}\n", False),
    ("implicit source before guard", "dispatch d(k,n) {\n  digits of n\n  _ sum bits b if b==1:b\n}\n", False),
    ("implicit source before bare body", "dispatch d(k,n)->v {\n  digits of n\n  _ for bits b v+=b\n}\n", False),
    ("digit width sign", "f n = sum bits(-2) b=n:b\n", False),
    ("digit width suffix", "f n = sum bits(2u64) b=n:b\n", False),
    ("digit width range", "f n = sum digits(9223372036854775808) d=n:d\n", False),
    ("digit misspelling", "f n = sum digit d=n:d\n", False),
    ("digit step", "f n = sum digits d=n by 2:d\n", False),
    ("simd bits", "fn f(n: Int) { simd for bits b=n { let _ = b } }\n", False),
    ("default inclusive and searches", "module m\ndispatch f(k,n) {\n  each i=n\n  0 product 1..=:i\n  1 streak(1) 1..=-1:i>2\n  _ find(n) 1..:i>3\n}\n", True),
    ("reduction all any", "module m\nfn f() -> Int {\n  var a = 0\n  let t = all i=1..10: i < 10\n  if t { a++ }\n  let u = any i=1..10: i == 7\n  if u { a += 10 }\n  a\n}\n", True),
    ("reduction chained clauses", "module m\nfn f() -> Int { return sum i=1..4 for j=1..3: i * j }\n", True),
    ("reduction chained guard", "module m\nfn f() -> Int { return count i=1..20 for j=1..i if j % 2 == 0: j % 2 == 0 }\n", True),
    ("reduction braced normal", "module m\nfn f() -> Int { return sum i=1..5 { let t = i * 2; t + 1 } }\n", True),
    ("reduction braced function tail", "module m\nfn f() -> Int {\n  sum i=5 {\n    i * 2\n  }\n}\n", True),
    ("max tuple clause", "module m\nfn f() -> Int { max (a,b)=[(1,2)] { a+b } }\n", True),
    ("reduction braced short", "module m\nf n = s := sum i=1..n { t := i * 2 t } s\n", True),
    ("reduction braced short tail", "f n = sum i=n { i }\n", True),
    ("reduction braced short return", "f n = var x return sum i=n { i+x }\n", True),
    ("reduction nested", "module m\nfn f() -> Int { return sum i=1..3: sum j=1..3: i * j }\n", True),
    ("reduction in parens binary", "module m\nfn f() -> Int { return (sum i=1..3: i) * 10 }\n", True),
    ("reduction as arg", "module m\nfn g(n: Int) -> Int { return n }\nfn f() -> Int { return g(sum i=1..4: i)? }\n", True),
    ("reduction tail binding", "module m\nfn f(s: ArgView) -> Int { return sum i=1..#s: d := s[i] - s[i - 1]; d.abs() }\n", True),
    ("suite q25 line", "module m\nq25 s=sum i=1..#s:d:=s[i]-s[i-1] d.abs()\n", True),
    ("reduction colon tail brace rejected", "module m\nfn f() -> Int { if all i=1..3: i < 9 { return 1 } return 0 }\n", False),
    ("reduction paren condition brace", "module m\nfn f() -> Int { if (all i=1..3: i < 9) { return 1 } return 0 }\n", True),
    ("reduction direct element", "module m\nfn f(s: ArgView) -> Int { return sum c=s: c }\n", True),
    ("reduction indexed clause", "module m\nfn f(s: ArgView) -> Int { return sum i, x=s: x }\n", True),
    ("reduction step clause", "module m\nfn f() -> Int { return sum i=#s by 2: i }\n", True),
    ("reduction guard colon", "module m\nfn f() -> Int { return sum i=1..#s if i > 2: i }\n", True),
    ("reduction all tail ternary outside", "module m\nfn f() -> Int { return all i=1..10: i < 20 ? 1 : 0 }\n", True),
    ("reduction sum tail ternary inside", "module m\nfn f() -> Int { return sum i=1..3: i > 1 ? i : 0 }\n", True),
    ("reduction names shadowed", "module m\nfn f() -> Int { var sum = 5; var count = 6; var max = 7; var all = 8; var any = 9; var acc = sum + count + max + all + any; acc += sum i=1..3: i; acc }\n", True),
    ("reduction names are functions", "module m\nfn sum(n: Int) -> Int { return n + 1 }\nfn count(n: Int) -> Int { return n + 2 }\nfn f() -> Int { return sum(10) + count(10) + (sum i=1..4: i) }\n", True),
    ("reduction comptime consts", "module m\npub const C1: Int = sum i=1..=5: i\npub const C2: Int = (0 - 7).abs()\npub const C3: Bool = 3 in 1..=5\npub const C4: Int = true ? 4 : 5\npub const C6: Bool = all i=1..5: i < 9\npub const C7: Int = max(2) i=1..9: i * i\n", True),
    ("reduction no body rejected", "module m\nfn f() -> Int { return sum i=1..5 }\n", False),
    ("reduction seed nonmax rejected", "module m\nfn f() -> Int { return sum(5) i=1..3: i }\n", False),
    ("reduction seed count rejected", "module m\nfn f() -> Int { return count(5) i=1..3: true }\n", False),
    ("reduction wrong head rejected", "module m\nfn f() -> Int { return total i=1..3: i }\n", False),
    ("reduction literal pat rejected", "module m\nfn f() -> Int { return sum 5=xs: 5 }\n", False),
    ("reduction colon next line rejected", "module m\nfn f() -> Int { return sum i=1..3:\n i }\n", False),
    ("suite q85 line", "module m\nq85 s=all i=97..123:any j=#s:s[j]==i?1:0\n", True),
    ("suite q40 line", "module m\nq40 s=max k=1..=#s-1:all i=k:s[i]==s[#s-k+i]?k:0\n", True),
    ("suite q61 line", "module m\nq61 s=max i=#s by 2 for j=i+2..#s by 2:x:=s[i]-s[j] y:=s[i+1]-s[j+1] x*x+y*y\n", True),
    ("global var typed zero", "module m\nvar calls: Int\nfn f() -> Int { calls }\n", True),
    ("global var typed init", "module m\nvar calls: Int = 0\nfn f() -> Int { calls }\n", True),
    ("global var pub", "module m\npub var calls: Int = 0\n", True),
    ("global var untyped rejected", "module m\nvar x = 1\n", False),
    # GAP-32: immediately-invoked closures (parenthesized and direct braced).
    ("iife paren braced", "module m\nfn f() -> Int {\n  let x = (fn(a: Int) -> Int { a + 1 })(5)\n  x\n}\n", True),
    ("iife paren line", "module m\nfn f() -> Int {\n  let x = (fn(a: Int) a + 1)(5)\n  x\n}\n", True),
    ("iife direct braced", "module m\nfn f() -> Int {\n  let x = fn(a: Int) -> Int { a + 1 }(5)\n  x\n}\n", True),
    ("iife direct stmt", "module m\nfn f() io {\n  fn() io { println(\"hi\") }()\n}\n", True),
    ("iife chained and postfix", "module m\nfn f() fails String -> Int {\n  let a = (fn() -> fn(Int) -> Int { fn(x: Int) -> Int { x + 1 } })()(5)\n  let b = (fn() fails String -> Int { a })()?\n  b\n}\n", True),
    ("iife field projection", "module m\nfn f() -> Int {\n  fn() -> Pt { Pt(x: 3) }().x\n}\n", True),
    # GAP-39: block-local `use` imports.
    ("block local use path", "module m\nfn f() -> Int {\n  use std.math\n  math.min_i64(1, 2)\n}\n", True),
    ("block local use alias semi", "module m\nfn f() -> Int {\n  if true { use std.math as m; m.min_i64(1, 2) } else { 0 }\n}\n", True),
    ("block local use select", "module m\nfn f() -> Int {\n  if true {\n    use std.math (min_i64, max_i64 as mx)\n    min_i64(1, mx(2, 3))\n  } else { 0 }\n}\n", True),
    ("block local pub use rejected", "module m\nfn f() {\n  pub use std.math\n}\n", False),
    ("block local pub pkg use rejected", "module m\nfn f() {\n  pub(pkg) use std.math\n}\n", False),
    # Euclidean modulo, XOR assign, and multi-key dispatch groups.
    ("euclidean modulo", "module m\nfn f(x: Int) -> Int { -x %% 10 }\n", True),
    ("xor assign", "module m\nfn f(inout x: Int) { x ^= 3 }\n", True),
    ("dispatch multi key group", "dispatch d(k, n) {\n  11, 13..=14 {\n    n\n    n+1\n    n+2\n  }\n  44, 76 {\n    1\n    2\n  }\n  _ 0\n}\n", True),
    ("dispatch multi key mismatch rejected", "dispatch d(k, n) {\n  44, 76 {\n    1\n  }\n  _ 0\n}\n", False),
    ("dispatch multi key overlap rejected", "dispatch d(k, n) {\n  1..=3, 2 {\n    1\n    2\n    3\n    4\n  }\n  _ 0\n}\n", False),
    # Stream declarations, mapped windows, depth-1 views, scans, DP, folds, and Wave-1/Wave-2 constructs.
    ("stream mixed with each rejected", "dispatch d(k, n) {\n  stream i = n\n  each j = n\n  _ 0\n}\n", False),
    ("stream mapped window even rejected", "dispatch d(k, s: ArgView) {\n  stream i, x = s\n  stream [a, b, c, d] = s - 48\n  _ 0\n}\n", False),
    ("stream numeric wave12", """dispatch num_suite(k, n) -> v {
  var table[1024]
  digits of n
  stream i = n
  view sq = i * i
  view within = sq <= n
  span upto = 1..=n
  stream j = n
  0 bisect last ..= within
  1 v=n for primes p v-=v/p
  2 sum 1 while within if i divides n:sq<n?i+n/i:i
  3 flag n>=2&&all 2 while within:n%i!=0
  4 count primes
  5 fold 1,0 mod MOD a+b
  6 power 37 mod MOD
  7 sum ratio 997
  8 find 1... i*n%1009==1
  9 memo 1 upto suffix += mod MOD lag i
  10 memo upto 1+min d=[1,4,7] if i>=d lag d
  11, 13..=14 {
    fold 1 mod MOD a+b
    sum bits 3
    pack digits 4
  }
  12 sum quotients 3
  15 steps 1 divisions 8
  16 steps exact divisions 2
  17 sum bits 3 b=n:b
  18 sum bits 3 of 7
  19 steps 2 t while t<5:t++
  20 product 2..= mod 101
  21 sum while 2..= mod i 7
  22 sum 1..= over i i
  23 pack 10
  24 bisect i<3
  25 sum sums i
  26 last sums i
  27 last balance 4..=7 true
  28 max rolling 3 i
  29 sum while upto mod i 7
  30 product while upto mod MOD
  31 memo 1 1..= suffix += mod MOD lag i
  32 memo 1..= 1+min d=[1,4,7] if i>=d lag d
  33 x:=n v=n for primes p of x v-=v/p
  _ -1
}
""", True),
    ("stream text wave12", """dispatch text_suite(k, s: ArgView) -> v {
  var a, b, right, table[1024]
  view length = #s
  view half = #s / 2
  view middle = #s / 2
  stream i, [prev, x, next] = s
  stream [two, one, num, sec, far] = s - 48
  stream [old, _, lag, mid, _, _, _] = s - 53
  stream [_, bin, peer] = table[s - 48]
  view first = i == 0
  view high = x >= 53
  view slot = table[i]
  span tail = 1..#s
  span pair = 0..#s - 1 by 2
  span pairs = 0..#s by 2
  stream j, [back, y, z] = s
  0 65536*sum mod 65521 sums 1 into a+a
  1 sum.abs diff
  2 sum.abs diff 2
  3 sum.square diff diff
  4 pack.zigzag 19 mod MOD diff num
  5 sum diff>0
  6 count diff>0
  7 max(-1) balance exact ==40
  8 last balance ..=8 high
  9 count runs
  10 count runs!=32
  11 count skip 2 high
  12 steps skip 2==37
  13 right=sum num find exclusive sum num==(right-=num)
  14 count(1) !toggle ==34&&==44
  15 flag pack 2 mod 7 num==0
  16 pack 26 mod MOD (x-84)%26
  17 length*sum.square-sq(sum)
  18 abs sum pairs wrap x*z-y*next
  19 max ..half for half.. steps i..half==j..
  20 sum i=2*length:steps rev ..=i/2==(i+1)/2..
  21 find(length) tail i..==..length-i
  22 find(0) rev tail ..i==length-i..
  23 flag ..==rev ..
  24 find "37"
  25 flag every in "_a-z"||!first&&in "0-9"
  26 flag all 97..123 in s
  27 count in "aeiou"
  28 flag all split(4) 46:v=0 every (first||v!=0)&&in "0-9"&&(v*=10 +=num)<=255
  29 max memo 1+max before if y<x table[j]
  30 memo 1 9 for pair if bin==1 peer=1
  31 grid ..middle,middle.. edge i:min(diag+flag a!=b,up+1,left+1)
  32 grid ..middle,middle..:a==b?diag+1:max(up,left)
  33 fold(1) mod MOD:(b when !=48)+(a when !first&&(one==1||one==2&&<=54))
  34 fold 10000 a+a*num/100
  35 fold max(b,a+num)
  36 fold a+(==9?8-a%8:1)
  37 fill 10 for pair if replace 10 bin,peer v++ v
  38 for insert x sum i*slot
  39 for ends:v+=x+y v
  40 -sum num*(1+i%2*2)%%10
  41 sum fit mid*old
  42 find fit ahead==x!=next
  43 for min(a,b)+=num max(a,b)
  44 at 2:length==5&&==58&&(h:=two*10+one)<24&&(m:=sec*10+far)<60?h*60+m:-1
  45 var edge for ..-1 peaks i+num:if i==edge:if (edge=it)==i return -1 v++
  46 max x-mins 58
  47 max x-mins
  48 count tail all before x!=y||prev!=back
  49 count bin++==0
  50 bisect <53
  51 sum (b when !=48)
  52 for {at j=i:while down 0&&table[j-1]>x table[j]=table[j-1] table[j]=x} sum i*slot
  53 for ..10 slot=i table[9]
  54 sum 2 divides length-i?2*num-(9 when high):num
  55 a=1 b=2 for 5 a,b=b,a+b a
  56 for pair v^=x v
  57 sum sums floor 0 x
  58 min(100) sums ceiling 2 x
  59 count suffix sums y==0
  60 find sums tap(inout a, 1)==2 -> i
  61 max rolling 2 x
  62 count rolling 2 x>0
  63 sum sums(x)
  64 var last for last+=x last
  _ -1
}
""", True),
    ("stream bare op section rejected outside stream", "module m\nfn f() -> Bool { == 40 }\n", False),
    ("stream when rejected outside stream", "module m\nfn f(x: Int) -> Int { x when x > 0 }\n", False),
    ("stream chained cmp rejected outside stream", "module m\nfn f(a: Int, b: Int, c: Int) -> Bool { a < b < c }\n", False),
    ("stream expr walrus rejected outside stream", "module m\nfn f(x: Int) -> Int { (a := x) + 1 }\n", False),
    ("stream expr postfix inc rejected outside stream", "module m\nfn f(inout x: Int) -> Int { x++ + 1 }\n", False),
]


def lex_sweat(src: str):
    """Normative Sweat lexer implementing SPEC.md sections 5 and 6."""
    src = src.replace("\r\n", "\n").replace("\r", "\n")
    tokens = []
    i = 0
    n = len(src)
    line = 1
    col = 1

    paren_depth = 0
    brace_stack = [0]
    line_has_non_doc = False
    last_tok_type = None
    in_ensures = False

    def emit(ttype, val, l=line, c=col):
        nonlocal line_has_non_doc, last_tok_type, in_ensures
        if (ttype == "LPAR" and len(tokens) >= 2 and tokens[-2].type == "RPAR"
                and tokens[-1].type == "IDENT" and tokens[-1].value == "drops"):
            tokens[-1] = Token.new_borrow_pos("DROPS", "drops", tokens[-1])
        tokens.append(Token(ttype, val, line=l, column=c, end_line=l + val.count("\n")))
        if ttype != "DOC":
            line_has_non_doc = True
        last_tok_type = ttype
        if ttype == "ENSURES":
            in_ensures = True
        elif ttype == "SEMI":
            in_ensures = False

    def maybe_emit_semi(l, c):
        if (
            line_has_non_doc
            and paren_depth == brace_stack[-1]
            and last_tok_type not in ("LBRACE", "RBRACE", "SEMI")
        ):
            emit("SEMI", "SEMI", l, c)

    while i < n:
        ch = src[i]
        if ch == " ":
            i += 1
            col += 1
            continue
        if ch in "\t\v\f":
            raise SyntaxError(f"E0001 at {line}:{col}: forbidden whitespace")
        if ch == "\n":
            maybe_emit_semi(line, col)
            line_has_non_doc = False
            i += 1
            line += 1
            col = 1
            continue
        if src.startswith("///", i):
            start_col = col
            j = src.find("\n", i)
            if j == -1:
                j = n
            emit("DOC", src[i:j], line, start_col)
            col += j - i
            i = j
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            if j == -1:
                j = n
            col += j - i
            i = j
            continue
        if src.startswith("/*", i):
            depth = 1
            i += 2
            col += 2
            while i < n and depth > 0:
                if src.startswith("/*", i):
                    depth += 1
                    i += 2
                    col += 2
                elif src.startswith("*/", i):
                    depth -= 1
                    i += 2
                    col += 2
                elif src[i] == "\n":
                    i += 1
                    line += 1
                    col = 1
                else:
                    i += 1
                    col += 1
            if depth != 0:
                raise SyntaxError("E0007 unclosed block comment")
            continue
        if ch == "b" and i + 1 < n and src[i + 1] in ('"', "#"):
            start_line, start_col, start_i = line, col, i
            i += 1
            col += 1
            hashes = 0
            while i < n and src[i] == "#":
                hashes += 1
                i += 1
                col += 1
            if i >= n or src[i] != '"':
                raise SyntaxError("E0005 invalid byte string")
            i += 1
            col += 1
            while i < n:
                if src[i] == '"' and (hashes == 0 or src[i + 1 : i + 1 + hashes] == "#" * hashes):
                    i += 1 + hashes
                    col += 1 + hashes
                    break
                if hashes == 0 and src[i] == "\\":
                    i += 2
                    col += 2
                    continue
                if src[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            emit("BYTES", src[start_i:i], start_line, start_col)
            continue
        if ch == "#":
            # Sweat 1.1.5: a standalone `#` not followed by `"` or `#` is the
            # prefix length operator HASH; `#"`/`##"`... open raw strings.
            if i + 1 >= n or src[i + 1] not in ('"', "#"):
                emit("HASH", "#", line, col)
                i += 1
                col += 1
                continue
            start_line, start_col, start_i = line, col, i
            hashes = 0
            while i < n and src[i] == "#":
                hashes += 1
                i += 1
                col += 1
            if i >= n or src[i] != '"':
                raise SyntaxError(f"E0005 reserved # at {start_line}:{start_col}")
            i += 1
            col += 1
            while i < n:
                if src[i] == '"' and src[i + 1 : i + 1 + hashes] == "#" * hashes:
                    i += 1 + hashes
                    col += 1 + hashes
                    break
                if src[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            emit("STRING", src[start_i:i], start_line, start_col)
            continue
        if ch == "r" and i + 1 < n and (src[i + 1] == '"' or src[i + 1] == "#"):
            _j = i + 1
            while _j < n and src[_j] == "#":
                _j += 1
            if _j < n and src[_j] == '"':
                start_line, start_col, start_i = line, col, i
                i += 1
                col += 1
                hashes = 0
                while i < n and src[i] == "#":
                    hashes += 1
                    i += 1
                    col += 1
                i += 1
                col += 1
                while i < n:
                    if src[i] == '"' and src[i + 1 : i + 1 + hashes] == "#" * hashes:
                        i += 1 + hashes
                        col += 1 + hashes
                        break
                    if src[i] == "\n":
                        line += 1
                        col = 1
                    else:
                        col += 1
                    i += 1
                emit("STRING", src[start_i:i], start_line, start_col)
                continue
        if ch == '"':
            start_line, start_col, start_i = line, col, i
            i += 1
            col += 1
            while i < n and src[i] != '"':
                if src[i] == "\\":
                    i += 2
                    col += 2
                    continue
                if src[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            if i >= n:
                raise SyntaxError("E0007 unclosed string")
            i += 1
            col += 1
            emit("STRING", src[start_i:i], start_line, start_col)
            continue
        if ch == "'":
            start_line, start_col, start_i = line, col, i
            i += 1
            col += 1
            if i < n and src[i] == "\\":
                i += 2
                col += 2
                if src[i - 1] == "u" and i < n and src[i] == "{":
                    while i < n and src[i] != "}":
                        i += 1
                        col += 1
                    i += 1
                    col += 1
            elif i < n:
                i += 1
                col += 1
            if i >= n or src[i] != "'":
                raise SyntaxError(f"E0007 unclosed char at {start_line}:{start_col}")
            i += 1
            col += 1
            emit("CHAR", src[start_i:i], start_line, start_col)
            continue
        if ch.isdigit():
            start_line, start_col, start_i = line, col, i
            is_float = False
            if src.startswith(("0x", "0X"), i):
                i += 2
                while i < n and src[i] in "0123456789abcdefABCDEF_":
                    i += 1
            elif src.startswith(("0b", "0B"), i):
                i += 2
                while i < n and src[i] in "01_":
                    i += 1
            else:
                while i < n and (src[i].isdigit() or src[i] == "_"):
                    i += 1
                if last_tok_type != "DOT" and i + 1 < n and src[i] == "." and src[i + 1].isdigit():
                    is_float = True
                    i += 1
                    while i < n and (src[i].isdigit() or src[i] == "_"):
                        i += 1
                    if i < n and src[i] in "eE":
                        i += 1
                        if i < n and src[i] in "+-":
                            i += 1
                        while i < n and (src[i].isdigit() or src[i] == "_"):
                            i += 1
            if i < n and (src[i].isalpha() or src[i] == "_"):
                suf_start = i
                while i < n and (src[i].isalnum() or src[i] == "_"):
                    i += 1
                suf = src[suf_start:i]
                if suf in FLOAT_SUFFIXES:
                    is_float = True
                elif suf not in INT_SUFFIXES:
                    raise SyntaxError(f"Bad numeric suffix {suf}")
            col += i - start_i
            if last_tok_type == "DOT":
                if not re.fullmatch(r"0|[1-9][0-9]*", src[start_i:i]):
                    raise SyntaxError("E0206 expected a plain decimal tuple index")
                emit("TUPLE_INDEX", src[start_i:i], start_line, start_col)
            else:
                emit("FLOAT" if is_float else "INT", src[start_i:i], start_line, start_col)
            continue
        if ch.isalpha() or ch == "_":
            start_line, start_col, start_i = line, col, i
            while i < n and (src[i].isalnum() or src[i] == "_"):
                i += 1
            word = src[start_i:i]
            col += i - start_i
            # After `.`, `result` and `old` name a field or method, not the contextual keyword.
            ens_kw = in_ensures and last_tok_type != "DOT"
            if last_tok_type == "AT" and word in REFLECTION_TOKENS:
                emit(REFLECTION_TOKENS[word], word, start_line, start_col)
            elif word == "comptime" and re.match(r"\s*(?:if\b|for\b|fn\b|\{|\d|[A-Za-z_][A-Za-z0-9_]*\s*(?:\(|\.)|(?:simd|par)[ \t]+(?:simd[ \t]+)?for\b)", src[i:]):
                emit("COMPTIME", word, start_line, start_col)
            elif word == "simd" and re.match(r"[ \t]+for\b", src[i:]):
                emit("SIMD", word, start_line, start_col)
            elif word == "par" and re.match(r"[ \t]+(?:simd[ \t]+)?for\b", src[i:]):
                emit("PAR", word, start_line, start_col)
            elif word == "param" and len(brace_stack) == 1 and re.match(r"\s*[A-Za-z_][A-Za-z0-9_]*\s*:", src[i:]):
                emit("PARAM", word, start_line, start_col)
            elif ens_kw and word == "result":
                emit("RESULT", word, start_line, start_col)
            elif ens_kw and word == "old":
                emit("OLD", word, start_line, start_col)
            elif word in KEYWORDS:
                emit(KEYWORDS[word], word, start_line, start_col)
            else:
                emit("IDENT", word, start_line, start_col)
            continue
        if src.startswith("..==", i):
            emit("DOTDOT", "..", line, col)
            i += 2
            col += 2
            continue
        if src.startswith("++==", i):
            emit("PLUS", "+", line, col)
            emit("PLUS", "+", line, col + 1)
            i += 2
            col += 2
            continue
        if src.startswith("--==", i):
            emit("MINUS", "-", line, col)
            emit("MINUS", "-", line, col + 1)
            i += 2
            col += 2
            continue
        matched = False
        for op, ttype in MULTI_OPS:
            if src.startswith(op, i):
                emit(ttype, op, line, col)
                i += len(op)
                col += len(op)
                matched = True
                break
        if matched:
            continue
        if ch in SINGLE_OPS:
            ttype = SINGLE_OPS[ch]
            if ch in ("(", "["):
                paren_depth += 1
                emit(ttype, ch, line, col)
            elif ch in (")", "]"):
                paren_depth -= 1
                if paren_depth < 0:
                    raise SyntaxError(f"E0204 negative paren depth at {line}:{col}")
                emit(ttype, ch, line, col)
            elif ch == "{":
                brace_stack.append(paren_depth)
                emit(ttype, ch, line, col)
            elif ch == "}":
                maybe_emit_semi(line, col)
                if len(brace_stack) <= 1:
                    raise SyntaxError(f"E0204 unmatched }} at {line}:{col}")
                brace_stack.pop()
                emit(ttype, ch, line, col)
            else:
                emit(ttype, ch, line, col)
            i += 1
            col += 1
            continue
        raise SyntaxError(f"Unexpected char {ch!r} at {line}:{col}")

    maybe_emit_semi(line, col)
    return tokens


def each_lookahead(tokens):
    """Mark the default clause and stream contextual markers where the compiler's lookahead fires.

    A nullable clause after *any* identifier would make Earley try to
    interpret ordinary `if name { ... }` blocks as nested reductions.
    """
    depth = 0
    group = active = in_stream = False
    has_digits = False
    has_memo = False
    marks = set()
    spans = set()
    window_slots = set()
    locals_set = set()
    span_uses = set()
    pairs = set()
    levels = 0
    ends = set()
    # Stream-only marker sets (never populated outside `stream` dispatches).
    term_marks = set()
    pack_marks = set()
    empty_marks = set()
    scan_toks = set()
    fit_toks = set()
    rev_toks = set()
    edge_toks = set()
    flag_toks = set()
    abs_toks = set()
    memo_toks = set()
    toggle_toks = set()
    lag_toks = set()
    when_toks = set()
    excl_toks = set()
    memo_lines = set()
    red_lines = set()

    def adj(a, b):
        if a < 0 or b >= len(tokens):
            return False
        ta, tb = tokens[a], tokens[b]
        return ta.line == tb.line and tb.column == ta.column + len(ta.value)

    def match_paren(j):
        if j >= len(tokens) or tokens[j].type != "LPAR":
            return j
        nesting = 1
        j += 1
        while nesting and j < len(tokens):
            nesting += (tokens[j].type == "LPAR") - (tokens[j].type == "RPAR")
            j += 1
        return j

    CMP_TYPES = {"EQEQ", "BANGEQ", "LT", "LE", "GT", "GE"}
    ASSIGN_TYPES = {"EQ", "COLONEQ", "PLUSEQ", "MINUSEQ", "STAREQ", "SLASHEQ", "PERCENTEQ", "CARETEQ"}
    STREAM_HEAD_WORDS = {
        "sum", "count", "max", "min", "all", "any", "every", "product", "find", "streak",
        "chain", "argmax", "argmin", "steps", "pack", "bisect", "last", "fold", "memo", "grid",
        "sums", "diff", "balance", "rolling", "runs", "skip", "peaks", "mins", "toggle",
        "split", "replace", "abs", "flag", "rev", "power", "fit",
    }
    STREAM_EXPR_END = {
        "SEMI", "TYPESEMI", "RPAR", "RSQB", "RBRACE", "COMMA", "ARROW", "COLON", "QMARK",
        "PLUS", "MINUS", "STAR", "SLASH", "PERCENT", "PERCENTPERCENT", "AMP", "PIPE", "CARET",
        "LSHIFT", "RSHIFT", "ANDAND", "OROR", "ELSE", "EOF",
    }

    def is_minmax_assign(j):
        return (j + 1 < len(tokens) and tokens[j].value in ("min", "max")
                and tokens[j + 1].type == "EQ" and adj(j, j + 1))

    def is_update_pair(j):
        return (j + 1 < len(tokens) and tokens[j].type in ("PLUS", "MINUS")
                and tokens[j + 1].type == tokens[j].type and adj(j, j + 1))

    def scale_at(j):
        return (j + 1 < len(tokens) and tokens[j].value in ("over", "mod")
                and tokens[j+1].type not in ("EQ", "IN", "COMMA", "COLON", "LBRACE", "IF", "FOR", "SEMI", "TYPESEMI"))

    def stream_expr_end(j):
        if j >= len(tokens):
            return True
        t = tokens[j]
        return t.type in STREAM_EXPR_END or t.value in ("and", "or", "when", "to", "divides", "is")

    def stream_term_at(j):
        if not in_stream or j <= 0 or j >= len(tokens):
            return False
        if tokens[j].line != tokens[j - 1].line:
            return False
        t = tokens[j]
        if t.type == "INT":
            return j + 1 >= len(tokens) or tokens[j + 1].type != "WHILE"
        if t.type in ("PLUS", "MINUS"):
            return is_update_pair(j)
        if t.type != "IDENT":
            return t.type in ("BANG", "HASH", "TRUE", "FALSE", "IN", "STRING", "BYTES") or t.type in CMP_TYPES
        if t.value in ("by", "to", "and", "or", "divides", "when", "is"):
            return False
        if j + 1 < len(tokens) and (tokens[j + 1].type in ASSIGN_TYPES or tokens[j + 1].type == "WHILE" or is_minmax_assign(j + 1)):
            return False
        return True

    def stream_scan_at(j):
        if not in_stream or j >= len(tokens) or tokens[j].type != "IDENT":
            return False
        w = tokens[j].value
        if w not in ("sums", "balance", "rolling", "diff", "runs"):
            return False
        nk = tokens[j + 1].type if j + 1 < len(tokens) else "EOF"
        spaced_lpar = nk == "LPAR" and not adj(j, j + 1)
        if w in ("diff", "runs"):
            return stream_expr_end(j + 1) or nk in CMP_TYPES or stream_term_at(j + 1) or spaced_lpar
        if w == "balance":
            return stream_term_at(j + 1) or nk == "DOTDOTEQ" or spaced_lpar
        return stream_term_at(j + 1)

    def bare_body(j):
        if tokens[j].type in ("WHILE", "RETURN", "BREAK", "CONTINUE", "IF", "FOR"):
            return True
        if in_stream and tokens[j].value == "insert" and j + 1 < len(tokens) and tokens[j + 1].line == tokens[j].line:
            return True
        if (in_stream and tokens[j].value in ("min", "max") and j + 1 < len(tokens)
                and tokens[j + 1].type == "LPAR" and adj(j, j + 1)):
            end = match_paren(j + 1)
            return end < len(tokens) and (tokens[end].type in ASSIGN_TYPES or is_update_pair(end) or is_minmax_assign(end))
        if (j + 1 >= len(tokens) or tokens[j].type not in
                ("IDENT", "SCOPE", "DYN", "PKG", "DEFAULT", "EFFECT", "SELF")):
            return False
        op = tokens[j+1]
        if op.type in ("DOT", "LSQB", "PLUSEQ", "MINUSEQ", "STAREQ", "SLASHEQ", "PERCENTEQ", "CARETEQ"):
            return True
        if in_stream and op.type in ("EQ", "COMMA"):
            return True
        if j + 2 >= len(tokens):
            return False
        end = tokens[j+2]
        return (end.line == op.line and end.column == op.column + len(op.value)
                and (op.type in ("PLUS", "MINUS") and op.type == end.type
                     or op.value in ("min", "max") and end.type == "EQ"))

    def each_end_at(p, arithmetic=False, contribution=False):
        if p >= len(tokens) or tokens[p].type not in ("IDENT", "INT"):
            return False
        if p + 1 >= len(tokens):
            return False
        nt = tokens[p + 1]
        if nt.type in ("COLON", "LBRACE", "FOR", "IF") or nt.value == "by":
            return True
        if arithmetic and scale_at(p + 1):
            return True
        if not contribution and in_stream and (tokens[p].type == "INT" or not bare_body(p)) and bare_body(p + 1):
            return True
        if contribution and in_stream and stream_term_at(p + 1):
            if tokens[p].type != "IDENT" or (tokens[p].value != "by" and tokens[p].value not in STREAM_HEAD_WORDS and not (arithmetic and scale_at(p))):
                return True
        return False

    def range_end_pos(j, arithmetic=False, contribution=False, add_mark=True):
        if j >= len(tokens):
            return 0
        dot = j
        if tokens[j].type in ("INT", "IDENT"):
            dot += 1
            if (tokens[j].type == "IDENT" and dot + 1 < len(tokens) and
                    tokens[dot].type in ("PLUS", "MINUS") and tokens[dot+1].type == "INT"):
                dot += 2
        if dot >= len(tokens) or tokens[dot].type not in ("DOTDOT", "DOTDOTEQ", "ELLIPSIS"):
            return 0
        if tokens[dot].type == "ELLIPSIS" and not in_stream:
            return 0
        if add_mark:
            marks.add(j)
        if tokens[dot].type == "ELLIPSIS":
            return dot + 1
        if dot + 2 < len(tokens) and tokens[dot+1].type == "MINUS" and tokens[dot+2].type == "INT":
            return dot + 3
        if each_end_at(dot + 1, arithmetic, contribution):
            ends.add(dot + 1)
            return dot + 2
        return dot + 1

    def mark_range(j, arithmetic=False, contribution=False):
        return range_end_pos(j, arithmetic, contribution, add_mark=True) != 0

    def pat_ahead(j):
        if j >= len(tokens):
            return False
        if tokens[j].type == "LPAR":
            end = match_paren(j)
            return end < len(tokens) and tokens[end].type in ("EQ", "IN")
        if tokens[j].type not in ("IDENT", "SCOPE", "DYN", "PKG", "EFFECT"):
            return False
        if j + 1 < len(tokens) and tokens[j + 1].type in ("EQ", "IN"):
            return True
        return (j + 3 < len(tokens) and tokens[j + 1].type == "COMMA"
                and tokens[j + 2].type in ("IDENT", "SCOPE", "DYN", "PKG", "EFFECT")
                and tokens[j + 3].type in ("EQ", "IN"))

    def digit_head_end(j, direct=False, pack=False):
        if j >= len(tokens) or tokens[j].type != "IDENT":
            return 0
        w = tokens[j].value
        if w not in ("bits", "digits", "primes", "quotients", "ratio"):
            return 0
        if pack and w in ("quotients", "primes", "ratio"):
            return 0
        k = j + 1
        if w != "primes":
            if k + 2 < len(tokens) and tokens[k].type == "LPAR" and tokens[k+1].type == "INT" and tokens[k+2].type == "RPAR":
                k += 3
            elif in_stream and k < len(tokens) and tokens[k].type == "INT" and tokens[k].line == tokens[j].line:
                k += 1
            elif w in ("quotients", "ratio"):
                return 0
        if direct:
            return k
        if k >= len(tokens) or tokens[k].type not in ("IDENT", "SCOPE", "DYN", "PKG", "EFFECT"):
            return 0
        sep = tokens[k + 1].type if k + 1 < len(tokens) else "EOF"
        if sep in ("EQ", "IN") or (in_stream and sep == "IDENT" and tokens[k + 1].value == "of"):
            return k + 2
        if has_digits and (sep in ("COLON", "LBRACE") or (in_stream and bare_body(k + 1))):
            return k + 1
        return 0

    def skip_simple_expr(k, stop_words=()):
        """Advance past a single-line guard/clause/scale expression up to body start."""
        depth_e = 0
        prev_val = False
        line0 = tokens[k].line if k < len(tokens) else -1
        while k < len(tokens):
            t = tokens[k]
            if depth_e == 0:
                if t.line != line0 or t.type in ("SEMI", "TYPESEMI", "COLON", "LBRACE", "RBRACE", "RPAR", "RSQB", "COMMA", "ARROW"):
                    break
                if prev_val:
                    if t.type in ("IF", "FOR", "WHILE") or t.value in stop_words:
                        break
                    if t.type in ("PLUS", "MINUS", "STAR", "SLASH", "PERCENT", "PERCENTPERCENT",
                                  "AMP", "PIPE", "CARET", "LSHIFT", "RSHIFT", "ANDAND", "OROR",
                                  "DOTDOT", "DOTDOTEQ", "QMARK", "IN") or t.type in CMP_TYPES:
                        prev_val = False
                        k += 1
                        continue
                    if t.type == "DOT":
                        prev_val = False
                        k += 1
                        continue
                    if t.type in ("LPAR", "LSQB") and adj(k - 1, k):
                        depth_e += 1
                        k += 1
                        continue
                    if t.value in ("and", "or", "to", "divides", "when", "is"):
                        prev_val = False
                        k += 1
                        continue
                    # Value-ending token followed by a new value-starting token: end of expr!
                    break
            if t.type in ("LPAR", "LSQB"):
                depth_e += 1
            elif t.type in ("RPAR", "RSQB"):
                if depth_e == 0:
                    break
                depth_e -= 1
                if depth_e == 0:
                    prev_val = True
                    k += 1
                    continue
            elif depth_e == 0:
                if t.type in ("INT", "FLOAT", "STRING", "CHAR", "BYTES", "TRUE", "FALSE", "SELF", "IDENT", "SCOPE", "DYN", "PKG", "EFFECT", "TUPLE_INDEX"):
                    prev_val = True
                else:
                    prev_val = False
            k += 1
        return k

    def skip_scale(k):
        if scale_at(k):
            return skip_simple_expr(k + 1, stop_words=("mod", "over", "sums", "balance", "rolling", "diff", "runs"))
        return k

    def skip_stream_clauses_and_mark_body(k, arithmetic=False, is_pack=False, allow_empty=False):
        """After the first clause (already marked), skip chained `for`, `if`, `mod`/`over` and mark body."""
        # Skip optional `by step`
        if k + 1 < len(tokens) and tokens[k].value == "by" and tokens[k + 1].type not in ("EQ", "IN", "COMMA"):
            k = skip_simple_expr(k + 1, stop_words=("mod", "over"))
        # Skip chained `for` clauses
        while k < len(tokens) and tokens[k].type == "FOR":
            k += 1
            if k >= len(tokens):
                break
            if pat_ahead(k):
                if tokens[k].type == "LPAR":
                    k = match_paren(k) + 1
                elif tokens[k + 1].type == "COMMA":
                    k += 4
                else:
                    k += 2
                k = skip_simple_expr(k, stop_words=("by", "mod", "over"))
                if k < len(tokens) and tokens[k].value == "by":
                    k = skip_simple_expr(k + 1, stop_words=("mod", "over"))
            else:
                re_pos = range_end_pos(k, arithmetic, contribution=True, add_mark=True)
                if re_pos:
                    k = re_pos
                    if k < len(tokens) and tokens[k].value == "by":
                        k = skip_simple_expr(k + 1, stop_words=("mod", "over"))
                elif tokens[k].value in spans and (k + 1 >= len(tokens) or tokens[k + 1].type not in ("EQ", "IN", "COMMA")):
                    span_uses.add(k)
                    k += 1
                else:
                    marks.add(k)
                    if k < len(tokens) and tokens[k].value == "by":
                        k = skip_simple_expr(k + 1, stop_words=("mod", "over"))
        # Skip optional `if guard`
        if k < len(tokens) and tokens[k].type == "IF":
            k = skip_simple_expr(k + 1, stop_words=("mod", "over", "sums", "balance", "rolling", "diff", "runs"))
        # Skip optional `mod`/`over` scale
        if arithmetic and scale_at(k):
            k = skip_scale(k)
        # Now at body start `k`
        if k >= len(tokens):
            return
        if tokens[k].type in ("COLON", "LBRACE"):
            return
        if stream_scan_at(k):
            scan_toks.add(k)
            w = tokens[k].value
            p = k + 1
            if w == "sums":
                has_into = False
                if p + 2 < len(tokens) and tokens[p].type == "INT" and tokens[p + 1].value == "into":
                    p += 3
                    has_into = True
                elif p + 1 < len(tokens) and tokens[p].value == "into":
                    p += 2
                    has_into = True
                if p + 1 < len(tokens) and tokens[p].value in ("floor", "ceiling") and tokens[p + 1].type == "INT":
                    p += 2
                if p < len(tokens) and (not has_into or (stream_term_at(p) and tokens[p].type not in CMP_TYPES and tokens[p].type != "IN")):
                    if not (has_into and (stream_expr_end(p) or tokens[p].type in CMP_TYPES)):
                        term_marks.add(p)
            elif w == "diff":
                if p < len(tokens) and tokens[p].value != "diff" and tokens[p].type != "INT" and not stream_expr_end(p) and tokens[p].type not in CMP_TYPES:
                    term_marks.add(p)
            return
        if is_pack:
            if stream_term_at(k) or (tokens[k].type == "LPAR" and not adj(k - 1, k)):
                pack_marks.add(k)
            elif allow_empty and (stream_expr_end(k) or tokens[k].type in CMP_TYPES):
                empty_marks.add(k)
            return
        if (stream_term_at(k) or tokens[k].type in ("DOTDOT", "DOTDOTEQ")
                or (tokens[k].type == "LPAR" and not adj(k - 1, k))):
            term_marks.add(k)
        elif allow_empty and (stream_expr_end(k) or tokens[k].type in CMP_TYPES):
            empty_marks.add(k)

    def slice_cmp_ahead(j):
        if not in_stream or j >= len(tokens):
            return False
        if tokens[j].value == "rev" and j + 1 < len(tokens) and (
                tokens[j + 1].type in ("DOTDOT", "DOTDOTEQ") or range_end_pos(j + 1, add_mark=False) != 0):
            return True
        k = j
        depth_s = 0
        line0 = tokens[j].line
        saw_dots = False
        while k < len(tokens) and tokens[k].line == line0:
            t = tokens[k]
            if depth_s == 0:
                if t.type in ("DOTDOT", "DOTDOTEQ"):
                    saw_dots = True
                elif t.type in ("EQEQ", "BANGEQ"):
                    return saw_dots
                elif t.type in ("SEMI", "TYPESEMI", "COLON", "LBRACE", "RBRACE", "COMMA", "WHILE", "IF", "FOR"):
                    return False
            if t.type in ("LPAR", "LSQB"):
                depth_s += 1
            elif t.type in ("RPAR", "RSQB"):
                if depth_s == 0:
                    return False
                depth_s -= 1
            k += 1
        return False

    def is_flag_pos(j):
        if not in_stream or j >= len(tokens) or tokens[j].value != "flag":
            return False
        if j > 0 and tokens[j - 1].type in ("DOT", "VAR", "LET"):
            return False
        if j + 1 >= len(tokens) or tokens[j + 1].line != tokens[j].line:
            return False
        nt = tokens[j + 1]
        if nt.type in ("LPAR", "LSQB", "MINUS", "SEMI", "TYPESEMI", "RPAR", "RSQB", "RBRACE", "COMMA", "COLON") or nt.type in ASSIGN_TYPES:
            return False
        if nt.type in CMP_TYPES or nt.type in ("IN", "DOTDOT", "DOTDOTEQ"):
            return True
        if nt.type == "IDENT" and (nt.value in ("and", "or", "to", "when", "divides", "is") or is_minmax_assign(j + 1)):
            return False
        return nt.type in ("IDENT", "INT", "FLOAT", "STRING", "CHAR", "BYTES", "TRUE", "FALSE", "BANG", "NOT", "HASH", "SELF")

    def is_abs_pos(j):
        if not in_stream or j >= len(tokens) or tokens[j].value != "abs":
            return False
        if j > 0 and tokens[j - 1].type in ("DOT", "VAR", "LET"):
            return False
        if j + 1 >= len(tokens) or tokens[j + 1].line != tokens[j].line:
            return False
        nt = tokens[j + 1]
        if nt.type == "LPAR" and adj(j, j + 1):
            return False
        if nt.type in ASSIGN_TYPES or nt.type in ("SEMI", "TYPESEMI", "RPAR", "RSQB", "RBRACE", "COMMA", "COLON", "PLUS", "MINUS", "STAR", "SLASH", "PERCENT", "PERCENTPERCENT", "QMARK") or nt.type in CMP_TYPES:
            return False
        if nt.type == "IDENT" and (nt.value in ("and", "or", "to", "when", "divides", "is") or is_minmax_assign(j + 1)):
            return False
        return nt.type in ("IDENT", "INT", "FLOAT", "LPAR", "BANG", "HASH", "SELF")

    for i, token in enumerate(tokens):
        # Emit zero-width / contextual replacement markers scheduled for index i.
        if i in excl_toks:
            yield Token.new_borrow_pos("RED_EXCLUSIVE", token.value, token)
            continue
        if (token.value == "exclusive" and 0 < i < len(tokens) - 1
                and tokens[i - 1].value in ("sum", "product", "max", "min")
                and tokens[i + 1].value == "sum"):
            yield Token.new_borrow_pos("RED_EXCLUSIVE", token.value, token)
            continue
        if i in marks:
            yield Token.new_borrow_pos("EACH_DEFAULT", "", token)
        if i in term_marks:
            yield Token.new_borrow_pos("STREAM_TERM", "", token)
        if i in pack_marks:
            yield Token.new_borrow_pos("STREAM_PACK", "", token)
        if i in empty_marks:
            yield Token.new_borrow_pos("STREAM_EMPTY", "", token)
        if i in pairs:
            yield Token.new_borrow_pos("EACH_PAIR", token.value, token)
            continue
        if i in ends:
            yield Token.new_borrow_pos("EACH_END", token.value, token)
            continue
        if i in span_uses:
            yield Token.new_borrow_pos("EACH_SPAN", token.value, token)
            continue
        if i in scan_toks:
            yield Token.new_borrow_pos("STREAM_SCAN", token.value, token)
            continue
        if i in fit_toks:
            yield Token.new_borrow_pos("STREAM_FIT", token.value, token)
            continue
        if i in rev_toks:
            yield Token.new_borrow_pos("STREAM_REV", token.value, token)
            continue
        if i in edge_toks:
            yield Token.new_borrow_pos("STREAM_EDGE", token.value, token)
            continue
        if i in flag_toks:
            yield Token.new_borrow_pos("STREAM_FLAG", token.value, token)
            continue
        if i in abs_toks:
            yield Token.new_borrow_pos("STREAM_ABS", token.value, token)
            continue
        if i in memo_toks:
            yield Token.new_borrow_pos("STREAM_MEMO", token.value, token)
            continue
        if i in toggle_toks:
            yield Token.new_borrow_pos("STREAM_TOGGLE", token.value, token)
            continue
        if i in lag_toks:
            yield Token.new_borrow_pos("STREAM_LAG", token.value, token)
            continue
        if i in when_toks:
            yield Token.new_borrow_pos("WHEN", token.value, token)
            continue
        if token.type == "IDENT" and token.value == "is" and i > 0 and i + 1 < len(tokens):
            pt = tokens[i - 1]
            nt = tokens[i + 1]
            is_val_end = (
                pt.type in ("IDENT", "INT", "FLOAT", "STRING", "CHAR", "BYTES", "TRUE", "FALSE",
                            "RPAR", "RSQB", "SELF", "RESULT", "QMARK", "TUPLE_INDEX")
                or (pt.type == "RBRACE" and pt.line == token.line)
            )
            is_pat_start = (
                (nt.type == "DOT" and not adj(i, i + 1) and i + 2 < len(tokens)
                 and tokens[i + 2].type in ("IDENT", "SCOPE", "DYN", "PKG", "EFFECT"))
                or nt.type in ("INT", "FLOAT", "STRING", "CHAR", "BYTES", "TRUE", "FALSE")
                or (nt.type == "MINUS" and not adj(i, i + 1) and i + 2 < len(tokens) and tokens[i + 2].type == "INT" and adj(i + 1, i + 2))
                or (nt.type == "LPAR" and not adj(i, i + 1) and i + 2 < len(tokens) and tokens[i + 2].type != "RPAR")
                or (nt.type in ("IDENT", "SCOPE", "DYN", "PKG", "EFFECT")
                    and not (i + 2 < len(tokens) and tokens[i + 2].type in ASSIGN_TYPES)
                    and not is_minmax_assign(i + 1))
            )
            if is_val_end and is_pat_start:
                yield Token.new_borrow_pos("IS", token.value, token)
                continue

        # Update dispatch header tracking.
        if token.type == "RBRACE":
            depth -= 1
            if not depth:
                active = group = in_stream = has_digits = has_memo = False
                levels = 0
                spans.clear()
                window_slots.clear()
                locals_set.clear()
                memo_lines.clear()
                red_lines.clear()
        if not depth and token.value == "dispatch" and i + 2 < len(tokens):
            group = tokens[i + 1].type == "IDENT" and tokens[i + 2].type == "LPAR"
        if group and depth == 1 and token.type == "VAR" and (i == 0 or tokens[i - 1].type in ("SEMI", "LBRACE")):
            k = i + 1
            while k < len(tokens) and tokens[k].line == token.line:
                if tokens[k].type == "IDENT":
                    locals_set.add(tokens[k].value)
                    if k + 1 < len(tokens) and tokens[k + 1].type == "LSQB" and adj(k, k + 1):
                        has_memo = True
                k += 1
        if group and depth == 1 and token.value == "digits" and (i == 0 or tokens[i - 1].type in ("SEMI", "LBRACE")) and i + 1 < len(tokens) and tokens[i + 1].value == "of":
            has_digits = True
        if group and depth == 1 and token.value in ("each", "stream") and (i == 0 or tokens[i - 1].type in ("SEMI", "LBRACE")):
            if token.value == "stream" and i + 1 < len(tokens) and tokens[i + 1].type == "LSQB":
                # Mapped stream window: collect slot names, do not increment levels.
                k = i + 2
                while k < len(tokens) and tokens[k].type != "RSQB":
                    if tokens[k].type == "IDENT" and tokens[k].value != "_":
                        window_slots.add(tokens[k].value)
                    k += 1
            else:
                active = True
                if token.value == "stream":
                    in_stream = True
                levels += 1
        if active and depth == 1 and token.value == "span" and tokens[i - 1].type == "SEMI" and i + 1 < len(tokens):
            spans.add(tokens[i + 1].value)
        if token.type == "LBRACE":
            depth += 1

        # Stream-only inline contextual token detection (for tokens at i itself if not yet scheduled).
        if in_stream and depth >= 1:
            if token.value == "when" and i > 0 and i + 1 < len(tokens) and tokens[i - 1].type not in ("DOT", "VAR", "LET"):
                pt = tokens[i - 1]
                nt = tokens[i + 1]
                if (pt.type in ("IDENT", "INT", "FLOAT", "STRING", "CHAR", "BYTES", "TRUE", "FALSE", "RPAR", "RSQB", "SELF")
                        and nt.type not in ASSIGN_TYPES and nt.type not in ("SEMI", "TYPESEMI", "RPAR", "RSQB", "RBRACE", "COMMA", "COLON")):
                    yield Token.new_borrow_pos("WHEN", token.value, token)
                    continue
            if is_flag_pos(i):
                yield Token.new_borrow_pos("STREAM_FLAG", token.value, token)
                continue
            if is_abs_pos(i):
                yield Token.new_borrow_pos("STREAM_ABS", token.value, token)
                continue
            if (token.value == "toggle" and token.line in red_lines and i + 1 < len(tokens)
                    and tokens[i - 1].type not in ("DOT", "VAR", "LET")
                    and (tokens[i + 1].type in CMP_TYPES or stream_term_at(i + 1))):
                yield Token.new_borrow_pos("STREAM_TOGGLE", token.value, token)
                continue
            if (token.value == "rev" and i + 1 < len(tokens) and tokens[i - 1].type not in ("DOT", "VAR", "LET")
                    and (tokens[i + 1].type in ("DOTDOT", "DOTDOTEQ") or range_end_pos(i + 1, add_mark=False) != 0)):
                yield Token.new_borrow_pos("STREAM_REV", token.value, token)
                continue
            if (token.value == "lag" and token.line in memo_lines and token.value not in window_slots
                    and i + 1 < len(tokens) and tokens[i - 1].type not in ("DOT", "VAR", "LET")
                    and tokens[i + 1].type in ("IDENT", "INT", "LPAR") and not (tokens[i + 1].type == "LPAR" and adj(i, i + 1))):
                yield Token.new_borrow_pos("STREAM_LAG", token.value, token)
                continue
            if (has_memo and token.value == "memo" and token.line in red_lines and i + 1 < len(tokens)
                    and tokens[i - 1].type not in ("DOT", "VAR", "LET")
                    and (stream_term_at(i + 1) or tokens[i + 1].type == "LPAR")):
                yield Token.new_borrow_pos("STREAM_MEMO", token.value, token)
                continue

        yield token

        if active and token.type == "WHILE" and i + 1 < len(tokens):
            first = tokens[i + 1].type
            live = tokens[i - 1].value in ("sum", "product")
            if first in ("COLON", "LBRACE"):
                marks.add(i + 1)
            elif live and tokens[i + 1].value in spans and (i + 2 >= len(tokens) or tokens[i + 2].type not in ("EQ", "IN", "COMMA")):
                span_uses.add(i + 1)
                if in_stream:
                    skip_stream_clauses_and_mark_body(i + 2, arithmetic=True, allow_empty=True)
            elif mark_range(i + 1, live, contribution=live and in_stream):
                if live and in_stream:
                    re_pos = range_end_pos(i + 1, live, contribution=True, add_mark=False)
                    skip_stream_clauses_and_mark_body(re_pos, arithmetic=True, allow_empty=True)
            elif live and (scale_at(i + 1) or first == "IF" or (tokens[i + 1].value == "by" and i + 2 < len(tokens) and tokens[i + 2].type == "INT")):
                marks.add(i + 1)
                if in_stream:
                    skip_stream_clauses_and_mark_body(i + 1, arithmetic=True, allow_empty=True)
            continue

        if not active:
            continue

        # Stream-only special heads: grid, memo (arm-level), fold, bisect, last, every
        if in_stream and token.type == "IDENT" and (i == 0 or tokens[i - 1].type not in ("DOT", "VAR", "LET")):
            w = token.value
            j = i + 1
            if w == "grid" and has_memo and j < len(tokens) and (
                    tokens[j].type in ("DOTDOT", "DOTDOTEQ") or range_end_pos(j, add_mark=False) != 0):
                marks.add(j)
                red_lines.add(token.line)
                # Scan for `edge` before `:` or `{` on the same line
                k = j
                while k < len(tokens) and tokens[k].line == token.line and tokens[k].type not in ("COLON", "LBRACE", "SEMI", "TYPESEMI"):
                    if tokens[k].value == "edge":
                        edge_toks.add(k)
                        break
                    k += 1
                continue
            if w == "memo" and has_memo and token.line not in red_lines and j < len(tokens):
                # Arm-level memo: `memo [seed] target [for ...] [op=] [mod M] body`
                k = j
                if tokens[k].type == "MINUS" and k + 1 < len(tokens) and tokens[k + 1].type == "INT":
                    k += 2
                elif tokens[k].type == "INT":
                    ak = k + 1
                    if ak < len(tokens) and not (tokens[ak].type in ("DOTDOT", "DOTDOTEQ") and adj(k, ak)) and (
                            tokens[ak].type in ("DOTDOT", "DOTDOTEQ", "INT", "FOR")
                            or tokens[ak].value in spans
                            or tokens[ak].value in ("before", "after", "prefix", "suffix", "wrap")):
                        k = ak
                ok_target = False
                if k < len(tokens):
                    if tokens[k].value in spans:
                        span_uses.add(k)
                        k += 1
                        if k < len(tokens) and tokens[k].value in ("before", "after", "prefix", "suffix", "wrap"):
                            pairs.add(k)
                            k += 1
                        ok_target = True
                    elif tokens[k].value in ("before", "after", "prefix", "suffix", "wrap"):
                        pairs.add(k)
                        k += 1
                        ok_target = True
                    elif tokens[k].type == "INT" and not range_end_pos(k, add_mark=False):
                        k += 1
                        ok_target = True
                    else:
                        re_pos = range_end_pos(k, arithmetic=True, contribution=False, add_mark=False)
                        if re_pos:
                            k = re_pos
                            if k < len(tokens) and tokens[k].value in ("before", "after", "prefix", "suffix", "wrap"):
                                pairs.add(k)
                                k += 1
                            ok_target = True
                if ok_target:
                    marks.add(j)
                    memo_lines.add(token.line)
                    red_lines.add(token.line)
                    if k < len(tokens) and tokens[k].type == "FOR":
                        k += 1
                        if k < len(tokens) and tokens[k].value in spans:
                            span_uses.add(k)
                            k += 1
                            if k < len(tokens) and tokens[k].value in ("before", "after", "prefix", "suffix", "wrap"):
                                pairs.add(k)
                                k += 1
                        elif k < len(tokens) and tokens[k].value in ("before", "after", "prefix", "suffix", "wrap"):
                            pairs.add(k)
                            k += 1
                        else:
                            re_pos = range_end_pos(k, add_mark=True)
                            k = re_pos if re_pos else k
                    if k < len(tokens) and tokens[k].type in ("PLUSEQ", "MINUSEQ", "STAREQ"):
                        k += 1
                    if scale_at(k):
                        k = skip_scale(k)
                    if k < len(tokens) and tokens[k].type not in ("COLON", "LBRACE", "IF", "FOR", "WHILE") and not bare_body(k):
                        if stream_term_at(k) or tokens[k].type == "LPAR":
                            term_marks.add(k)
                    continue
            if w == "fold" and j < len(tokens):
                k = j
                if tokens[k].type == "LPAR" and adj(i, k):
                    k = match_paren(k)
                elif tokens[k].type == "INT" or (tokens[k].type == "MINUS" and k + 1 < len(tokens) and tokens[k + 1].type == "INT"):
                    if tokens[k].type == "MINUS":
                        k += 1
                    k += 1
                    if k < len(tokens) and tokens[k].type == "COMMA":
                        k += 1
                        if k < len(tokens) and tokens[k].type == "MINUS":
                            k += 1
                        if k < len(tokens) and tokens[k].type == "INT":
                            k += 1
                if k < len(tokens) and (scale_at(k) or tokens[k].type in ("COLON", "LBRACE") or stream_term_at(k) or (tokens[k].type == "LPAR" and not adj(k - 1, k))):
                    marks.add(j)
                    red_lines.add(token.line)
                    if scale_at(k):
                        k = skip_scale(k)
                    if k < len(tokens) and tokens[k].type not in ("COLON", "LBRACE"):
                        term_marks.add(k)
                    continue
            if w == "bisect" and j < len(tokens):
                # Check if explicit bisect_binding (`bisect [last] name =`/`in`)
                bj = j + (1 if tokens[j].value == "last" and j + 1 < len(tokens) and tokens[j + 1].type == "IDENT" and j + 2 < len(tokens) and tokens[j + 2].type in ("EQ", "IN") else 0)
                if not (bj + 1 < len(tokens) and tokens[bj].type == "IDENT" and tokens[bj + 1].type in ("EQ", "IN")):
                    k = j
                    if tokens[k].value == "last":
                        k += 1
                    re_pos = range_end_pos(k, contribution=True, add_mark=False)
                    if re_pos:
                        marks.add(j)
                        red_lines.add(token.line)
                        if re_pos < len(tokens) and tokens[re_pos].type not in ("COLON", "LBRACE"):
                            term_marks.add(re_pos)
                        continue
                    elif k < len(tokens) and (stream_term_at(k) or (tokens[k].type == "LPAR" and not adj(k - 1, k))):
                        marks.add(j)
                        red_lines.add(token.line)
                        term_marks.add(k)
                        continue

        all_reds = REDUCTION_NAMES + (("every", "last") if in_stream else ())
        if token.value in ("at", "bisect") or (token.type != "FOR" and token.value not in all_reds):
            continue
        if token.type != "FOR" and i > 0 and tokens[i - 1].type in ("DOT", "VAR", "LET"):
            continue
        j = i + 1
        if j >= len(tokens):
            continue
        if token.value == "last" and (
                (i > 0 and tokens[i - 1].value == "bisect")
                or pat_ahead(j) or (tokens[j].type == "LPAR" and adj(i, j)) or tokens[j].type in ASSIGN_TYPES):
            continue
        if token.type == "FOR":
            if in_stream and tokens[j].type == "INT" and not range_end_pos(j, add_mark=False) and (j + 1 >= len(tokens) or tokens[j + 1].type not in ("EQ", "IN")):
                continue  # anonymous `for N body`
            if in_stream and levels >= 2 and tokens[j].value == "ends" and (j + 1 >= len(tokens) or tokens[j + 1].type not in ("EQ", "IN", "COMMA")):
                pairs.add(j)
                continue
            if in_stream and levels >= 2:
                pair = j + (tokens[j].value in spans)
                if (pair < len(tokens) and tokens[pair].value in ("before", "after", "prefix", "suffix", "wrap")
                        and (pair + 1 >= len(tokens) or tokens[pair + 1].type not in ("EQ", "IN", "COMMA"))):
                    if pair != j:
                        span_uses.add(j)
                    pairs.add(pair)
                    continue
            re_pos = range_end_pos(j, arithmetic=True, contribution=False, add_mark=True)
            if re_pos:
                if in_stream and re_pos < len(tokens) and tokens[re_pos].value == "peaks":
                    scan_toks.add(re_pos)
                continue
            if tokens[j].value in spans and (j + 1 >= len(tokens) or tokens[j + 1].type not in ("EQ", "IN", "COMMA")):
                span_uses.add(j)
                if in_stream and j + 1 < len(tokens) and tokens[j + 1].value == "peaks":
                    scan_toks.add(j + 1)
                continue
            if (tokens[j].type in ("COLON", "LBRACE", "IF", "FOR") or bare_body(j)
                    or scale_at(j) or (tokens[j].value == "by" and (j + 1 >= len(tokens) or tokens[j + 1].type not in ("EQ", "IN", "COMMA")))):
                marks.add(j)
                if in_stream and tokens[j].value == "peaks":
                    scan_toks.add(j)
            continue

        # Reductions (`sum`, `product`, `count`, `min`, `max`, `find`, `streak`, `pack`, `chain`, `argmax`, `argmin`, `all`, `any`, `every`, `last`, `steps`)
        is_pack = token.value == "pack"
        is_arith = token.value in ("sum", "product", "pack")
        has_method = False
        has_seed = False
        # Check digit_reduce / digit_clause FIRST so `pack digits 4` and `sum bits 3 b=n:b` are never mistaken for `pack_base` or stream terms.
        if token.value in ("sum", "pack") or (in_stream and token.value == "count"):
            if j < len(tokens) and digit_head_end(j, direct=False, pack=is_pack):
                continue
            if j < len(tokens) and digit_head_end(j, direct=True, pack=is_pack):
                dh_end = digit_head_end(j, direct=True, pack=is_pack)
                if dh_end >= len(tokens) or tokens[dh_end].value == "of" or not (
                        tokens[dh_end].type == "IDENT" and dh_end + 1 < len(tokens) and tokens[dh_end + 1].type in ("EQ", "IN", "COLON", "LBRACE")):
                    continue
        if is_pack:
            if in_stream and j + 1 < len(tokens) and tokens[j].type == "DOT" and tokens[j + 1].type == "IDENT":
                j += 2
                has_method = True
            if j >= len(tokens) or tokens[j].type not in ("INT", "IDENT"):
                continue
            base_is_int = tokens[j].type == "INT"
            j += 1
            if in_stream and base_is_int and (j >= len(tokens) or stream_expr_end(j) or tokens[j].type in CMP_TYPES):
                marks.add(j)
                empty_marks.add(j)
                red_lines.add(token.line)
                continue
        else:
            seeded_set = SEEDED_REDUCTIONS + (("sum", "count") if in_stream else ())
            if token.value in seeded_set and tokens[j].type == "LPAR" and (not in_stream or adj(i, j)):
                if token.value == "steps" or not pat_ahead(j):
                    j = match_paren(j)
                    has_seed = True
                    if j >= len(tokens):
                        continue
            if j + 2 < len(tokens) and tokens[j].type == "DOT" and tokens[j + 1].type == "IDENT" and tokens[j + 2].type != "LPAR":
                j += 2
                has_method = True
            elif (j + 1 < len(tokens) and tokens[j].value == "exclusive" and tokens[j + 1].value == "sum"
                  and (token.value in ("sum", "product", "max", "min")
                       or (in_stream and token.value in ("find", "count", "all", "any", "every", "last")))):
                excl_toks.add(j)
                j += 2
            elif in_stream and token.value == "sum" and has_method is False and j < len(tokens) and (tokens[j].type == "DOT" and j + 1 < len(tokens) and tokens[j + 1].type == "IDENT"):
                j += 2
                has_method = True

        if token.value == "steps":
            if in_stream and tokens[j].value == "skip" and j + 1 < len(tokens) and tokens[j + 1].type == "INT":
                marks.add(j)
                red_lines.add(token.line)
                if j + 2 < len(tokens) and tokens[j + 2].type not in ("COLON", "LBRACE"):
                    term_marks.add(j + 2)
                continue
            if in_stream and not has_seed and slice_cmp_ahead(j):
                term_marks.add(j)
                red_lines.add(token.line)
                continue
            if in_stream and not has_seed and tokens[j].type == "INT" and j + 1 < len(tokens):
                j += 1
            if j + 1 < len(tokens) and tokens[j].type in ("DOTDOT", "ELLIPSIS") and tokens[j + 1].type == "WHILE":
                marks.add(j)
                red_lines.add(token.line)
            continue

        # Default empty `sum` / `sum.square` at expression boundary in stream
        if in_stream and token.value == "sum" and not has_seed and (j >= len(tokens) or stream_expr_end(j) or tokens[j].type in CMP_TYPES):
            if has_method or token.value not in locals_set:
                marks.add(j)
                empty_marks.add(j)
                red_lines.add(token.line)
            continue

        if j >= len(tokens):
            continue
        first = tokens[j]
        nxt = tokens[j + 1].type if j + 1 < len(tokens) else None

        # Explicit pattern clause `d=[1,4,7]`: in stream, still check for bare body after `if guard`!
        if pat_ahead(j):
            if in_stream:
                red_lines.add(token.line)
                k = match_paren(j) + 1 if first.type == "LPAR" else (j + 4 if nxt == "COMMA" else j + 2)
                k = skip_simple_expr(k, stop_words=("by", "mod", "over"))
                skip_stream_clauses_and_mark_body(k, arithmetic=is_arith, is_pack=is_pack, allow_empty=False)
            continue

        # Stream-only special clauses: `argmin lex`, `count skip K`, `split[(N)] D`, `<start> while <cond>`, `fit`, `rev`
        if in_stream and token.value in ("argmin", "argmax") and first.value == "lex":
            marks.add(j)
            red_lines.add(token.line)
            if j + 1 < len(tokens) and tokens[j + 1].type not in ("COLON", "LBRACE"):
                term_marks.add(j + 1)
            continue
        if in_stream and token.value == "count" and first.value == "skip" and nxt == "INT":
            marks.add(j)
            red_lines.add(token.line)
            if j + 2 < len(tokens) and tokens[j + 2].type not in ("COLON", "LBRACE"):
                term_marks.add(j + 2)
            continue
        if in_stream and first.value == "split":
            k = j + 1
            if k < len(tokens) and tokens[k].type == "LPAR" and adj(j, k):
                k = match_paren(k)
            if k < len(tokens) and tokens[k].line == first.line and (stream_term_at(k) or tokens[k].type in ("INT", "IDENT")):
                marks.add(j)
                red_lines.add(token.line)
                k = skip_simple_expr(k)
                if k < len(tokens) and tokens[k].type not in ("COLON", "LBRACE"):
                    term_marks.add(k)
                continue
        if in_stream and first.type in ("INT", "IDENT") and nxt == "WHILE":
            marks.add(j)
            red_lines.add(token.line)
            k = skip_simple_expr(j + 2, stop_words=("mod", "over"))
            skip_stream_clauses_and_mark_body(k, arithmetic=is_arith, is_pack=is_pack, allow_empty=False)
            continue
        if in_stream and first.value == "fit" and nxt not in ("EQ", "IN", "COMMA"):
            fit_toks.add(j)
            red_lines.add(token.line)
            skip_stream_clauses_and_mark_body(j + 1, arithmetic=is_arith, is_pack=is_pack, allow_empty=is_arith)
            continue
        if in_stream and first.value == "rev" and j + 1 < len(tokens) and (
                tokens[j + 1].value in spans or range_end_pos(j + 1, add_mark=False) != 0):
            # Only treat as rev-clause when NOT a slice comparison `rev ..==...`
            if not slice_cmp_ahead(j):
                rev_toks.add(j)
                red_lines.add(token.line)
                if tokens[j + 1].value in spans:
                    span_uses.add(j + 1)
                    skip_stream_clauses_and_mark_body(j + 2, arithmetic=is_arith, is_pack=is_pack, allow_empty=is_arith)
                else:
                    re_pos = range_end_pos(j + 1, is_arith, contribution=True, add_mark=True)
                    skip_stream_clauses_and_mark_body(re_pos, arithmetic=is_arith, is_pack=is_pack, allow_empty=is_arith)
                continue

        # Implicit range clause `..3`, `1..-1`, `1...` (never hijack `balance ..=8`!)
        if not (in_stream and (slice_cmp_ahead(j) or stream_scan_at(j))):
            re_pos = range_end_pos(j, is_arith, contribution=in_stream, add_mark=True)
            if re_pos:
                if in_stream:
                    red_lines.add(token.line)
                    skip_stream_clauses_and_mark_body(re_pos, arithmetic=is_arith, is_pack=is_pack, allow_empty=is_arith)
                continue

        # Pair clause (`before`, `after`; in stream also `prefix`, `suffix`, `wrap`)
        pair_words = ("before", "after", "prefix", "suffix", "wrap") if in_stream else ("before", "after")
        if levels >= 2:
            pair = j + (first.value in spans)
            if (pair + 1 < len(tokens) and tokens[pair].value in pair_words
                    and (tokens[pair + 1].type in ("COLON", "LBRACE", "IF", "FOR")
                         or is_arith and scale_at(pair + 1)
                         or (in_stream and (stream_term_at(pair + 1) or stream_scan_at(pair + 1) or tokens[pair + 1].type in ("DOTDOT", "DOTDOTEQ") or (tokens[pair + 1].type == "LPAR" and not adj(pair, pair + 1)))))):
                if pair != j:
                    span_uses.add(j)
                pairs.add(pair)
                if in_stream:
                    red_lines.add(token.line)
                    skip_stream_clauses_and_mark_body(pair + 1, arithmetic=is_arith, is_pack=is_pack, allow_empty=is_arith)
                continue

        # Named span clause (`odds`, `tail`)
        if (first.value in spans and nxt not in ("EQ", "IN", "COMMA")
                and (nxt in ("COLON", "LBRACE", "IF", "FOR")
                     or is_arith and scale_at(j + 1)
                     or (in_stream and (stream_term_at(j + 1) or stream_scan_at(j + 1) or tokens[j + 1].type in ("DOTDOT", "DOTDOTEQ") or (tokens[j + 1].type == "LPAR" and not adj(j, j + 1)))))):
            span_uses.add(j)
            if in_stream:
                red_lines.add(token.line)
                skip_stream_clauses_and_mark_body(j + 1, arithmetic=is_arith, is_pack=is_pack, allow_empty=is_arith)
            continue

        # Default omitted clause
        if (first.type in ("COLON", "LBRACE", "IF", "FOR")
                or is_arith and scale_at(j)
                or (first.value == "by" and nxt not in ("EQ", "IN", "COMMA"))
                or (in_stream and (stream_scan_at(j) or stream_term_at(j) or first.type in ("DOTDOT", "DOTDOTEQ") or (first.type == "LPAR" and not adj(j - 1, j))))):
            marks.add(j)
            if in_stream:
                red_lines.add(token.line)
                skip_stream_clauses_and_mark_body(j, arithmetic=is_arith, is_pack=is_pack, allow_empty=is_arith)


class SweatLexer(Lexer):
    def __init__(self, lexer_conf):
        pass

    def lex(self, data):
        return each_lookahead(lex_sweat(data))


CONTROL_HEADER_TOKEN = {
    "if_expr": "IF", "short_if_expr": "IF", "short_if_bare_expr": "IF",
    "else_clause": "ELSE", "short_else_clause": "ELSE",
    "while_expr": "WHILE", "short_while_expr": "WHILE", "short_while_bare_expr": "WHILE",
    "for_expr": "FOR", "short_for_expr": "FOR", "short_for_bare_expr": "FOR",
    "short_loop_expr": "LOOP",
}


def node_tokens(node):
    # Each alternative consumes the same input. Traversing every derivation
    # repeats tokens (including separators) and can turn a few hundred source
    # bytes into millions of visits. Only the line checker needs all parses.
    result = []
    pending = [node]
    while pending:
        child = pending.pop()
        if isinstance(child, Token):
            result.append(child)
        elif child.data == "_ambig":
            pending.append(child.children[0])
        else:
            pending.extend(reversed(child.children))
    return result


def line_valid(tokens, line):
    return all(t.line == line and t.end_line == line for t in tokens)


LIST_NODES = ("short_body", "short_safe_body", "short_block_stmts",
              "short_block_safe_stmts", "colon_block_stmts", "colon_safe_stmts")


def _tokens_pruned(node):
    """Tokens under node, not descending into braced blocks."""
    if isinstance(node, Token):
        yield node
        return
    if node.data in ("short_block", "block"):
        return
    for c in node.children:
        yield from _tokens_pruned(c)


def _greedy_colon(node):
    """True if node holds a colon body that consumes following statements
    of the enclosing list (a then-colon stops at else, so an if is greedy
    only through its else arm; braced blocks prune)."""
    if isinstance(node, Token):
        return False
    if node.data == "colon_body":
        return True
    if node.data in ("short_block", "block"):
        return False
    if node.data == "array_lit":
        return False
    if node.data in ("atom", "post_op"):
        _toks = node_tokens(node)
        if _toks and _toks[0].type in ("LPAR", "LSQB"):
            return False
    if node.data in ("short_if_body", "if_body"):
        els = next((c for c in node.children
                    if not isinstance(c, Token) and c.data in ("short_else_clause", "else_clause")), None)
        if els is not None:
            return _greedy_colon(els)
        return any(_greedy_colon(c) for c in node.children if not isinstance(c, Token))
    return any(_greedy_colon(c) for c in node.children if not isinstance(c, Token))


def _tail_following(tail):
    """True if a list tail node carries following statements."""
    if tail is None or isinstance(tail, Token):
        return False
    if tail.data in LIST_NODES:
        return True
    if tail.data == "_ambig":
        return any(_tail_following(c) for c in tail.children)
    return any(_tail_following(c) for c in tail.children if not isinstance(c, Token))


def _tail_safe_following(tail):
    """True if a list tail carries a following safe_* statement list
    (space-separated, no `;`/term before it)."""
    if tail is None or isinstance(tail, Token):
        return False
    if tail.data == "_ambig":
        return any(_tail_safe_following(c) for c in tail.children)
    if tail.data in ("short_safe_body", "short_block_safe_stmts", "colon_safe_stmts"):
        return True
    return any(not isinstance(c, Token)
               and c.data in ("short_safe_body", "short_block_safe_stmts", "colon_safe_stmts")
               for c in tail.children)


def _innermost_bare_stmt(node):
    """The bare statement that is a bare compound's innermost body."""
    if isinstance(node, Token):
        return None
    if node.data == "bare_stmt":
        return node
    if node.data in ("short_return_req", "short_safe_return_req"):
        return node
    if node.data == "short_bare_if_body":
        parts = [c for c in node.children if not isinstance(c, Token)]
        return _innermost_bare_stmt(parts[-1]) if parts else None
    if node.data in ("short_bare_loop_body", "short_bare_compound_stmt",
                     "short_if_bare_expr", "short_while_bare_expr", "short_for_bare_expr"):
        parts = [c for c in node.children if not isinstance(c, Token)]
        return _innermost_bare_stmt(parts[-1]) if parts else None
    return None


def _is_bare_return(node):
    return node is not None and all(isinstance(c, Token) for c in node.children) \
        and bool(node.children) and node.children[0].type == "RETURN"


def _safe_first_is_expr(tail):
    """True if the safe following list's first statement starts with an
    expression a preceding `return` would have consumed as its value."""
    if tail is None or isinstance(tail, Token):
        return False
    if tail.data == "_ambig":
        return any(_safe_first_is_expr(c) for c in tail.children)
    if tail.data in ("short_safe_body", "short_block_safe_stmts", "colon_safe_stmts"):
        safe = tail
    else:
        safe = next((c for c in tail.children if not isinstance(c, Token)
                     and c.data in ("short_safe_body", "short_block_safe_stmts", "colon_safe_stmts")), None)
    if safe is None or not safe.children:
        return False
    first = safe.children[0]
    if isinstance(first, Token) or first.data == "_ambig":
        return _safe_first_is_expr(safe) if first.data == "_ambig" else False
    if first.data in ("short_safe_assign", "short_safe_postfix", "short_binding_expr", "safe_else_expr"):
        return True
    if first.data == "short_safe_req":
        return any(not isinstance(c, Token) and c.data == "safe_short_line_expr" for c in first.children)
    return False


def _is_place_tokens(toks, *, simple=False, chain=False):
    """Token shape of a place: `x`, `x.f`, `x[i]`, `(x)`, `self.f[i]`..."""
    toks = list(toks)
    names = {"IDENT", "SCOPE", "DYN", "PKG", "EFFECT", "DEFAULT", "IO", "CAPSELF"}
    i = 0
    while i < len(toks) and toks[i].type == "LPAR":
        i += 1
    groups = i
    if i == len(toks) or toks[i].type not in names | {"SELF"}:
        return False
    i += 1
    indexed = False
    while i < len(toks):
        if groups and toks[i].type == "RPAR":
            groups -= 1
            i += 1
            continue
        if simple or (chain and (indexed or toks[i].type != "LSQB")):
            return False
        if toks[i].type == "DOT":
            if i + 1 >= len(toks) or toks[i + 1].type not in names | {"TUPLE_INDEX"}:
                return False
            i += 2
        elif toks[i].type == "LSQB":
            indexed = True
            depth = 0
            j = i
            while j < len(toks):
                if toks[j].type == "LSQB":
                    depth += 1
                elif toks[j].type == "RSQB":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if depth != 0:
                return False
            i = j + 1
        else:
            return False
    return groups == 0


def _clause_has_init(node):
    if isinstance(node, Token):
        return False
    if node.data == "fn_result_clause":
        return any(isinstance(c, Token) and c.type == "EQ" for c in node.children)
    return any(_clause_has_init(c) for c in node.children if not isinstance(c, Token))


SEEDED_REDUCTIONS = ("max", "min", "find", "argmax", "argmin", "streak", "steps")
VALUE_REDUCTIONS = ("sum", "product", "pack", "count", "chain", "bisect", "at", *SEEDED_REDUCTIONS)
REDUCTION_NAMES = (*VALUE_REDUCTIONS, "all", "any")
STREAM_REDUCTION_NAMES = (*REDUCTION_NAMES, "every", "last", "fold", "memo", "grid")


def _ends_with_red_colon(node, kinds=VALUE_REDUCTIONS, include_stream=False):
    """A colon tail, bare stream term, or bodyless `steps` test owns following
    operators through its enclosing delimiter, as in the compiler's parse."""
    if isinstance(node, Token):
        return False
    if node.data == "_ambig":
        return any(_ends_with_red_colon(ch, kinds, include_stream) for ch in node.children)
    if node.data == "reduction_expr":
        toks = node_tokens(node)
        if not toks or toks[0].value not in kinds:
            return False
        if any(getattr(ch, "data", None) == "find_projection" for ch in node.children):
            return True
        if toks[0].value == "steps" and not any(
                getattr(ch, "data", None) in ("red_body", "_ambig") for ch in node.children):
            return True
        if include_stream and toks[0].value == "steps" and any(
                isinstance(ch, Token) and ch.type == "STREAM_TERM" for ch in node.children):
            return True
        for ch in node.children:
            if isinstance(ch, Token) or ch.data not in ("red_body", "memo_body"):
                continue
            if include_stream and any(isinstance(b, Token) and b.type == "STREAM_TERM" for b in ch.children):
                return True
            for b in ch.children:
                if isinstance(b, Token):
                    continue
                if b.data == "red_body" and include_stream and any(
                        isinstance(x, Token) and x.type == "STREAM_TERM" for x in b.children):
                    return True
                if b.data == "colon_body":
                    return True
                if b.data == "_ambig" and any(
                        not isinstance(x, Token) and x.data == "colon_body" for x in b.children):
                    return True
        return False
    if node.data == "prefix" and include_stream:
        if any(isinstance(ch, Token) and ch.type in ("STREAM_FLAG", "STREAM_MEMO") for ch in node.children):
            return True
    if node.data in ("atom", "safe_atom"):
        toks = node_tokens(node)
        if toks and toks[0].type in ("LPAR", "LSQB"):
            return False
        return any(_ends_with_red_colon(ch, kinds, include_stream) for ch in node.children if not isinstance(ch, Token))
    if node.data in ("postfix", "safe_postfix"):
        if len(node.children) != 1:
            return False
        return _ends_with_red_colon(node.children[0], kinds, include_stream)
    if node.data in ("block", "short_block", "colon_body", "closure_block", "short_closure_block"):
        return False
    kids = [ch for ch in node.children if not isinstance(ch, Token)]
    return _ends_with_red_colon(kids[-1], kinds, include_stream) if kids else False


def _ends_with_stream_pack(node):
    """A bare `pack` stream term owns arithmetic/postfix operators, never comparisons."""
    if isinstance(node, Token):
        return False
    if node.data == "_ambig":
        return any(_ends_with_stream_pack(ch) for ch in node.children)
    if node.data == "reduction_expr":
        for ch in node.children:
            if not isinstance(ch, Token) and ch.data == "red_body":
                if any(isinstance(b, Token) and b.type == "STREAM_PACK" for b in ch.children):
                    return True
        return False
    if node.data in ("atom", "safe_atom"):
        toks = node_tokens(node)
        if toks and toks[0].type in ("LPAR", "LSQB"):
            return False
        return any(_ends_with_stream_pack(ch) for ch in node.children if not isinstance(ch, Token))
    if node.data in ("postfix", "safe_postfix"):
        return len(node.children) == 1 and _ends_with_stream_pack(node.children[0])
    if node.data in ("block", "short_block", "colon_body", "closure_block", "short_closure_block"):
        return False
    kids = [ch for ch in node.children if not isinstance(ch, Token)]
    return _ends_with_stream_pack(kids[-1]) if kids else False


def _ends_with_stream_scan(node):
    """Return 'or' if node ends with a runs/balance-exact scan (owns or/and/cmp),
    'cmp' if it ends with another stream_scan_body (owns cmp), else None."""
    if isinstance(node, Token):
        return None
    if node.data == "_ambig":
        for ch in node.children:
            r = _ends_with_stream_scan(ch)
            if r is not None:
                return r
        return None
    if node.data == "reduction_expr":
        for ch in node.children:
            if not isinstance(ch, Token) and ch.data == "red_body":
                for b in ch.children:
                    if isinstance(b, Token):
                        continue
                    subs = b.children if b.data == "_ambig" else [b]
                    for s in subs:
                        if not isinstance(s, Token) and s.data == "stream_scan_body":
                            w = s.children[0].value
                            if w == "runs":
                                return "or"
                            if w == "balance":
                                toks = node_tokens(s)
                                if len(toks) > 1 and toks[1].value == "exact":
                                    return "or"
                            return "cmp"
        return None
    if node.data in ("atom", "safe_atom"):
        toks = node_tokens(node)
        if toks and toks[0].type in ("LPAR", "LSQB"):
            return None
        for ch in node.children:
            if not isinstance(ch, Token):
                r = _ends_with_stream_scan(ch)
                if r is not None:
                    return r
        return None
    if node.data in ("postfix", "safe_postfix"):
        return _ends_with_stream_scan(node.children[0]) if len(node.children) == 1 else None
    if node.data in ("block", "short_block", "colon_body", "closure_block", "short_closure_block"):
        return None
    kids = [ch for ch in node.children if not isinstance(ch, Token)]
    return _ends_with_stream_scan(kids[-1]) if kids else None


def _has_top_level_emod(node):
    """True if a bare stream term directly contains a `%%` operator outside parens."""
    if isinstance(node, Token):
        return node.type == "PERCENTPERCENT"
    if node.data in ("block", "short_block", "colon_body", "closure_block", "short_closure_block", "array_lit"):
        return False
    if node.data in ("atom", "safe_atom"):
        toks = node_tokens(node)
        if toks and toks[0].type in ("LPAR", "LSQB"):
            return False
    if node.data == "post_op":
        return False
    return any(_has_top_level_emod(ch) for ch in node.children)


def _bare_rhs_ternary(node):
    """True when a bare body part is an assignment/`return` whose RHS is a
    ternary: a following `else` is claimed by the ternary's else branch
    (a line expression) in the compiler, leaving the `else` arm stranded."""
    if isinstance(node, Token):
        return False
    if node.data == "bare_body":
        kids = [ch for ch in node.children if not isinstance(ch, Token)]
        return _bare_rhs_ternary(kids[0]) if kids else False
    if node.data == "bare_assign":
        kids = [ch for ch in node.children if not isinstance(ch, Token)]
        last = kids[-1] if kids else None
        if last is not None and last.data == "bare_expr":
            last = next((ch for ch in last.children if not isinstance(ch, Token)), None)
        return last is not None and last.data == "cond_expr" and any(
            isinstance(ch, Token) and ch.type == "QMARK" for ch in last.children)
    if node.data == "bare_stmt":
        def _is_ternary(_n):
            if isinstance(_n, Token):
                return False
            if _n.data == "bare_expr":
                return any(_is_ternary(ch) for ch in _n.children)
            return _n.data == "cond_expr" and any(
                isinstance(x, Token) and x.type == "QMARK" for x in _n.children)
        return any(_bare_rhs_ternary(ch) or _is_ternary(ch)
                   for ch in node.children if not isinstance(ch, Token))
    return False


def _red_tail_binding_end(red):
    """True when a reduction's colon tail ends with a binding/assignment
    statement whose colon tail is empty (the `;` after it is outside the
    reduction in this parse)."""
    def _body_alts(node):
        if isinstance(node, Token):
            return
        if node.data == "colon_body":
            yield node
            return
        if node.data == "_ambig":
            for ch in node.children:
                yield from _body_alts(ch)
            return
        for ch in node.children:
            yield from _body_alts(ch)
    for ch in red.children:
        if isinstance(ch, Token) or ch.data != "red_body":
            continue
        for body in _body_alts(ch):
            lst = next((x for x in body.children
                        if not isinstance(x, Token) and x.data in ("colon_block_stmts", "colon_safe_stmts")), None)
            if lst is None or len(lst.children) < 2:
                continue
            first, tail = lst.children[0], lst.children[1]
            if isinstance(first, Token) or first.data not in (
                    "short_binding_expr", "short_assign", "short_safe_assign"):
                continue
            if not isinstance(tail, Token) and tail.data == "colon_self_tail" and all(
                    isinstance(x, Token) for x in tail.children):
                return True
    return False


def _tail_binding_reductions(node, seen=None):
    """Reduction nodes in this subtree whose colon tail ends with a
    binding/assignment, not inside a resetting delimiter."""
    if isinstance(node, Token):
        return
    if seen is None:
        seen = set()
    elif id(node) in seen:
        return
    seen.add(id(node))
    if node.data in ("block", "short_block", "closure_block", "short_closure_block", "array_lit"):
        return
    if node.data == "atom":
        toks = node_tokens(node)
        if toks and toks[0].type in ("LPAR", "LSQB"):
            return
    if node.data == "post_op":
        toks = node_tokens(node)
        if toks and toks[0].type in ("LPAR", "LSQB"):
            return
    if node.data == "reduction_expr" and _red_tail_binding_end(node):
        yield node
        return
    for ch in node.children:
        yield from _tail_binding_reductions(ch, seen)



def _compound_atom_kind(node):
    """Classify a derivation that is exactly an `if`/`match` atom.

    Returns "bare" for a plain (optionally `comptime`-prefixed)
    `if_expr`/`match_expr` (short variants included), "paren" for
    exactly `(if/match)`, and None for anything else -- in particular
    any derivation with a postfix/binary/ternary/else-fallback
    continuation outside the atom.  GAP-13 slots that have both a
    line-expression alternative and a dedicated compound alternative
    (let/var/return/fail bindings, expression statements, short
    bodies) derive the same tokens twice once `if`/`match` are atoms;
    `valid_parses` prunes the line alternative for the bare form so
    the compound alternative -- which owns the terminator rules --
    is the single surviving parse, exactly as the compiler's
    statement/RHS compound paths own those positions.  Parenthesized
    and continued forms have no compound dual and are kept.
    """
    if isinstance(node, Token):
        return None
    if node.data == "_ambig":
        kinds = [_compound_atom_kind(c) for c in node.children]
        if kinds and kinds[0] is not None and all(k == kinds[0] for k in kinds):
            return kinds[0]
        return None
    if node.data in ("if_expr", "match_expr", "closure_block", "short_if_expr", "short_match_expr", "short_closure_block"):
        return "bare"
    kids = [c for c in node.children if not isinstance(c, Token)]
    toks = [c for c in node.children if isinstance(c, Token)]
    if node.data == "atom":
        if toks and toks[0].type == "LPAR":
            if len(kids) == 1 and _compound_atom_kind(kids[0]) in ("bare", "paren"):
                return "paren"
            return None
        if len(kids) == 1 and not toks:
            return _compound_atom_kind(kids[0])
        return None
    if node.data == "prefix":
        if toks and toks[0].type == "COMPTIME" and len(kids) == 1:
            return _compound_atom_kind(kids[0])
        if not toks and len(kids) == 1:
            return _compound_atom_kind(kids[0])
        return None
    if node.data == "postfix":
        if len(kids) == 1:
            return _compound_atom_kind(kids[0])
        return None
    if len(kids) == 1 and not toks:
        return _compound_atom_kind(kids[0])
    return None


def _unmatched_if(node):
    """A trailing if owns the next else, even under a unary operator."""
    while isinstance(node, Tree):
        if node.data == "_ambig":
            return all(_unmatched_if(c) for c in node.children)
        if node.data in ("if_body", "short_if_body"):
            return len(node.children) == 1 or _unmatched_if(node.children[-1])
        if not node.children:
            break
        node = node.children[-1]
    return False


def _update_tail(node):
    """Use the parsed last statement to distinguish a store from a step value."""
    kids = [c for c in node.children if isinstance(c, Tree)]
    if node.data == "block":
        return not kids or _update_tail(kids[-1])
    if node.data == "stmt":
        return any(c.data in ("assign_tail", "assign_op", "par_assign", "postfix_stmt")
                   or c.data.startswith(("var_", "let_", "short_binding"))
                   or (c.data == "compound" and _update_tail(c)) for c in kids)
    if node.data in ("while_expr", "for_expr", "bare_assign", "bare_par_assign", "postfix_update"):
        return True
    if node.data == "if_body":
        return len(kids) == 1 or any(_update_tail(c) for c in kids)
    if node.data == "match_expr":
        return any(_update_tail(c) for c in kids if c.data == "arm")
    if node.data == "bare_stmt":
        return any(_update_tail(c) for c in kids)
    if node.data == "bare_body":
        return _update_tail(kids[0])
    if node.data in ("if_expr", "arm", "compound", "else_clause"):
        return _update_tail(kids[-1])
    if node.data == "_ambig":
        return any(_update_tail(c) for c in kids)
    return False


def _prefer_step(step):
    ts = node_tokens(step)
    if ts[1].type == "LSQB":
        # An array literal alone cannot be an integer; indexing it can.
        depth = 0
        for tok in ts[1:]:
            depth += (tok.type == "LSQB") - (tok.type == "RSQB")
            if not depth:
                return tok is not ts[-1]
    if len(ts) >= 4 and ts[1].type == ts[2].type == "MINUS" and ts[3].type in ("IF", "MATCH"):
        for control in step.find_data(ts[3].type.lower() + "_expr"):
            if control.children[0] is ts[3] and node_tokens(control)[-1] is ts[-1]:
                return not _update_tail(control)
    return True


def _resolve_by(choices):
    """Resolve only a step and a bare body competing for the same `by`."""
    roles = []
    for child, _ in choices:
        steps, bodies = {}, set()
        for part in child.iter_subtrees():
            if part.data not in ("for_step", "bare_stmt"):
                continue
            name = node_tokens(part)[0]
            if name.value != "by":
                continue
            pos = name.line, name.column
            if part.data == "for_step":
                steps[pos] = part
            else:
                bodies.add(pos)
        # A nested ambiguity was already resolved by valid_parses. It
        # cannot decide between the alternatives of an outer expression.
        shared = steps.keys() & bodies
        roles.append(({k: v for k, v in steps.items() if k not in shared}, bodies - shared))
    chosen = {pos: _prefer_step(step) for steps, _ in roles for pos, step in steps.items()
              if any(pos in bodies for _, bodies in roles)}
    return sum(count for (_, count), (steps, bodies) in zip(choices, roles)
               if all(pos not in (bodies if prefer else steps) for pos, prefer in chosen.items()))


def dispatch_key(key):
    ts = node_tokens(key)
    digits = ts[-1].value.replace("_", "")
    base = 0 if digits.lower().startswith(("0x", "0b")) else 10
    try:
        value = int(digits, base)
    except ValueError:
        return None
    value = -value if ts[0].type == "MINUS" else value
    return value if -(1 << 63) <= value < (1 << 63) else None


def valid_dispatch(item):
    seen = set()
    previous = 0
    for ch in item.children:
        if isinstance(ch, Token):
            continue
        ts = [t for t in node_tokens(ch) if t.type != "SEMI"]
        if ch.data in ("dispatch_case", "dispatch_range", "dispatch_fallback") and ts[0].line <= previous:
            return False
        previous = ts[-1].end_line
        if ch.data == "dispatch_case":
            key = dispatch_key(ch.children[0])
            if key is None or key in seen:
                return False
            seen.add(key)
        elif ch.data == "dispatch_range":
            head, *rows, _ = ch.children
            # Extract all key ranges from dispatch_range_head (single range or comma-separated specs).
            specs = []
            hch = head.children
            if len(hch) >= 3 and isinstance(hch[1], Token) and hch[1].type == "DOTDOTEQ":
                lo, hi = dispatch_key(hch[0]), dispatch_key(hch[2])
                if lo is None or hi is None or hi < lo:
                    return False
                specs.append((lo, hi))
                rest = hch[3:]
            else:
                k0 = dispatch_key(hch[0])
                if k0 is None:
                    return False
                specs.append((k0, k0))
                rest = hch[1:]
            for sub in rest:
                if isinstance(sub, Token) or sub.data != "dispatch_spec":
                    continue
                if len(sub.children) == 1:
                    k = dispatch_key(sub.children[0])
                    if k is None:
                        return False
                    specs.append((k, k))
                else:
                    lo, hi = dispatch_key(sub.children[0]), dispatch_key(sub.children[2])
                    if lo is None or hi is None or hi < lo:
                        return False
                    specs.append((lo, hi))
            total = sum(hi - lo + 1 for lo, hi in specs)
            if total != len(rows):
                return False
            line = node_tokens(head)[-1].end_line
            keys = [k for lo, hi in specs for k in range(lo, hi + 1)]
            for key, row in zip(keys, rows):
                start = node_tokens(row)[0].line
                if start <= line or key in seen:
                    return False
                seen.add(key)
                line = start
    return True


def valid_parses(node, header_line=None, in_colon=False, colon_braced=False, in_braced=False,
                 in_short=False, red_tail=None, in_red_body=False, has_each=False, has_digits=False,
                 in_stream=False, red_head=None):
    """Count line-valid parses, saturating at two to detect ambiguity."""
    if isinstance(node, Token):
        return 1
    # GAP-13: where a slot has both a line alternative and a compound
    # alternative, the bare `if`/`match` form belongs to the compound
    # alternative (see _compound_atom_kind).  Bare-body right-hand
    # sides follow the compiler: a nested control there is rejected
    # in both bare and parenthesized shapes.
    def _rhs_of(_node, *_datas):
        return next((c for c in _node.children
                     if not isinstance(c, Token) and c.data in _datas), None)
    if node.data in ("else_block_expr", "short_else_expr", "safe_else_expr"):
        _lhs = _rhs_of(node, "cond_expr", "safe_cond_expr", "or_expr", "safe_or_expr")
        if _lhs is not None and _compound_atom_kind(_lhs) == "bare":
            return 0
    if node.data in ("line_expr", "line_expr_no_else_block", "short_line_expr",
                     "safe_short_line_expr", "safe_line_expr"):
        _toks = [c for c in node.children if isinstance(c, Token)]
        if any(t.type == "ELSE" for t in _toks):
            _lhs = _rhs_of(node, "cond_expr", "safe_cond_expr", "or_expr")
            if _lhs is not None and (_compound_atom_kind(_lhs) == "bare" or _unmatched_if(_lhs)):
                return 0
    if node.data in ("let_line", "var_line", "short_binding_line"):
        _rhs = _rhs_of(node, "line_expr_no_else_block")
        if _rhs is not None and _compound_atom_kind(_rhs) == "bare":
            return 0
    if node.data == "short_binding_expr":
        _rhs = _rhs_of(node, "short_line_expr")
        if _rhs is not None and _compound_atom_kind(_rhs) == "bare":
            return 0
    if node.data in ("short_return_req", "short_safe_return_req"):
        _rhs = _rhs_of(node, "short_line_expr")
        if _rhs is not None and _compound_atom_kind(_rhs) == "bare":
            return 0
    if node.data in ("short_req", "short_safe_req"):
        _toks = [c for c in node.children if isinstance(c, Token)]
        _rhs = _rhs_of(node, "short_line_expr", "safe_short_line_expr")
        if _rhs is not None and _compound_atom_kind(_rhs) == "bare":
            if not _toks or _toks[0].type == "FAIL":
                return 0
    if node.data == "stmt":
        _toks = [c for c in node.children if isinstance(c, Token)]
        _kids = [c for c in node.children if not isinstance(c, Token)]
        if _kids and _kids[0].data == "line_expr_no_else_block" \
                and _compound_atom_kind(_kids[0]) == "bare":
            if _toks and _toks[0].type in ("RETURN", "FAIL"):
                return 0
            if not _toks and not any(k.data == "assign_tail" for k in _kids):
                return 0
    if node.data in ("stmt", "short_assign", "short_safe_assign", "bare_assign"):
        tail = node if node.data == "bare_assign" else _rhs_of(node, "assign_tail")
        if tail is not None and _rhs_of(tail, "arithmetic_op_eq") is not None:
            if not _is_place_tokens(node_tokens(node.children[0]), chain=True):
                return 0
    if node.data == "bare_assign":
        _rhs = _rhs_of(node, "bare_expr")
        if _rhs is not None and _compound_atom_kind(_rhs) in ("bare", "paren"):
            return 0
    if node.data == "bare_stmt":
        _toks = [c for c in node.children if isinstance(c, Token)]
        if _toks and _toks[0].type == "RETURN":
            _rhs = _rhs_of(node, "bare_expr")
            if _rhs is not None and _compound_atom_kind(_rhs) in ("bare", "paren"):
                return 0
    if node.data == "scoped_all":
        if node.children[0].value != "all" or sum(getattr(c, "data", None) == "scoped_arm" for c in node.children) > 32:
            return 0
    if node.data == "dispatch_item":
        ehs = [c for c in node.children if getattr(c, "data", None) == "each_header"]
        if len(ehs) > 8:
            return 0
        kinds = {node_tokens(c)[0].value for c in ehs}
        if not kinds.issubset({"each", "stream"}) or len(kinds) > 1:
            return 0
        has_each = len(ehs) != 0
        in_stream = kinds == {"stream"}
        has_digits = any(getattr(c, "data", None) == "digit_default" for c in node.children)
        if sum(getattr(c, "data", None) == "param_view" for c in node.children) > 31:
            return 0
        if not valid_dispatch(node):
            return 0
    if node.data in ("each_clause", "progress_default") and not has_each:
        return 0
    if node.data == "each_clause" and red_head in ("bisect", "fold", "memo", "grid", "steps", "at"):
        return 0
    if node.data == "bisect_stream_clause":
        if not in_stream or red_head != "bisect":
            return 0
        if not any(getattr(c, "data", None) == "bisect_last" for c in node.children):
            er = _rhs_of(node, "each_range")
            if er is not None and node_tokens(er)[0].value == "last":
                return 0
    if node.data == "fold_clause" and (not in_stream or red_head != "fold"):
        return 0
    if node.data == "red_lex" and (not in_stream or red_head not in ("argmin", "argmax") or node_tokens(node)[1].value != "lex"):
        return 0
    if node.data == "skip_clause" and (not in_stream or red_head not in ("count", "steps") or node_tokens(node)[1].value != "skip"):
        return 0
    if node.data == "split_clause" and (not in_stream or red_head in ("bisect", "fold", "memo", "grid", "steps", "at") or node_tokens(node)[1].value != "split"):
        return 0
    if node.data == "start_while_clause" and (not in_stream or red_head in ("bisect", "fold", "memo", "grid", "steps", "at")):
        return 0
    if node.data == "progress_clause" and node_tokens(node)[0].value == "_":
        return 0
    if node.data == "progress_step":
        if node_tokens(node)[0].value != "by" or not dispatch_key(node):
            return 0
    if node.data in ("each_element", "each_window_list") and sum(t.type == "COMMA" for t in node_tokens(node)) > 30:
        return 0
    if node.data == "stream_window":
        if not in_stream or node_tokens(node)[0].value != "stream":
            return 0
    if node.data == "each_header":
        if node_tokens(node)[0].value not in ("each", "stream"):
            return 0
        if sum(getattr(c, "data", None) == "each_view" for c in node.children) > 31:
            return 0
        extent = [node_tokens(c)[0].value for c in node.children if getattr(c, "data", None) == "decl_name"][-1]
        elements = any(getattr(c, "data", None) == "each_element" for c in node.children)
        spans = set()
        for c in node.children:
            if getattr(c, "data", None) != "each_span":
                continue
            ts = node_tokens(c)
            name = ts[1].value
            if name in ("_", "by") or name in spans or len(spans) >= 31:
                return 0
            spans.add(name)
            if (ts[5].type == "HASH") != elements or ts[5 + elements].value != extent:
                return 0
    if node.data in ("dispatch_head", "dispatch_fallback", "param_view", "each_view", "each_span"):
        expected = {"dispatch_head": "dispatch", "dispatch_fallback": "_", "param_view": "view",
                    "each_view": "view", "each_span": "span"}
        if node_tokens(node)[0].value != expected[node.data]:
            return 0
    if node.data in ("short_fn_item", "dispatch_head", "dispatch_range_head", "dispatch_row",
                     "dispatch_case", "dispatch_fallback"):
        # Alternatives inside an item cover the same tokens. Include the
        # signature, comments between tokens, and the end of multiline strings.
        tokens = [t for t in node_tokens(node) if t.type != "SEMI"]
        if tokens and tokens[-1].type == "TYPESEMI":
            tokens.pop()
        if len({line for t in tokens for line in (t.line, t.end_line)}) != 1:
            return 0
    # Stream-only construct gates (rejected outside `stream` dispatches).
    if node.data in ("stream_op_sec", "stream_open_range", "extrema_atom", "while_down",
                     "stream_insert", "stream_table_stmt", "stream_replace", "minmax_place", "power_reduce",
                     "start_while_clause", "red_lex", "skip_clause", "split_clause",
                     "bisect_stream_clause", "fold_clause",
                     "fold_seed", "memo_seed", "memo_target", "memo_op", "memo_body",
                     "stream_scan_body"):
        if not in_stream:
            return 0
    if node.data == "range_tail" and len(node.children) == 1 and not in_stream:
        return 0
    if node.data == "cmp_tail" and sum(getattr(c, "data", None) == "cmp_op" for c in node.children) > 1 and not in_stream:
        return 0
    if node.data == "extrema_atom" and node_tokens(node)[0].value not in ("mins", "peaks"):
        return 0
    if node.data == "minmax_place" and node_tokens(node)[0].value not in ("min", "max"):
        return 0
    if node.data == "power_reduce":
        toks = node_tokens(node)
        if toks[0].value != "power" or (len(toks) > 1 and toks[1].type == "LPAR"):
            return 0
    if node.data == "while_down":
        toks = node_tokens(node)
        if len(toks) < 2 or toks[0].value != "down" or toks[1].type == "LPAR":
            return 0
    if node.data == "stream_insert":
        toks = node_tokens(node)
        if len(toks) < 2 or toks[0].value != "insert" or (toks[1].type == "LPAR" and toks[1].column == toks[0].column + len(toks[0].value)):
            return 0
    if node.data == "stream_table_stmt":
        toks = node_tokens(node)
        if toks[0].value not in ("fill", "insert"):
            return 0
        if len(toks) >= 2 and toks[1].type == "LPAR" and toks[1].column == toks[0].column + len(toks[0].value):
            return 0
    if node.data == "stream_replace":
        toks = node_tokens(node)
        if toks[0].value != "replace":
            return 0
        if len(toks) >= 2 and toks[1].type == "LPAR" and toks[1].column == toks[0].column + len(toks[0].value):
            return 0
    if node.data == "atom":
        _toks = [c for c in node.children if isinstance(c, Token)]
        _kids = [c for c in node.children if not isinstance(c, Token)]
        if _toks and _toks[0].type == "LPAR" and (
                any(t.type == "COLONEQ" for t in _toks)
                or any(k.data in ("assign_op", "minmax_assign_op", "arithmetic_op_eq") for k in _kids)):
            if not in_stream:
                return 0
    if node.data == "post_op" and any(getattr(c, "data", None) == "postfix_update" for c in node.children):
        if not in_stream:
            return 0
    if node.data in ("prefix", "safe_prefix"):
        _toks = [c for c in node.children if isinstance(c, Token)]
        if len(_toks) >= 2 and _toks[0].type == "PLUS" and _toks[1].type == "PLUS":
            if not in_stream or _toks[0].line != _toks[1].line or _toks[1].column != _toks[0].column + 1:
                return 0
    if node.data in ("short_req", "short_safe_req", "stmt"):
        # Statement-level `x++` / `x--` belongs to `postfix_stmt`, not expression `post_op`.
        _expr = next((c for c in node.children if not isinstance(c, Token)
                      and c.data in ("short_line_expr", "safe_short_line_expr", "line_expr_no_else_block")), None)
        if _expr is not None and not any(getattr(c, "data", None) == "assign_tail" for c in node.children):
            _cur = _expr
            while isinstance(_cur, Tree) and _cur.data not in ("postfix", "safe_postfix", "_ambig") and len(_cur.children) == 1:
                _cur = _cur.children[0]
            if isinstance(_cur, Tree) and _cur.data in ("postfix", "safe_postfix") and len(_cur.children) > 1:
                _last_op = _cur.children[-1]
                if isinstance(_last_op, Tree) and _last_op.data == "post_op" and any(
                        getattr(x, "data", None) == "postfix_update" for x in _last_op.children):
                    return 0
    # Sweat 1.1.5 token-value/adjacency constraints (grammar sees types only).
    if node.data == "short_flag":
        if in_stream:
            return 0
        toks = node_tokens(node)
        if toks[0].value != "flag" or toks[1].value in ("and", "or", "to"):
            return 0
    if node.data == "minmax_assign_op":
        toks = node_tokens(node)
        if len(toks) != 2 or toks[0].value not in ("min", "max"):
            return 0
        if toks[0].line != toks[1].line or toks[1].column != toks[0].column + len(toks[0].value):
            return 0
    if node.data == "digit_head":
        word = node_tokens(node)[0].value
        has_parens = any(isinstance(c, Token) and c.type == "LPAR" for c in node.children)
        has_width = any(getattr(c, "data", None) == "digit_width" for c in node.children)
        if has_width and not has_parens and not in_stream:
            return 0
        if word in ("quotients", "ratio"):
            w_node = _rhs_of(node, "digit_width")
            if w_node is None or (dispatch_key(w_node) or 0) < 2:
                return 0
        elif word == "primes":
            if has_width:
                return 0
        elif word not in ("bits", "digits"):
            return 0
    if node.data == "digit_default" and [t.value for t in node_tokens(node)[:2]] != ["digits", "of"]:
        return 0
    if node.data == "digit_clause" and len(node.children) == 2 and not has_digits:
        return 0
    if node.data in ("for_expr", "short_for_expr", "short_for_bare_expr", "reduction_expr"):
        for i, clause in enumerate(node.children):
            if getattr(clause, "data", None) == "digit_clause" and len(clause.children) == 2:
                if not in_stream and node_tokens(node.children[i + 1])[0].type not in ("COLON", "LBRACE"):
                    return 0
    if node.data in ("short_for_expr", "short_for_bare_expr"):
        if any(isinstance(c, Token) and c.type == "INT" for c in node.children) and not in_stream:
            return 0
        _scan = next((c for c in node.children if isinstance(c, Token) and c.type == "STREAM_SCAN"), None)
        if _scan is not None and (not in_stream or _scan.value != "peaks"):
            return 0
    if node.data == "digit_input" and node.children[0].value != "of":
        return 0
    if node.data == "exact_marker" and node.children[0].value != "exact":
        return 0
    if node.data == "exact_update" and node.children[-1].value != "exactly":
        return 0
    if node.data == "divides_op" and node.children[0].value != "divides":
        return 0
    if (in_short and node.data == "cmp_tail" and getattr(node.children[0], "data", None) == "divides_op"
            and node_tokens(node)[1].type in ("LPAR", "LSQB", "MINUS")):
        return 0
    if node.data == "division_head":
        has_parens = any(isinstance(c, Token) and c.type == "LPAR" for c in node.children)
        if not has_parens and not in_stream:
            return 0
        w_node = _rhs_of(node, "digit_width")
        if node.children[0].value != "divisions" or w_node is None or (dispatch_key(w_node) or 0) < 2:
            return 0
    if node.data == "digit_reduce":
        if not has_digits and _rhs_of(node, "digit_input") is None:
            return 0
        op = node.children[0].value
        head = _rhs_of(node, "digit_head")
        if head is None:
            if op != "steps":
                return 0
            if _rhs_of(node, "digit_width") is not None and not in_stream:
                return 0
        else:
            hw = node_tokens(head)[0].value
            if op == "count":
                if not in_stream or hw != "primes":
                    return 0
            elif op not in ("sum", "pack") or (op == "pack" and hw in ("quotients", "ratio", "primes")):
                return 0
    if node.data == "digit_width" and dispatch_key(node) is None:
        return 0
    if node.data in ("for_step", "span_step"):
        toks = node_tokens(node)
        if not toks or toks[0].value != "by":
            return 0
        if node.data == "span_step" and re.fullmatch(r"(?:0[xXbB])?0[0_]*(?:[iu]\w+)?", toks[1].value):
            return 0
    # Contextual `simd for` / `par for` / `par simd for` prefixes: the
    # exact spelling/order, and one physical line for the prefix tokens
    # and the following `for` (the lexer emits SIMD/PAR only there).
    if node.data == "for_prefix":
        toks = node_tokens(node)
        if [t.value for t in toks] not in (["simd"], ["par"], ["par", "simd"]):
            return 0
        if len({t.line for t in toks}) != 1:
            return 0
    if node.data in ("for_expr", "short_for_expr", "short_for_bare_expr"):
        _pref = next((ch for ch in node.children
                      if not isinstance(ch, Token) and ch.data == "for_prefix"), None)
        if _pref is not None:
            _pt = node_tokens(_pref)
            _toks = node_tokens(node)
            if len(_toks) <= len(_pt) or _toks[len(_pt)].type != "FOR":
                return 0
            if _toks[len(_pt)].line != _pt[0].line:
                return 0
    if node.data == "var_elem" and len(node.children) > 1:
        toks = node_tokens(node)
        if len(toks) < 2 or toks[1].type != "LSQB" or toks[0].line != toks[1].line \
                or toks[1].column != toks[0].column + len(toks[0].value):
            return 0
    # Sweat 1.1.5 V6 + Wave-1/Wave-2 stream reductions.
    if node.data == "reduction_expr":
        _toks = node_tokens(node)
        allowed_reds = STREAM_REDUCTION_NAMES if in_stream else REDUCTION_NAMES
        if not _toks or _toks[0].value not in allowed_reds:
            return 0
        parts = set()
        for ch in node.children:
            if isinstance(ch, Token):
                continue
            if ch.data == "_ambig":
                for sub in ch.children:
                    if not isinstance(sub, Token):
                        parts.add(sub.data)
            else:
                parts.add(ch.data)
        head = _toks[0].value
        if (head == "at") != ("window_position" in parts) or ("window_position" in parts and not has_each):
            return 0
        if (head == "fold") != ("fold_clause" in parts):
            return 0
        if (head == "memo") != ("memo_target" in parts):
            return 0
        if head == "memo" and "memo_seed" in parts:
            _ms = _rhs_of(node, "memo_seed")
            _mt = _rhs_of(node, "memo_target")
            if _ms is not None and _mt is not None:
                _mst, _mtt = node_tokens(_ms), node_tokens(_mt)
                if _mst and _mtt and _mst[0].type == "INT" and _mtt[0].type in ("DOTDOT", "DOTDOTEQ", "ELLIPSIS"):
                    return 0
        if (head == "grid") != ("slice_range" in parts):
            return 0
        if "live_search" in parts and head not in ("find", "all", "any", "every"):
            return 0
        if "find_projection" in parts and head != "find":
            return 0
        if (head == "pack") != ("pack_base" in parts):
            return 0
        if head not in ("sum", "product", "pack", "fold", "memo") and parts.intersection(("red_live", "red_scale")):
            return 0
        if "red_lex" in parts and head not in ("argmin", "argmax"):
            return 0
        if "skip_clause" in parts and head not in ("count", "steps"):
            return 0
        if "split_clause" in parts and head in ("bisect", "fold", "memo", "grid", "steps", "at"):
            return 0
        modifier = _rhs_of(node, "red_map")
        if modifier is not None:
            words = node_tokens(modifier)
            if words[0].type == "DOT" and len(_toks) > 3 and _toks[3].type == "LPAR":
                return 0
            if words[0].type != "DOT":
                excl_ok = ("sum", "product", "max", "min", "find", "count", "all", "any", "every", "last") if in_stream else ("sum", "product", "max", "min")
                if head not in excl_ok or [t.value for t in words] != ["exclusive", "sum"]:
                    return 0
        has_steps_form = (
            any(isinstance(ch, Token) and ch.type == "WHILE" for ch in node.children)
            or any(isinstance(ch, Token) and ch.type == "STREAM_TERM" for ch in node.children)
            or ("skip_clause" in parts and head == "steps")
        )
        if (head == "steps") != has_steps_form:
            return 0
        if _rhs_of(node, "digit_width") is not None and not in_stream:
            return 0
        has_bisect_form = "bisect_clause" in parts or "bisect_stream_clause" in parts
        if (head == "bisect") != has_bisect_form:
            return 0
        seeded_ok = SEEDED_REDUCTIONS + (("sum", "count") if in_stream else ())
        if head not in seeded_ok and "red_seed" in parts:
            return 0
    if node.data == "pack_base" and any(isinstance(c, Token) and c.type == "DOT" for c in node.children) and not in_stream:
        return 0
    if node.data == "red_body" and any(isinstance(c, Token) and c.type == "STREAM_TERM" for c in node.children):
        _le = _rhs_of(node, "line_expr")
        if _le is not None and _has_top_level_emod(_le):
            return 0
    if node.data == "stream_scan_body":
        scan_word = node.children[0].value
        spec_node = node.children[1]
        want = {"sums": "sums_spec", "balance": "balance_spec", "rolling": "rolling_spec",
                "diff": "diff_spec", "runs": "runs_spec"}.get(scan_word)
        if spec_node.data == "_ambig":
            if not any(not isinstance(c, Token) and c.data == want for c in spec_node.children):
                return 0
        elif spec_node.data != want:
            return 0
    if node.data == "sums_spec":
        _ids = [c.value for c in node.children if isinstance(c, Token) and c.type == "IDENT"]
        if any(w not in ("into", "floor", "ceiling") for w in _ids):
            return 0
    if node.data == "balance_spec":
        _toks = node_tokens(node)
        has_or = any(getattr(c, "data", None) == "or_expr" for c in node.children)
        if has_or:
            if _toks[0].value != "exact":
                return 0
        else:
            if _toks and _toks[0].value == "exact":
                return 0
    if node.data == "diff_spec":
        _ids = [c.value for c in node.children if isinstance(c, Token) and c.type == "IDENT"]
        if any(w != "diff" for w in _ids):
            return 0
    if node.data == "red_scale" and node_tokens(node)[0].value not in ("over", "mod"):
        return 0
    if node.data == "step_name" and node_tokens(node)[0].value == "_":
        return 0
    if node.data == "search_down" and node_tokens(node)[0].value != "down":
        return 0
    if node.data == "bisect_last" and node_tokens(node)[0].value != "last":
        return 0
    if node.data == "bisect_clause":
        for ch in node.children:
            if getattr(ch, "data", None) == "decl_name" and node_tokens(ch)[0].value == "_":
                return 0
        depth = 0
        for t in node_tokens(node):
            if t.type in ("LPAR", "LSQB", "LBRACE"):
                depth += 1
            elif t.type in ("RPAR", "RSQB", "RBRACE"):
                depth -= 1
            elif not depth and t.type in ("DOTDOTEQ", "TO"):
                return 0
    if node.data in ("short_assign", "short_safe_assign", "stmt") and any(
            getattr(ch, "data", None) == "assign_tail" for ch in node.children):
        # In `steps while live:x/=2`, the assignment belongs to the
        # statement body; the reduction itself is never its destination.
        if _ends_with_red_colon(node.children[0], REDUCTION_NAMES):
            return 0
    if node.data == "red_clause":
        _pat = next((ch for ch in node.children
                     if not isinstance(ch, Token) and ch.data == "for_pattern"), None)
        _pt = node_tokens(_pat) if _pat is not None else []
        _pat_ok = (len(_pt) == 1 and _pt[0].type == "IDENT") or \
            (len(_pt) == 3 and _pt[0].type == "IDENT" and _pt[1].type == "COMMA"
             and _pt[2].type == "IDENT") or \
            (len(_pt) >= 2 and _pt[0].type == "LPAR" and _pt[-1].type == "RPAR")
        if not _pat_ok:
            return 0
    if node.data == "in_rhs":
        _rhs = next((ch for ch in node.children if not isinstance(ch, Token)), None)
        if _rhs is not None and _rhs.data == "range_expr":
            if not any(not isinstance(ch, Token) and ch.data == "range_tail"
                       for ch in _rhs.children):
                _ts = node_tokens(_rhs)
                if not (in_stream and len(_ts) == 1 and _ts[0].type == "IDENT"):
                    return 0
        elif _rhs is None:
            if not (node.children and isinstance(node.children[0], Token)
                    and node.children[0].type in ("STRING", "BYTES")):
                return 0
        elif _rhs.data != "array_lit":
            return 0
    if node.data == "red_braced_expr":
        _red = next((ch for ch in node.children if not isinstance(ch, Token)), None)
        _alts = []
        def _collect(_n):
            if isinstance(_n, Token):
                return
            if _n.data in ("block", "short_block", "colon_body"):
                _alts.append(_n.data)
                return
            # Before filtering the contextual head, a one-name clause
            # can parse as a regular reduction or a bisection. Inspect
            # only the outer bodies, never a braced reduction in a bound.
            if _n.data in ("red_body", "_ambig", "reduction_expr"):
                for _ch in _n.children:
                    if _n.data != "reduction_expr" or getattr(_ch, "data", None) in ("red_body", "_ambig"):
                        _collect(_ch)
        if _red is not None:
            _collect(_red)
        if not _alts or "colon_body" in _alts:
            return 0
    if node.data in ("if_expr", "short_if_expr", "while_expr", "short_while_expr",
                     "for_expr", "short_for_expr"):
        # A colon tail cannot run into the header's braced body: the
        # compiler's tail statement expects a terminator before `{`.
        # Parenthesize the reduction in condition position.
        _cond = next((ch for ch in node.children
                      if not isinstance(ch, Token) and ch.data == "line_expr"), None)
        if _cond is not None and _ends_with_red_colon(_cond, REDUCTION_NAMES):
            return 0
    if node.data in ("stmt", "short_body", "short_safe_body",
                     "short_block_stmts", "short_block_safe_stmts"):
        _reds = list(_tail_binding_reductions(node))
        if _reds:
            _all = node_tokens(node)
            for _r in _reds:
                _ids = {id(t) for t in node_tokens(_r)}
                _idx = max((i for i, t in enumerate(_all) if id(t) in _ids), default=None)
                if _idx is not None and _idx + 1 < len(_all) \
                        and _all[_idx + 1].type == "TYPESEMI":
                    return 0
    if node.data == "colon_req_tail" and red_tail is not None:
        # A reduction colon tail ends at a `;` after an expression
        # statement (the compiler breaks there); a binding/assign tail
        # still consumes its `;` terminator and the tail continues.
        _ct = next((ch for ch in node.children
                    if not isinstance(ch, Token) and ch.data == "colon_term"), None)
        if _ct is not None and any(t.type == "TYPESEMI" for t in node_tokens(_ct)):
            return 0
    if node.data in ("cond_expr", "safe_cond_expr") and any(
            isinstance(ch, Token) and ch.type == "QMARK" for ch in node.children):
        # A ternary inside an `all`/`any`/`every` tail binds outside the
        # quantifier; a ternary right after a `sum`/`count`/`max` tail
        # binds inside the tail. Kill the dual reading either way.
        if red_tail in ("all", "any", "every"):
            return 0
        _cond = next((ch for ch in node.children if not isinstance(ch, Token)), None)
        if _cond is not None and _ends_with_red_colon(_cond, VALUE_REDUCTIONS + (("last", "fold", "memo", "grid") if in_stream else ()), include_stream=in_stream):
            return 0
    # A colon tail or bare stream term is greedy: it owns following postfix/binary
    # tokens, so those operators may not apply to the reduction from outside.
    if node.data in ("postfix", "safe_postfix") and len(node.children) > 1:
        _reds_all = STREAM_REDUCTION_NAMES if in_stream else REDUCTION_NAMES
        if _ends_with_red_colon(node.children[0], _reds_all, include_stream=in_stream) or (in_stream and _ends_with_stream_pack(node.children[0])):
            return 0
        # Same-line braced continuation rule (`p_braced_next_line` in parser.swt):
        # after an operand ending at `}`, `(` / `[` / `?` binds only on that
        # closing brace's own line; `.` and `as` also bind across a newline.
        _prev_toks = node_tokens(node.children[0])
        for _op in node.children[1:]:
            _op_toks = node_tokens(_op)
            if _prev_toks and _op_toks and _prev_toks[-1].type == "RBRACE":
                if _op_toks[0].line != _prev_toks[-1].end_line \
                        and _op_toks[0].type not in ("DOT", "AS"):
                    return 0
            if _op_toks:
                _prev_toks = _op_toks
    if node.data in ("block", "fn_body"):
        # A statement ending at `}` (without `;`) followed on the SAME line by
        # a postfix continuation `(`, `[`, `.`, `?`, `as` is one continued
        # expression statement, never two statements without a separator.
        _stmts = [c for c in node.children if not isinstance(c, Token) and c.data == "stmt"]
        for _ps, _ns in zip(_stmts, _stmts[1:]):
            _pt = [t for t in node_tokens(_ps) if t.type != "SEMI"]
            _nt = [t for t in node_tokens(_ns) if t.type != "SEMI"]
            if _pt and _nt and _pt[-1].type == "RBRACE" \
                    and _nt[0].line == _pt[-1].end_line \
                    and _nt[0].type in ("LPAR", "LSQB", "DOT", "QMARK", "AS"):
                return 0
    if node.data in ("or_expr", "and_expr", "cmp_expr", "range_expr", "bit_or",
                     "bit_xor", "bit_and", "shift", "add", "mul",
                     "safe_or_expr", "safe_and_expr", "safe_cmp_expr", "safe_range_expr",
                     "safe_bit_or", "safe_bit_xor", "safe_bit_and", "safe_shift",
                     "safe_add", "safe_mul") and len(node.children) > 1:
        _reds_all = STREAM_REDUCTION_NAMES if in_stream else REDUCTION_NAMES
        if (node.data in ("mul", "safe_mul") and in_stream and len(node.children) >= 2
                and not isinstance(node.children[1], Token) and node.children[1].data == "mul_op"
                and node_tokens(node.children[1])[0].type == "PERCENTPERCENT"):
            pass  # `%%` immediately following a bare stream term binds outside it (`-sum ... %% 10`)
        elif _ends_with_red_colon(node.children[0], _reds_all, include_stream=in_stream):
            return 0
        if in_stream:
            _scan_end = _ends_with_stream_scan(node.children[0])
            if _scan_end is not None and node.data in ("cmp_expr", "safe_cmp_expr"):
                return 0
            if _scan_end == "or" and node.data in ("or_expr", "and_expr", "safe_or_expr", "safe_and_expr"):
                return 0
        if in_stream and node.data in ("bit_or", "bit_xor", "bit_and", "shift", "add", "mul",
                                       "safe_bit_or", "safe_bit_xor", "safe_bit_and", "safe_shift", "safe_add", "safe_mul"):
            if _ends_with_stream_pack(node.children[0]):
                return 0
    if node.data in ("if_body", "short_if_body"):
        _then = next((ch for ch in node.children if not isinstance(ch, Token)), None)
        _has_else = any(not isinstance(ch, Token)
                        and ch.data in ("else_clause", "short_else_clause")
                        for ch in node.children)
        if _has_else and _then is not None and _bare_rhs_ternary(_then):
            return 0
    if node.data == "short_bare_if_body":
        _then = next((ch for ch in node.children if not isinstance(ch, Token)), None)
        if any(isinstance(ch, Token) and ch.type == "ELSE" for ch in node.children) \
                and _then is not None and _bare_rhs_ternary(_then):
            return 0
    if in_red_body and node.data == "block" and in_short:
        return 0
    if in_red_body and node.data == "short_block" and not in_short:
        return 0
    _name_tok = node.children[1] if node.data == "short_init_result" and len(node.children) >= 3 else None
    if isinstance(_name_tok, Tree) and _name_tok.data == "decl_name" and _name_tok.children:
        _name_tok = _name_tok.children[0]
    if node.data == "short_init_result" and len(node.children) >= 3 \
            and isinstance(_name_tok, Token) and _name_tok.type in ("IDENT", "SCOPE", "DYN", "PKG") \
            and isinstance(node.children[2], Token) and node.children[2].type == "EQ":
        # Untyped named initializer only as `->name=init:` with a
        # lowercase/`_` name; uppercase stays a plain return type.
        v = _name_tok.value
        if not (v[0].islower() or v[0] == "_"):
            return 0
    if node.data == "colon_body":
        colon = next((c for c in node.children if isinstance(c, Token)), None)
        if colon is None or header_line is None or colon.line != header_line:
            return 0
        if any(t.line != colon.line for t in _tokens_pruned(node)):
            return 0
    if in_colon and not colon_braced:
        # A SEMI term inside a top-level colon body belongs to the enclosing
        # tail (end of the short line), not to the colon statement: reject
        # the term-consuming parse so the empty-tail parse is unique. In a
        # braced block the SEMI before `}` must be consumed here.
        if node.data == "bare_body":
            term = next((c for c in node.children
                         if not isinstance(c, Token) and c.data == "term"), None)
            if term is not None and any(t.type == "SEMI" for t in _tokens_pruned(term)):
                return 0
        if node.data in ("colon_term", "colon_compound_tail", "colon_no_term_tail"):
            if any(t.type == "SEMI" for t in _tokens_pruned(node)):
                return 0
    if node.data == "file":
        # A short function occupies its whole physical line: the next item
        # must start on a later line (a same-line following item is really
        # a following statement of the short body, e.g. `best max= x`).
        items = [c for c in node.children if not isinstance(c, Token) and c.data == "item"]
        for prev, nxt in zip(items, items[1:]):
            def _is_short(it):
                body = next((c for c in it.children
                             if not isinstance(c, Token) and c.data == "item_body"), None)
                return body is not None and any(
                    not isinstance(c, Token) and c.data == "short_fn_item" for c in body.children)
            if _is_short(prev):
                pt = [t for t in node_tokens(prev) if t.type not in ("SEMI", "DOC")]
                nt = [t for t in node_tokens(nxt) if t.type not in ("SEMI", "DOC")]
                if pt and nt and pt[-1].line == nt[0].line:
                    return 0
    if node.data == "trait_member":
        # A named-result initializer requires a function body (E0601).
        if _clause_has_init(node) and any(
                not isinstance(c, Token) and c.data == "term" for c in node.children):
            return 0
    if node.data in LIST_NODES and len(node.children) >= 2:
        stmt, tail = node.children[0], node.children[1]
        if _greedy_colon(stmt) and _tail_following(tail):
            return 0
        # Bare `return` + space-separated expression statement is the
        # expr-return parse, never a bare return: kill the dual parse.
        if _is_bare_return(_innermost_bare_stmt(stmt)) and _tail_safe_following(tail) \
                and (stmt.data in ("short_return_req", "short_safe_return_req")
                     or _safe_first_is_expr(tail)):
            return 0
        # Postfix + following statement needs a physical gap (`x-- y`);
        # glued `x--y` is subtraction followed by unary negation.
        _pf = stmt if stmt.data in ("postfix_stmt", "short_safe_postfix") else _innermost_bare_stmt(stmt)
        if _pf is not None and _tail_safe_following(tail) \
                and any(not isinstance(c, Token) and c.data == "postfix_update" for c in _pf.children):
            _pt = node_tokens(_pf)
            _ft = node_tokens(tail)
            if _pt and _ft:
                _last = _pt[-1]
                if _ft[0].line != _last.line or _ft[0].column <= _last.column + len(_last.value):
                    return 0
    # Header-line context for bare statements and colon bodies.
    child_header = header_line
    if node.data == "reduction_expr":
        _ht = node_tokens(node)
        if _ht:
            child_header = _ht[0].line
    if node.data in CONTROL_HEADER_TOKEN:
        wanted = CONTROL_HEADER_TOKEN[node.data]
        header = next((c for c in node.children
                       if isinstance(c, Token) and c.type == wanted), None)
        if header is not None:
            child_header = header.line
    child_in_short = in_short
    if node.data in ("short_fn_item", "dispatch_case", "dispatch_row", "dispatch_fallback"):
        child_in_short = True
    elif node.data in ("block", "closure_block"):
        child_in_short = False
    elif node.data in ("short_block", "short_closure_block"):
        child_in_short = True
    child_in_red_body = in_red_body if node.data == "_ambig" else node.data == "red_body"
    _red_kind = None
    if node.data == "reduction_expr":
        _rt = node_tokens(node)
        _red_kind = _rt[0].value if _rt else None

    def _tail_for(child):
        if isinstance(child, Token):
            return red_tail
        if node.data == "reduction_expr" and child.data == "red_body":
            _reds_all = STREAM_REDUCTION_NAMES if in_stream else REDUCTION_NAMES
            return _red_kind if _red_kind in _reds_all else red_tail
        if node.data == "red_body" and child.data in ("block", "short_block"):
            return None
        if node.data == "_ambig" and in_red_body and child.data in ("block", "short_block"):
            return None
        if node.data in ("block", "short_block", "closure_block", "short_closure_block"):
            return None
        if node.data == "atom":
            _at = node_tokens(node)
            if _at and _at[0].type in ("LPAR", "LSQB"):
                return None
        if node.data == "post_op":
            _at = node_tokens(node)
            if _at and _at[0].type in ("LPAR", "LSQB"):
                return None
        if node.data == "array_lit":
            return None
        return red_tail

    child_in_colon, child_colon_braced, child_in_braced = in_colon, colon_braced, in_braced
    if node.data in ("short_block", "block"):
        child_in_braced, child_in_colon, child_colon_braced = True, False, False
    if node.data == "colon_body":
        child_in_colon, child_colon_braced = True, in_braced
    if node.data in ("short_req", "short_safe_req", "short_assign", "short_safe_assign"):
        # Statement-start lookahead (`x-- y` is a postfix update, not
        # binary `x - -y`). This also applies to a putative assignment
        # target in `x-- y+=1`. It never applies inside the RHS.
        _ec = node.children[0]
        if not isinstance(_ec, Token) and _ec.data in (
                "short_line_expr", "safe_short_line_expr", "line_expr", "safe_line_expr"):
            _toks = node_tokens(_ec)
            for _i in range(1, len(_toks) - 1):
                if _toks[_i].type == "MINUS" and _toks[_i + 1].type == "MINUS" \
                        and _toks[_i + 1].column == _toks[_i].column + 1 \
                        and _is_place_tokens(_toks[:_i]):
                    if _i + 2 < len(_toks) and _toks[_i + 2].line == _toks[_i + 1].line \
                            and _toks[_i + 2].column > _toks[_i + 1].column + 1:
                        return 0
                    break
    if node.data in ("postfix_stmt", "short_safe_postfix"):
        # Postfix updates apply to places only (`x++`, `a[i]--`, `(x)++`);
        # `a-- b++` is two updates, never `(a - -b)++`.
        if len(node.children) >= 1 and not _is_place_tokens(node_tokens(node.children[0])):
            return 0
    if node.data == "postfix_update":
        tokens = node_tokens(node)
        if (len(tokens) != 2 or tokens[0].type != tokens[1].type
                or not line_valid(tokens, tokens[0].line)
                or tokens[1].column != tokens[0].column + len(tokens[0].value)):
            return 0
    if node.data == "bare_stmt":
        if header_line is None or not line_valid(node_tokens(node), header_line):
            return 0
    if node.data in ("nested_control", "short_nested_control"):
        first = next(node.scan_values(lambda value: isinstance(value, Token)), None)
        if first is None or first.line != header_line:
            return 0
    def _red_head_for(child):
        if node.data == "reduction_expr":
            if not isinstance(child, Token) and child.data in ("red_body", "memo_body", "red_guard", "red_scale", "find_projection"):
                return None
            return _red_kind
        if node.data == "_ambig":
            return red_head
        return None

    if node.data == "_ambig":
        choices = []
        for child in node.children:
            count = valid_parses(child, child_header, child_in_colon, child_colon_braced,
                                 child_in_braced, child_in_short, _tail_for(child),
                                 child_in_red_body, has_each, has_digits, in_stream, _red_head_for(child))
            if count:
                choices.append((child, count))
        if len(choices) > 1 and any(t.value == "by" for t in node_tokens(node)):
            return min(2, _resolve_by(choices))
        return min(2, sum(count for _, count in choices))
    # Independent subtrees combine by multiplication. Even if the first
    # child is ambiguous, a later invalid child can rule out this parse.
    count = 1
    for child in node.children:
        count = min(2, count * valid_parses(child, child_header, child_in_colon,
                                             child_colon_braced, child_in_braced,
                                             child_in_short, _tail_for(child), child_in_red_body, has_each, has_digits, in_stream, _red_head_for(child)))
        if not count:
            break
    return count


def classify_parse(tree):
    """Classify a parsed file as ok, lines, or ambig after line filtering."""
    return ("lines", "ok", "ambig")[valid_parses(tree)]


def main():
    grammar_bytes = GRAMMAR_PATH.read_bytes()
    spec_bytes = SPEC_PATH.read_bytes()

    # Compare the whole block, including its final newline, before normalizing CRLF.
    m_gram = re.search(rb"^```lark\r?\n(.*?)^```\r?$", spec_bytes, re.DOTALL | re.MULTILINE)
    if not m_gram or m_gram.group(1) != grammar_bytes:
        print("FAIL: docs/grammar.lark does not match SPEC.md section 8", file=sys.stderr)
        return 1

    parser = Lark(
        grammar_bytes.decode("utf-8"),
        parser="earley",
        lexer=SweatLexer,
        ambiguity="explicit",
        start=["file", "snippet"],
    )

    # Parse every ```sweat block in SPEC.md
    spec_text = spec_bytes.decode("utf-8").replace("\r\n", "\n")
    # Minimum-count guard: the regex below must find every fenced block, so a
    # fence the regex misses (or dropped examples) fails instead of silently
    # shrinking coverage. 32 is the current SPEC.md block count.
    min_blocks = 32
    fence_count = len(re.findall(r"^```sweat$", spec_text, re.MULTILINE))
    pos = 0
    total = 0
    failed = 0
    while True:
        m = re.search(r"```sweat\n(.*?)\n```", spec_text[pos:], re.DOTALL)
        if not m:
            break
        total += 1
        start_line = spec_text[: pos + m.start()].count("\n") + 1
        code = m.group(1)
        try:
            tree = parser.parse(code, start="file")
            status = classify_parse(tree)
            if status == "ambig":
                print(f"AMBIG block #{total} (line {start_line})")
                failed += 1
            elif status == "lines":
                print(f"FAIL block #{total} (line {start_line}): line or adjacency constraint failed")
                failed += 1
        except Exception as e:
            print(f"FAIL block #{total} (line {start_line}): {e}")
            failed += 1
        pos += m.end()

    if total != fence_count:
        print(f"FAIL: regex found {total} sweat blocks but SPEC.md has {fence_count} ```sweat fences")
        failed += 1
    if total < min_blocks:
        print(f"FAIL: only {total} SPEC.md sweat blocks found, expected at least {min_blocks}")
        failed += 1

    print(f"Verified {total} SPEC.md sweat blocks: {total - failed} passed, {failed} failed.")

    # Grammar regression cases for docs/AUDIT.md findings 1.2-1.5.
    gfailed = 0
    for name, code, want_ok in GRAMMAR_CASES:
        try:
            tree = parser.parse(code, start="file")
            status = classify_parse(tree)
            if status == "ambig":
                print(f"AMBIG grammar case {name!r}")
                gfailed += 1
                continue
            ok = status == "ok"
        except Exception:
            ok = False
        if ok != want_ok:
            print(f"FAIL grammar case {name!r}: expected {'accept' if want_ok else 'reject'}")
            gfailed += 1
    print(f"Verified {len(GRAMMAR_CASES)} grammar cases: {len(GRAMMAR_CASES) - gfailed} passed, {gfailed} failed.")
    return 1 if failed or gfailed else 0


if __name__ == "__main__":
    sys.exit(main())
