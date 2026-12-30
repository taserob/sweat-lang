"""Check compile-time reflection, specialization and callers of the layout API."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SWEAT = Path(os.environ.get("SWEAT_BIN", ROOT / "build/sweat-stage2")).resolve()
PROGRAM = """module reflection
@forbid(unsafe)
@repr(C)
struct Packet { tag: U8, length: U32, flags: U16 }
@repr(packed)
struct Packed[T] { tag: U8, value: T }
struct Empty {}
type Length = @field_type(Packet, "length")
comptime fn Wider(A: type, B: type) -> type {
  if @size_of(A) >= @size_of(B) { A } else { B }
}
comptime fn Payload(T: type) -> type {
  if T == Bool { U8 } else if T == Packet { @field_type(T, "length") } else { T }
}
comptime fn Pair(A: type, B: type) -> type {
  if A != B { (A, B) } else { [A; 2] }
}
comptime fn Queue(T: type) -> type { List[Payload[T]] }
type Wide = Wider[Payload[Packet], U64]
fn storage[T](v: T) -> Payload[T] {
  comptime if @type_name(T) == "Bool" { if v { 1u8 } else { 0u8 } } else { v }
}
struct Point { x: Int, y: Int }
const CHECKSUM: Int = comptime {
  let pt = Point(x: 1, y: 2)
  var sum = 0
  comptime for key in @field_names(Point) {
    sum += @field(pt, key)
    sum += @field_offset(Point, key)
  }
  sum
}
const OFFSET: Int = @field_offset(Packet, "length")
const WIDTH: Int = comptime if OFFSET == 4 { 12 } else { absent() }
const PACKED: Int = comptime { @field_offset(Packed[U32], "value") }
fn never_run() -> U32 { panic("evaluated type operand") }
fn choose[T](x: T) -> Int {
  comptime if @type_name(T) == "Int" {
    x + 1
  } else if @size_of(T) == 1 {
    12
  } else {
    @compile_error("unsupported specialization")
  }
}
fn second[T](x: T, y: @type_of(x)) -> @type_of(x) { y }
fn read(ref p: Packet) -> @field_type(Packet, "length") { p.length }
fn names[T](ref record: T) -> String {
  var text = ""
  comptime for key in @field_names(T) {
    let value: @field_type(T, key) = @field(record, key)
    comptime if @field_offset(T, key) == 4 {
      assert value == 9u32
    }
    text = text + key
  }
  text
}
@attr("endpoint")
struct Api {
  name: String
  @attr("GET")
  fn get(ref self, id: Int, key: String) -> Int { id }
  fn size(ref self) -> Int { 2 }
}
enum Color { red
 green
 blue }
struct User { x: Int, name: String }
fn inc(inout count: Int) -> Int {
  count += 1
  count
}
resource struct Token { n: Int }
fn consume(value: Token) -> Int { value.n }
fn shadowing() {
  let x = 17u32
  let keep = Token(n: 23)
  let n: @type_of(consume(keep)) = 23
  assert consume(keep) == n
  if x == 17u32 {
    let x = 5u16
    let a = x + 1u16
    let b = a + 1u16
    let c = b + 1u16
    let d = c + 1u16
    let e = d + 1u16
    let f: @type_of(comptime { let x = 8u8; x }) = 9u8
    let y: @type_of(x) = e
    assert f == 9u8 && y == 10u16 && x == 5u16
  }
  let z: @type_of(x) = 18u32
  assert x + 1u32 == z
}
fn main() io {
  shadowing()
  let wide: Wide = 9u64
  let small: Wider[U16, U8] = 8u16
  let data: Pair[Length, U32] = [1u32, 2u32]
  let mixed: Pair[I32, U32] = (-1i32, 3u32)
  let (a, b) = mixed
  assert a == -1 && b == 3
  let v1: Payload[@type_of(never_run())] = 4u32
  var q: Queue[Packet] = List.empty()
  q.push(v1)
  assert wide == 9 && small == 8 && data[1usize] == 2 && q[0usize] == 4
  assert storage(true) == 1u8 && storage(4u32) == 4u32
  assert @size_of(Payload[Bool]) == 1
  assert @variants(Color).join(":") == "red:green:blue"
  assert @attributes(Api).join(":") == "endpoint"
  var found = ""
  comptime for method in @methods(Api) {
    found = found + method
    comptime for param in @params(Api, method) { found = found + param }
    comptime for tag in @attributes(Api, method) { found = found + tag }
  }
  assert found == "getidkeyGETsize"
  let small: U32 = @dump(1)
  assert small == 1
  var n = 0
  let u = User(x: 1, name: "original")
  let v = User(..u, x: @dump(inc(inout n)) + 3)
  assert n == 1
  assert v.x == 4
  assert v.name == "original"
  assert u.x == 1
  let s = @dump(v.name)
  assert s == "original"
  let x: Length = 3
  let y: @type_of(x + 1u32) = 9
  let z: @type_of(never_run()) = y
  let items: List[@type_of(z)] = List.empty()
  assert items.len() == 0
  let packet = Packet(tag: 1, length: z, flags: 0)
  assert read(packet) == 9
  assert @field(packet, "length") == 9
  assert WIDTH == @size_of(Packet)
  assert PACKED == 1
  assert CHECKSUM == 11
  let byte_count = comptime @size_of(@type_of(packet))
  assert byte_count == WIDTH
  assert second(1u32, 2u32) == 2
  assert second(true, false) == false
  assert choose(1u8) == 12
  assert choose(2) == 3
  comptime if @size_of(@type_of(y)) != 4 { @compile_error("bad layout") }
  comptime if false { missing_function() }
  assert names(packet) == "taglengthflags"
  assert names(Empty()) == ""
}
"""


class StaticReflection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "reflection.swt"
        self.src.write_text(PROGRAM)

    def invoke(self, *args, reject=False):
        result = subprocess.run([SWEAT, *args], cwd=ROOT, text=True, capture_output=True, timeout=40)
        self.assertEqual(result.returncode != 0, reject, result.stdout + result.stderr)
        if reject:
            self.assertGreater(result.returncode, 0, "compiler crashed")
            return [json.loads(line) for line in (result.stdout + result.stderr).splitlines()]
        return result.stdout

    def test_build(self):
        for target in ("x86_64-linux", "aarch64-linux", "wasm32"):
            with self.subTest(target=target):
                out = self.root / target
                self.invoke("build", self.src, "--target", target, "--release", "--strip", "-o", out)
                self.assertNotIn(b"evaluated type operand", out.read_bytes())
                if target == "x86_64-linux":
                    cmd = [out]
                elif target == "aarch64-linux":
                    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
                    if not qemu:
                        self.skipTest("ARM64 built, QEMU unavailable")
                    cmd = [qemu, out]
                else:
                    if not shutil.which("node"):
                        self.skipTest("Wasm built, Node unavailable")
                    cmd = ["node", "--no-warnings", "-e", """
                        const wasi = new (require('node:wasi').WASI)({version:'preview1'});
                        const imports = {wasi_snapshot_preview1: wasi.wasiImport};
                        WebAssembly.instantiate(require('node:fs').readFileSync(process.argv[1]), imports)
                          .then(r => wasi.start(r.instance));
                    """, out]
                result = subprocess.run(cmd, check=True, timeout=10, capture_output=True, text=True)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr.count("inc(inout n) = 1"), 1)
                self.assertRegex(result.stderr, r"\.swt:\d+:\d+\] v.name = original")

    def test_inspect(self):
        mod = json.loads(self.invoke("inspect", self.src, "--json"))["modules"][0]
        aliases = {alias["name"]: alias for alias in mod["type_aliases"]}
        self.assertEqual(aliases["Wider"]["type_params"], ["A", "B"])
        self.assertEqual(aliases["Wider"]["target"], "if @size_of(A) >= @size_of(B) { A } else { B }")
        packet, generic, empty = mod["structs"][:3]
        self.assertEqual((packet["size"], packet["alignment"], packet["trailing_padding"]), (12, 4, 2))
        self.assertEqual([(f["offset"], f["size"], f["padding_before"]) for f in packet["fields"]],
                         [(0, 1, 0), (4, 4, 3), (8, 2, 0)])
        self.assertNotIn("size", generic)
        self.assertEqual(empty["fields"], [])
        read = next(fn for fn in mod["functions"] if fn["name"] == "read")
        self.assertEqual(read["return_type"], '@field_type(Packet, "length")')

    def test_diagnostics(self):
        cases = [
            ('comptime if true { @compile_error("bad packet") }', "E1302", "bad packet"),
            ('let _ = comptime { @compile_error("stop") }', "E1302", "stop"),
            ('let _ = @field_offset(P, "missing")', "E0401", "unknown field"),
            ('let _ = @field_offset(Int, "x")', "E0601", "struct"),
            ('let _ = @field_offset(P, x)', "E1302", "quoted"),
            ('let _ = @field(P(x: 1), x)', "E1302", "quoted"),
            ('let v: @field_type(P, "y") = 1', "E0401", "unknown field"),
            ('comptime if 1 { missing() }', "E1302", "Bool"),
            ('let LIVE = false\n  comptime if LIVE { missing() }', "E1302", "runtime local"),
            ('comptime if LIVE { missing() }', "E0401", "unresolved"),
            ('comptime for k in @field_names(P) { let k = 3 }', "E1302", "rebind"),
            ('comptime for k in @field_names(Int) {}', "E0601", "struct"),
            ('comptime for k in 0..3 {}', "E1302", "field_names"),
            ('let _ = comptime { if true { 1 } else { false } }', "E0601", "type"),
            ('let y: @type_of(absent) = 0', "E0401", "unresolved"),
            ('let _ = @variants(P)', "E0601", "enum"),
            ('let _ = @params(P, "missing")', "E0401", "method"),
            ('let _ = P(..P(x: 1), x: 2, x: 3)', "E0601", "duplicate"),
            ('let _ = P(..P(x: 1), 2)', "E0601", "named"),
            ('@compile_error(1)', "E0200", "literal"),
        ]
        for body, code, message in cases:
            with self.subTest(body=body):
                self.src.write_text("module reflection\nstruct P { x: Int }\nconst LIVE: Bool = true\n"
                                    "fn main() {\n  " + body + "\n}\n")
                diags = self.invoke("check", self.src, "--json", reject=True)
                self.assertTrue(any(d["code"] == code and message in d["message"] for d in diags), diags)

    def test_type_function_diagnostics(self):
        cases = [
            ('if T { U32 } else { T }', 'E1302', 'constant Bool'),
            ('if T == 1 { U32 } else { T }', 'E1302', 'another type'),
            ('if T == U8 { T }', 'E0200', 'both branches'),
            ('if true { T } else { Missing }', 'E0401', 'unresolved type'),
            ('if false { Choose[T] } else { T }', 'E0601', 'itself'),
            ('if LIVE { U32 } else { T }', 'E1302', 'unresolved'),
        ]
        for result, code, text in cases:
            with self.subTest(result=result):
                self.src.write_text("module reflection\ncomptime fn Choose(T: type) -> type { " + result +
                                    " }\ntype Selected = Choose[U8]\nfn main() {}\n")
                errors = self.invoke("check", self.src, "--json", reject=True)
                self.assertTrue(any(e["code"] == code and text in e["message"] for e in errors), errors)
        for bad in ('Choose[Bool, Int]', 'Choose', 'Choose[Unknown]'):
            self.src.write_text("module reflection\ncomptime fn Choose(T: type) -> type { T }\n"
                                f"type Selected = {bad}\nfn main() {{}}\n")
            self.invoke("check", self.src, "--json", reject=True)

    def test_type_function_imports(self):
        (self.root / "sweat.json").write_text('{"name":"pick","src":"src","version":"0.0.0"}')
        src = self.root / "src"
        src.mkdir()
        (src / "choices.swt").write_text("module pick.choices\ntype Octet = U8\n"
            "pub comptime fn Key(T: type) -> type { if T == Octet { U16 } else { T } }\n")
        (src / "main.swt").write_text("module pick.main\nuse pick.choices (Key)\ntype Octet = U32\n"
            "fn main() { let a: Key[U8] = 1u16; let b: Key[Octet] = 2u32; assert a == 1 && b == 2 }\n")
        self.invoke("run", self.root, "--human")

    def test_early_type_dependencies(self):
        # The first query runs before method registration. Each function
        # referenced only by a type query would panic if its body ran.
        self.src.write_text("""module reflection
type Needed = [U8; WIDTH]
const WIDTH: Int = comptime inspect_types()
fn inspect_types() -> Int {
  let x = 2u16
  let y: @type_of(same(1u8, 2)) = 128 << 1
  assert y == 0
  assert @size_of(@type_of(head(make(x)))) == 1
  assert @size_of(@type_of(make(2u32).read())) == 2
  assert @size_of(@type_of(make(2u16).value)) == 1
  assert @size_of(@type_of(pair(1u8, x).1)) == 1
  assert @size_of(@type_of(pair(x, 1u8).1)) == 2
  assert @size_of(@type_of(pack((1u8, x)).1.value)) == 2
  assert @size_of(@type_of(callback(byte_io))) == 1
  assert @size_of(@type_of(callback.[U8, io](byte_io))) == 1
  assert @size_of(@type_of(byte_io)) == @size_of(fn(Int) io -> U8)
  let first = @len_of(@type_of(row(1u8)))
  let second = @len_of(@type_of(row(x)))
  let third = @len_of(@type_of(flags([1u8; 4])))
  assert first == 1 && second == 2 && third == 5
  assert @methods(Cell[On]).join(":") == "read:marked"
  assert @methods(Cell[Off]).join(":") == "read"
  assert @methods(Cell[Cell[Off]]).join(":") == "read"
  assert @methods(Cell[Cell[On]]).join(":") == "read:marked"
  assert @methods(Link[U16, io]).join(":") == "get:write"
  assert @methods(Link[U8, Notice]).join(":") == "get:extra"
  assert @methods(Link[U16, Notice]).join(":") == "get"
  assert @methods(Two[U8, U8]).join(":") == "equal"
  assert @methods(Two[U32, U8]).join(":") == "flip"
  assert @params(Two[U32, U8], "flip").join(":") == "v"
  assert @attributes(Cell[On], "marked").join(":") == "visible"
  first + second + third
}
trait Tagged {}
struct On {}
struct Off {}
struct Cell[T] { value: T }
impl[T] Cell[T] { fn read(ref self) -> T { self.value } }
impl[T: Tagged] Cell[T] { @attr("visible") fn marked(ref self) -> Bool { true } }
impl[T] Tagged for Cell[T] where T: Tagged {}
impl Tagged for On {}
struct Two[A, B] { a: A, b: B }
type Reversed[A, B] = Two[B, A]
impl[T] Two[T, T] { fn equal(ref self) -> T { self.a } }
impl[T] Reversed[T, U32] { fn flip(ref self, v: T) -> T { v } }
effect Notice { fn notify(i: Int) -> Int }
struct Link[T, effect E] { value: T, action: fn(Int) E -> Int }
impl[T, effect E] Link[T, E] { fn get(ref self) -> T { self.value } }
impl[effect E] Link[U8, E] { fn extra(ref self) -> Int { 2 } }
impl[T] Link[T, io] { fn write(ref self) -> T { self.value } }
comptime fn Select(T: type) -> type {
  if @size_of(T) < 3 { Cell[U8] } else { Cell[U16] }
}
fn make[T](x: T) -> Select[T] { panic("query operand") }
fn head[T](x: Cell[T]) -> T { panic("query operand") }
fn pair[A, B](x: A, y: B) -> (B, A) { panic("query operand") }
fn same(x: U8, y: @type_of(x)) -> @type_of(y) { panic("query operand") }
fn pack[...Ts](values: (...Ts)) -> (Cell[Ts]...) { panic("query operand") }
fn byte_io(x: Int) io -> U8 { panic("query operand") }
fn callback[T, effect E](f: fn(Int) E -> T) -> T { panic("query operand") }
fn row[T](x: T) -> [T; @size_of(@type_of(x))] { panic("query operand") }
fn flags[T](ref xs: T) -> [Bool; @len_of(@type_of(xs)) + 1] { panic("query operand") }
fn main() {
  let late = comptime inspect_types()
  assert WIDTH == 8 && @len_of(Needed) == WIDTH && late == WIDTH && inspect_types() == WIDTH
}
""")
        for mode in ("--no-opt", "--release"):
            with self.subTest(mode=mode):
                self.invoke("run", self.src, "--no-cache", mode, "--human")

    def test_declaration_scope(self):
        (self.root / "sweat.json").write_text('{"name":"pick","src":"src","version":"0.0.0"}')
        src = self.root / "src"
        src.mkdir()
        (src / "model.swt").write_text("""module pick.model
type Item = U8
const N: Int = 2
pub struct Record[T] { pub field: T, hidden: Item }
impl[T] Record[T] {
  pub fn read(ref self, v: Item) -> @type_of(v) { v }
  fn hidden_method(ref self) -> Item { self.hidden }
}
pub fn record() -> Record[Item] { panic("executed receiver") }
pub fn make[T](x: T) -> [T; N + @size_of(@type_of(x))] { panic("executed argument") }
""")
        prefix = """module pick.main
use pick.model (Record, record, make)
type Item = U32
const N: Int = 8
type Needed = [U8; WIDTH]
"""
        main = src / "main.swt"
        main.write_text(prefix + """const WIDTH: Int = comptime {
  let v: @type_of(record().read(1)) = 128 << 1
  assert v == 0 && @size_of(@type_of(record().field)) == 1
  assert @methods(Record[Item]).join(":") == "read"
  @len_of(@type_of(make(1u16))) + @len_of(@type_of(make(1u8)))
}
fn main() { assert WIDTH == 7 && @len_of(Needed) == 7 && N == 8 }
""")
        self.invoke("run", self.root, "--no-cache", "--human")
        for expr in ('@params(Record[Item], "hidden_method")',
                     '@attributes(Record[Item], "hidden_method")',
                     '@field_offset(Record[Item], "hidden")'):
            with self.subTest(expr=expr):
                main.write_text(prefix + "const WIDTH: Int = comptime { let _ = " + expr + "; 1 }\nfn main() {}\n")
                errors = self.invoke("check", self.root, "--no-cache", "--json", reject=True)
                self.assertTrue(any(e["code"] == "E0401" and "private" in e["message"] for e in errors), errors)

    def test_imported_layout_scope(self):
        # An alias can be the first use that needs a nominal type's layout.
        # The importer deliberately gives Item and N different meanings.
        (self.root / "sweat.json").write_text('{"name":"pick","src":"src","version":"0.0.0"}')
        src = self.root / "src"
        src.mkdir()
        for module in ("early", "model"):
            model = src / (module + ".swt")
            model.write_text(f"""module pick.{module}
type Item = U8
const N: Int = 2
pub struct Packet {{ pub value: Item, pub bytes: [U8; N] }}
pub enum Choice {{ yes(Item)
  no }}
""")
            prefix = f"""module pick.main
use pick.{module} (Packet, Choice)
type Item = U64
const N: Int = 13
type Message = Packet
type Reply = Choice
"""
            for demand in ("", "type Row = [Message; 3]\ntype Both = (Reply, Row)\n"):
                with self.subTest(module=module, demand=demand):
                    (src / "main.swt").write_text(prefix + demand + """fn main() {
  assert @size_of(Message) == 3 && @field_offset(Message, "bytes") == 1
  assert @size_of(Reply) == 2
  let x: @field_type(Message, "value") = 128 << 1
  assert x == 0 && @len_of(@field_type(Message, "bytes")) == 2
}
""")
                    self.invoke("run", self.root, "--no-cache", "--human")
            model.write_text(f"module pick.{module}\npub struct Packet {{ pub value: Item }}\n")
            (src / "main.swt").write_text(f"""module pick.main
use pick.{module} (Packet)
type Item = U64
type Message = Packet
fn main() {{}}
""")
            errors = self.invoke("check", self.root, "--no-cache", "--json", reject=True)
            self.assertEqual([(e["code"], Path(e["primary"]["file"]).name)
                              for e in errors if e["severity"] == "error"], [("E0401", model.name)])
            model.unlink()

    def test_recursive_handle_layout(self):
        # Collect the declarations in both orders. The array is stored
        # behind the box, so its length can depend on the whole envelope.
        inner = "struct Payload { bytes: [U8; @size_of(Envelope)] }\n"
        outer = "struct Envelope { payload: Box[Payload], tag: U8 }\n"
        for decls in (inner + outer, outer + inner):
            with self.subTest(first=decls.splitlines()[0]):
                self.src.write_text("module reflection\n" + decls + """
fn main() {
  let p = Payload(bytes: [7u8; 16])
  let e = Envelope(payload: Box.new(p), tag: 4)
  assert @size_of(Envelope) == 16 && @size_of(Payload) == 16
  assert @field_offset(Envelope, "tag") == 8
  assert e.tag == 4 && e.payload.bytes[15] == 7
}
""")
                self.invoke("run", self.src, "--no-cache", "--human")

    def test_recursive_storage(self):
        self.src.write_text("""module reflection
@repr(packed)
struct Packet { first: U8, bytes: Box[[U8; @field_offset(Packet, "tail")]], tail: U32 }
@align(32)
struct Block { first: U8, bytes: Box[[U8; @size_of(Block)]], tail: U32 }
enum Tag { empty
  some(Box[[U8; @size_of(Tag)]], U8) }
struct Entry { run: fn([U8; @size_of(Entry)]) io -> U16, tag: U8 }
fn packet(x: @field_type(Packet, "bytes")) -> Box[[U8; 9]] { x }
fn block(x: @field_type(Block, "bytes")) -> Box[[U8; 32]] { x }
fn callback(x: @field_type(Entry, "run")) -> fn([U8; 24]) io -> U16 { x }
fn read(x: [U8; 24]) io -> U16 { if x[23] == 7 { 9 } else { 0 } }
fn main() io {
  assert @size_of(Packet) == 13 && @align_of(Packet) == 1
  assert @field_offset(Packet, "tail") == 9
  assert @size_of(Block) == 32 && @align_of(Block) == 32
  assert @field_offset(Block, "tail") == 16 && @size_of(Tag) == 24
  let entry = Entry(run: read, tag: 2)
  let f = callback(entry.run)
  assert @size_of(Entry) == 24 && f([7u8; 24]) == 9
}
""")
        for mode in ("--no-opt", "--release"):
            self.invoke("run", self.src, "--no-cache", mode, "--human")

    def test_recursive_alias_and_pack(self):
        self.src.write_text("""module reflection
struct Leaf[T] { bytes: [U8; @size_of(T)], prefix: [U8; @field_offset(T, "tail")] }
struct Parent[T] { items: List[Leaf[Parent[T]]], tail: T }
type First = Parent[U8]
type Second = Parent[(U64, U64)]
type Wrap[T] = Box[[T; @size_of(Wrap[T])]]
type Left = Box[[U8; @size_of(Right)]]
type Right = Left
struct Widths[...Ts] { widths: ([U8; @size_of(Ts)]...) }
struct Double[...Ts] { data: Widths[...Ts, ...Ts] }
struct Outer { rows: Double[U8, Box[[U8; @size_of(Outer)]], U64], tail: U32 }
fn exact(v: Wrap[U16]) -> Box[[U16; 8]] { v }
fn other(v: Right) -> Box[[U8; 8]] { v }
fn rows(v: @field_type(Outer, "rows")) -> Double[U8, Box[[U8; 40]], U64] { v }
fn main() {
  assert @size_of(First) == 32 && @size_of(Second) == 40
  assert @size_of(Leaf[First]) == 56 && @size_of(Leaf[Second]) == 64
  assert @len_of(@field_type(Leaf[Second], "bytes")) == 40
  assert @field_offset(Outer, "tail") == 36 && @size_of(Outer) == 40
  assert @size_of(@field_type(Outer, "rows")) == 34
}
""")
        self.invoke("run", self.src, "--no-cache", "--human")

    def test_callback_specialization_identity(self):
        # Same structural key, but different effects or failure types
        # require distinct specializations. Named effect order is immaterial.
        for left, right, same in (("Notice io", "io Notice", True), ("io", "", False),
                                  ("async", "io", False), ("unsafe", "", False),
                                  ("fails U8", "fails U32", False)):
            with self.subTest(left=left, right=right):
                self.src.write_text(f"""module reflection
effect Notice {{ fn emit() -> Int }}
struct Slot[T] {{ value: T }}
type Data = (Int, [U8; 32])
type A = Slot[fn(Data) {left} -> U8]
type B = Slot[fn((Int, [U8; 16 + 16])) {right} -> U8]
fn take(x: A) -> B {{ x }}
fn main() {{}}
""")
                errors = self.invoke("check", self.src, "--no-cache", "--json", reject=not same)
                if not same:
                    self.assertEqual([d["code"] for d in errors], ["E0601"])
                    self.assertIn("function return type mismatch", errors[0]["message"])

    def test_thread_handle_inference(self):
        for kind in ("SyncMutex", "SyncChannel"):
            for name, imp in (("Handle", f"use std.thread ({kind} as Handle)"),
                              ("thread." + kind, "use std.thread"), ("std.thread." + kind, "")):
                with self.subTest(name=name, kind=kind):
                    self.src.write_text(f"""module reflection
{imp}
fn make[V]() -> V {{ panic("operand") }}
fn item[V](v: {name}[V]) -> V {{ panic("operand") }}
fn ordinary(v: {name}[U16]) -> U16 {{ item(v) }}
struct M[T] {{ bytes: [U8; comptime {{
  @size_of(@type_of(item(make.[{name}[T]]()))) +
    @size_of(@type_of(make.[{name}[[T; @size_of(Outer)]]]()))
}}] }}
struct Outer {{ data: M[List[[U8; @size_of(Outer)]]] }}
fn main() {{ assert @size_of(Outer) == 32 }}
""")
                    self.invoke("run", self.src, "--no-cache", "--human")
            self.src.write_text(f"""module reflection
struct {kind}[T] {{ value: T }}
struct Outer {{ data: {kind}[List[[U8; @size_of(Outer)]]] }}
fn main() {{ assert @size_of(Outer) == 24 }}
""")
            self.invoke("run", self.src, "--no-cache", "--human")

    def test_deferred_resource_classification(self):
        for elem in ("Inner[T]", "(Inner[T], U8)", "Option[Inner[T]]", "[Inner[T]; 2]", "Result[U8, Inner[T]]"):
            with self.subTest(elem=elem):
                self.src.write_text(f"""module reflection
resource struct Token {{ n: Int }}
struct Inner[T] {{ token: Token, value: T }}
struct Outer[T] {{ values: List[{elem}] }}
fn take[T](x: T) {{}}
fn main() {{ let v = Outer[U8](values: List.empty()); take(v); take(v) }}
""")
                errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                self.assertEqual([e["code"] for e in errors if e["severity"] == "error"], ["E1044"])
        self.src.write_text("""module reflection
struct Inner[T] { value: T }
impl[T] Drop for Inner[T] { fn drop(inout self) {} }
struct Outer { value: Box[Inner[U8]] }
fn take(x: Outer) {}
fn main() { let x = Outer(value: Box.new(Inner[U8](value: 5))); take(x); take(x) }
""")
        self.invoke("run", self.src, "--no-cache", "--human")

    def test_recursive_signature_scope(self):
        (self.root / "sweat.json").write_text('{"name":"pick","src":"src","version":"0.0.0"}')
        src = self.root / "src"
        src.mkdir()
        (src / "model.swt").write_text("""module pick.model
type Item = U16
const N: Int = 3
pub struct Cell[V] { prefix: Item, pub value: V }
pub fn row[V](v: V) -> [U8; @size_of(@type_of(v)) + @size_of(Item) + N] { panic("operand") }
pub fn prefix[V](v: V) -> [U8; @field_offset(Cell[V], "value")] { panic("operand") }
""")
        main = src / "main.swt"
        source = """module pick.main
use pick.model (row, prefix, Cell)
type Item = U64
const N: Int = 1
fn make[T]() -> T { panic("operand") }
struct M[T] { bytes: [U8; comptime {
  @len_of(@type_of(row(make.[T]()))) + @size_of(@type_of(prefix(make.[T]())))
}] }
struct Group[X] { a: M[X], b: M[U8], c: M[List[X]] }
struct Outer { data: Group[Box[[U8; @size_of(Outer)]]] }
type Fields = @field_type(Outer, "data")
fn same(x: Fields) -> Group[Box[[U8; 66]]] { x }
fn main() {
  assert @size_of(Outer) == 66
  assert @size_of(@field_type(Fields, "a")) == 21
  assert @size_of(@field_type(Fields, "b")) == 8
  assert @size_of(@field_type(Fields, "c")) == 37
}
"""
        main.write_text(source)
        self.invoke("run", self.root, "--no-cache", "--human")
        main.write_text("""module pick.main
use pick.model (Cell)
struct M[T] { bytes: [U8; @field_offset(Cell[T], "prefix")] }
struct Outer { data: M[Box[[U8; @size_of(Outer)]]] }
fn main() {}
""")
        errors = self.invoke("check", self.root, "--no-cache", "--json", reject=True)
        self.assertEqual([(e["code"], Path(e["primary"]["file"]).name)
                          for e in errors if e["severity"] == "error"], [("E0401", "main.swt")])
        self.assertIn("private", errors[0]["message"])

    def test_recursive_formal_shadowing(self):
        # Until the length is known, T is an unresolved argument. The
        # module's type of the same name must never determine its size.
        self.src.write_text("""module reflection
type T = U8
fn make[V]() -> V { panic("operand") }
fn id[V](x: V) -> V { panic("operand") }
fn row[V](v: V) -> [V; @size_of(V)] { panic("operand") }
struct Payload[T] {
  a: [U8; comptime { @size_of(@type_of(id.[T](panic("unused")))) }]
  b: [U8; comptime { @size_of(@type_of(row(make.[T]()))) }]
  c: [U8; @size_of(Box[[U8; @size_of(Self)]])]
}
struct Outer { data: Payload[Box[[U8; @size_of(Outer)]]] }
type Fields = @field_type(Outer, "data")
fn exact(v: Fields) -> Payload[Box[[U8; 80]]] { v }
fn main() {
  assert @len_of(@field_type(Fields, "a")) == 8
  assert @len_of(@field_type(Fields, "b")) == 64
  assert @len_of(@field_type(Fields, "c")) == 8
  assert @size_of(Outer) == 80
}
""")
        self.invoke("run", self.src, "--no-cache", "--human")

    def test_independent_recursive_count(self):
        for typ, width in (("Marker", 1), ("Box", 8), ("Callback", 16)):
            with self.subTest(typ=typ):
                self.src.write_text(f"""module reflection
struct Marker[X] {{ one: U8 }}
type Callback[X] = fn(X) -> U8
struct M[T] {{ bytes: [U8; @size_of(T) + @size_of({typ}[[U8; @size_of(Outer)]])] }}
struct Outer {{ data: M[Box[[U8; @size_of(Outer)]]] }}
fn main() {{ assert @size_of(Outer) == {width + 8} }}
""")
                self.invoke("run", self.src, "--no-cache", "--human")

    def test_delayed_field_selectors(self):
        # Both interpreters bind k. Width must use the offset selected
        # in Pair, even when its own first iteration selects another field.
        for extent in ("32", "@size_of(Outer)"):
            with self.subTest(extent=extent):
                self.src.write_text("""module reflection
struct Other { b: U64, a: U8 }
struct Width[Z] { bytes: [U8; comptime {
  let x = 3u32
  var n = 0
  comptime for k in @field_names(Other) { n += @size_of(Z) + @size_of(@type_of(x)) }
  n
}] }
struct Pair[T] { a: U8, b: T }
fn make[T]() -> T { panic("operand") }
struct Fields[T] { bytes: [U8; comptime {
  var n = 0
  comptime for k in @field_names(Pair[T]) {
    n += @size_of(@type_of(make.[Width[[U8; @field_offset(Pair[T], k)]]]()))
  }
  n
}] }
struct Outer { data: Fields[Box[[U8; """ + extent + """]]] }
fn main() { assert @size_of(Outer) == 32 }
""")
                self.invoke("run", self.src, "--no-cache", "--human")

    def test_layout_expansion_limits(self):
        # Over two million leaves, but just 22 distinct specializations.
        rows = ["module reflection", "struct Outer { x: G21[Box[[U8; @size_of(Outer)]]] }",
                "struct G0[T] { value: T }"]
        rows.extend(f"struct G{i}[T] {{ x: G{i-1}[T], y: G{i-1}[T] }}" for i in range(1, 22))
        rows.append("fn main() { assert @size_of(Outer) == 16777216 }")
        self.src.write_text("\n".join(rows) + "\n")
        self.invoke("run", self.src, "--no-cache", "--human")
        for field, message in (("Box[Tree[%[T]]]", "type layout requires too many specializations"),
                               ("Tree[%[T]]", "nested type specialization is too deep")):
            with self.subTest(field=field):
                self.src.write_text(f"""module reflection
struct Tree[T] {{ a: {field.replace('%', 'List')}, b: {field.replace('%', 'Box')} }}
type Root = Tree[U8]
fn main() {{}}
""")
                errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                self.assertEqual([(e["code"], e["message"]) for e in errors], [("E0601", message)])

    def test_incomplete_layout_diagnostics(self):
        cases = (
            ('struct Outer { bytes: [U8; @size_of(Outer)] }', "E0601", "infinite size"),
            ('struct Outer { p: Box[[U8; @size_of(Outer)]], next: Option[Outer] }', "E0601", "infinite size"),
            ('struct Outer { p: Box[Bad[U8]] }\nstruct Bad[T] { next: Bad[T] }', "E0601", "infinite size"),
            ('struct Outer { p: Box[Bad[U8]] }\nstruct Bad[T] { x: Missing }', "E0401", "unresolved type"),
            ('trait Mark {}\nstruct Bad[T: Mark] { x: T }\nstruct Outer { p: Box[Bad[U8]] }', "E0610", "trait bound"),
            ('struct Outer { p: Box[[U8; @field_offset(Outer, "bad")]] }', "E0401", "unknown field"),
            ('type Alias = Box[Alias]', "E0601", "refers to itself"),
            ('type Alias = [U8; comptime @size_of(Alias)]', "E0601", "infinite size"),
            ('type Alias[T] = Box[Alias[T]]\ntype A = Alias[U8]', "E0601", "refers to itself"),
            ('type Alias = Box[[U8; @size_of(Box[(Missing, Alias)])]]', "E0401", "unresolved type"),
            ('type Alias = Box[[U8; @size_of(Box[[Alias; 1 / 0]])]]', "E1301", "division by zero"),
            ('struct Outer { p: Box[Big] }\nstruct Big { a: [[U8; 32768]; 65536] }', "E0601", "object size"),
            ('struct Outer { p: Box[Big] }\nstruct Big { a: [U8; @layout_hash(Big) % 3] }', "E0601", "infinite size"),
        )
        for body, code, message in cases:
            with self.subTest(body=body):
                self.src.write_text("module reflection\n" + body + "\nfn main() {}\n")
                errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                self.assertEqual([e["code"] for e in errors], [code], errors)
                self.assertIn(message, errors[0]["message"])

    def test_tuple_layout_hash(self):
        # The tuple stores U8 at 0 and U32 at 4. Its signature must not
        # read unrelated struct fields at the same tuple table position.
        # The plain struct also pins the existing non-tuple encoding.
        for extra in ("", "type Other = (Int, U8, U32)\nstruct More { a: Int, b: String }\n"):
            with self.subTest(extra=extra):
                self.src.write_text("""module reflection
struct Plain { a: U8, b: U32 }
struct Outer { data: (U8, U32) }
struct Nested { inner: Outer, value: (Int, Int) }
""" + extra + """const PAIR: U64 = @layout_hash((U8, U32))
fn main() {
  let h = comptime { @layout_hash((U8, U32)) }
  assert PAIR == 4126374692390595605u64
  assert h == PAIR && @layout_hash((U8, U32)) == PAIR
  assert @layout_hash((U32, U8)) != PAIR
  assert @layout_hash(Plain) == 9148730883827416544u64
  assert @layout_hash(Nested) == 8354593571915768140u64
}
""")
                self.invoke("run", self.src, "--no-cache", "--human")

    def test_layout_hash_work_limit(self):
        # Expanding this zero-byte layout is expensive even though its
        # declaration is shallow. Never publish a partial signature.
        tree = "module reflection\ntype A0 = Unit\n" + "".join(
            f"type A{i} = (" + ", ".join([f"A{i - 1}"] * 4) + ")\n" for i in range(1, 12))
        for expr in ("@layout_hash(A11)", "comptime { @layout_hash(A11) }"):
            with self.subTest(expr=expr):
                self.src.write_text(tree + "fn main() { let _ = " + expr + " }\n")
                errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                self.assertEqual([e["code"] for e in errors], ["E1302"])
                self.assertIn("exceeded step limit", errors[0]["message"])
        self.src.write_text(tree + 'export "C" fn read(ref item: A11) -> U8 { 1u8 }\n')
        for target in ("x86_64-linux", "aarch64-linux"):
            with self.subTest(target=target):
                out = self.root / (target + ".so")
                errors = self.invoke("build", self.src, "--target", target, "--dylib", "--no-cache",
                                     "--json", "-o", out, reject=True)
                self.assertEqual([(e["code"], e["message"]) for e in errors],
                                 [("E1302", "layout hash exceeded step limit")])
                self.assertFalse(out.exists())

    def test_nested_counts(self):
        # Both the caller and the declaration have counts. The caller's
        # two field selectors must survive a query inside the declaration.
        self.src.write_text("""module reflection
type Required = [U8; N]
const N: Int = comptime measure()
struct Pair { x: U8, y: U16 }
fn flags[T](xs: T) -> [Bool; @len_of(@type_of(xs)) + 1] { panic("operand") }
fn measure() -> Int {
  var n = 0
  comptime for a in @field_names(Pair) {
    let x: @field_type(Pair, a) = 1
    comptime for b in @field_names(Pair) {
      let y: @field_type(Pair, b) = 2
      n += @len_of(@type_of(flags([x; @size_of(@type_of(x)) + @size_of(@field_type(Pair, b))])))
      assert @len_of(@type_of(flags([y; @size_of(@type_of(y))]))) == @size_of(@field_type(Pair, b)) + 1
    }
  }
  n
}
fn main() {
  let late = comptime measure()
  assert N == 16 && @len_of(Required) == N && late == N && measure() == N
}
""")
        self.invoke("run", self.src, "--no-cache", "--release", "--human")

    def test_delayed_method_counts(self):
        # The method's result forces the forwarded argument while checking
        # the early alias. Only the caller knows the type of its local x.
        prefix = """module reflection
type Required = [U8; N]
struct Pick {}
impl Pick { fn count[T](v: T) -> [U8; @size_of(T)] { panic("method executed") } }
comptime fn P(T: type) -> type { if @size_of(T) == 1 { Pick } else { T } }
fn forward[T](v: T) -> T { panic("argument executed") }
"""
        for receiver in ("Pick", "P.[U8]", "P.[@type_of(x)]"):
            with self.subTest(receiver=receiver):
                self.src.write_text(prefix + """const N: Int = comptime {
  let x = 1u8
  let n = @size_of(@type_of(RECV.count(forward([x; @size_of(@type_of(x)) + 2]))))
  assert n == 3
  assert @len_of(@type_of(RECV.count(forward([x; @size_of(@type_of(forward(x))) + 1])))) == 2
  assert @size_of(@type_of(RECV.count(forward([x; @size_of(@type_of([x; @size_of(@type_of(x))]))])))) == 1
  assert @size_of(@type_of(RECV.count(forward([x; comptime { let x = 2u32; @size_of(@type_of(x)) }])))) == 4
  assert @size_of(@type_of(RECV.count(forward([x; N]))[0])) == 1
  n
}
fn main() { assert @len_of(Required) == 3 }
""".replace("RECV", receiver))
                self.invoke("run", self.src, "--no-cache", "--human")
        # Restoring a type query must not make a local value a valid length.
        self.src.write_text(prefix + """const N: Int = comptime {
  let x = 1u8
  let width = 2
  @size_of(@type_of(P.[@type_of(x)].count(forward([x; @size_of(@type_of(x)) + width]))))
}
fn main() {}
""")
        errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
        self.assertEqual([e["code"] for e in errors if e["severity"] == "error"], ["E1302"])
        self.assertIn("runtime", errors[0]["message"])

    def test_delayed_method_selectors(self):
        # The same argument and result nodes are reused with four distinct
        # combinations of the element type and the length's field selector.
        self.src.write_text("""module reflection
type Required = [U8; N]
struct Pair { a: U8, b: U16 }
struct Pick {}
impl Pick { fn count[T](x: T) -> [U8; @size_of(T)] { panic("operand") } }
comptime fn P(T: type) -> type { if @size_of(T) > 0 { Pick } else { T } }
fn forward[T](x: T) -> T { panic("operand") }
const N: Int = comptime {
  var total = 0
  comptime for a in @field_names(Pair) {
    let x: @field_type(Pair, a) = 1
    comptime for b in @field_names(Pair) {
      let bytes = @size_of(@type_of(P.[@type_of(x)].count(forward([x;
        @size_of(@type_of(x)) + @size_of(@field_type(Pair, b))]))))
      assert bytes == @size_of(@field_type(Pair, a)) * (@size_of(@field_type(Pair, a)) + @size_of(@field_type(Pair, b)))
      total += bytes
    }
  }
  total
}
fn main() { assert @len_of(Required) == 19 }
""")
        self.invoke("run", self.src, "--no-cache", "--release", "--human")

    def test_recursive_method_selection(self):
        # The receiver's predicate and result use the declaration's names.
        # The argument's length uses the caller's T and local x.
        (self.root / "sweat.json").write_text('{"name":"pick","src":"src","version":"0.0.0"}')
        src = self.root / "src"
        src.mkdir()
        (src / "model.swt").write_text("""module pick.model
type Item = U16
pub struct Small {}
pub struct Wide {}
impl Small { pub fn row[T](v: T) -> [U8; @len_of(T) + 1] { panic("small") } }
impl Wide { pub fn row[T](v: T) -> [U8; @len_of(T) + 7] { panic("wide") } }
pub comptime fn Select(Y: type) -> type {
  if @len_of([Y; @align_of(Y)]) == @size_of(Item) { Small } else { Wide }
}
""")
        (src / "main.swt").write_text("""module pick.main
use pick.model (Select as Choose, Small, Wide)
type Item = U64
type T = U8
fn make[V]() -> V { panic("operand") }
struct M[T] { row: [U8; comptime {
  let x = 1u16
  @size_of(@type_of(Choose.[@type_of(make.[T]())].row(make.[[T; @size_of(T) + @size_of(@type_of(x))]]())))
}] }
struct Group[X] { a: M[X], b: M[U16], c: M[[U16; 4]], d: M[[U8; 8]] }
struct Outer { data: Group[Box[[U8; @size_of(Outer)]]] }
type D = @field_type(Outer, "data")
fn exact(v: D) -> Group[Box[[U8; 50]]] { v }
fn main() {
  assert @size_of(Outer) == 50
  assert @size_of(@field_type(D, "a")) == 17
  assert @size_of(@field_type(D, "b")) == 5
  assert @size_of(@field_type(D, "c")) == 11
  assert @size_of(@field_type(D, "d")) == 17
}
""")
        self.invoke("run", self.root, "--no-cache", "--human")

    def test_recursive_identity_short_circuit(self):
        for condition, size in (("true || V == U8", 1), ("false && V == U8", 2),
                                ("@size_of(V) == 8 || V == U8", 1),
                                ("@align_of(V) < 8 && V != U8", 2),
                                ("false || V == U8", None), ("true && V != U8", None)):
            for field in ("Pick[T]", "[U8; comptime { @size_of(@type_of(make.[Pick[T]]())) }]"):
                with self.subTest(condition=condition, field=field):
                    check = f"assert @size_of(Outer) == {size}" if size else ""
                    self.src.write_text(f"""module reflection
type V = U8
fn make[X]() -> X {{ panic("operand") }}
comptime fn Pick(V: type) -> type {{ if {condition} {{ U8 }} else {{ U16 }} }}
struct M[T] {{ value: {field} }}
struct Outer {{ data: M[Box[[U8; @size_of(Outer)]]] }}
fn main() {{ {check} }}
""")
                    if size:
                        self.invoke("run", self.src, "--no-cache", "--human")
                    else:
                        errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                        self.assertEqual([(e["code"], e["message"]) for e in errors],
                                         [("E0601", "recursive type has infinite size")])

    def test_inferred_identity_bindings(self):
        # All three arguments have the same size and alignment. Replaying
        # just those numbers would reuse the first predicate's answer.
        for order in ("a: M[U8, X], b: M[Bool, X], c: M[I8, X]",
                      "c: M[I8, X], b: M[Bool, X], a: M[U8, X]"):
            with self.subTest(order=order):
                self.src.write_text("""module reflection
type T = U16
fn make[X]() -> X { panic("operand") }
comptime fn Pick(V: type) -> type { if V == U8 { U8 } else { [U8; 2] } }
struct Wrapper[Z] { value: Pick[Z] }
struct M[T, Y] { bytes: [U8; comptime {
  @size_of(@type_of(make.[Wrapper[@element_type([T; 1])]]()))
}] }
struct Group[X] { """ + order + """ }
struct Outer { data: Group[Box[[U8; @size_of(Outer)]]] }
type D = @field_type(Outer, "data")
fn exact(v: D) -> Group[Box[[U8; 5]]] { v }
fn main() {
  assert @size_of(Outer) == 5
  assert @size_of(@field_type(D, "a")) == 1
  assert @size_of(@field_type(D, "b")) == 2
  assert @size_of(@field_type(D, "c")) == 2
}
""")
                self.invoke("run", self.src, "--no-cache", "--human")

    def test_deferred_argument_validation(self):
        # Alignment does not depend on the count. Validation still needs
        # each specialization's own count, including a later invalid one.
        src = """module reflection
type T = U16
struct A {}
impl A { fn width[V](v: V) -> [U8; @align_of(V)] { panic("method") } }
comptime fn P(U: type) -> type { if @size_of(U) > 0 { A } else { U } }
fn make[X]() -> X { panic("argument") }
struct M[T] { data: [U8; comptime {
  let x = 1u16
  @size_of(@type_of(P.[T].width(make.[[T; @size_of(@type_of(x)) + 12 + 1 / (@size_of(T) - 2)]]())))
}] }
struct Group[X] { a: M[X], b: M[U8], c: M[U32] }
struct Outer { data: Group[Box[[U8; @size_of(Outer)]]] }
fn main() { assert @size_of(Outer) == 13 }
"""
        self.src.write_text(src)
        self.invoke("run", self.src, "--no-cache", "--human")
        self.src.write_text(src.replace("c: M[U32]", "c: M[U16]"))
        errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
        self.assertEqual([e["message"] for e in errors if e["severity"] == "error"],
                         ["comptime division by zero"])

    def test_pack_layout_failure_location(self):
        # A pack can demand the same count through multiple substitutions.
        # Keep the original cause and never report an overflow at its uses.
        for field in ("Pick[Ts]", "[U8; @size_of(Pick[Ts])]",
                      "[U8; comptime { @size_of(@type_of(make.[Pick[Ts]]())) }]"):
            source = """module reflection
fn make[T]() -> T { panic("operand") }
comptime fn Pick(V: type) -> type { if CONDITION { U8 } else { [U8; COUNT] } }
struct G[...Ts] { data: (FIELD...) }
struct Group[X] { values: G[U8, Bool, I8, X] }
struct Outer { data: Group[Box[[U8; @size_of(Outer)]]] }
type D = @field_type(Outer, "data")
fn exact(v: D) -> Group[Box[[U8; 4]]] { v }
fn main() { assert @size_of(Outer) == 4 }
""".replace("FIELD", field)
            with self.subTest(field=field, selected=False):
                self.src.write_text(source.replace("CONDITION", "@size_of(V) > 0").replace("COUNT", "1 / 0"))
                self.invoke("run", self.src, "--no-cache", "--human")
            for count, message in (("1 / 0", "comptime division by zero"),
                                   ("16777217", "invalid fixed array length"),
                                   ("true", "fixed array length must be an integer"),
                                   ("@len_of(U8)", "`@len_of` requires a fixed-size array type")):
                with self.subTest(field=field, count=count):
                    self.src.write_text(source.replace("CONDITION", "false").replace("COUNT", count))
                    errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                    self.assertEqual([(e["code"], e["message"], e["primary"]["start"]["line"]) for e in errors],
                                     [("E1301", message, 3)])

    def test_projection_depth_boundaries(self):
        # A chain can be within the nominal limit and still exhaust the
        # combined budget when every link adds two element projections.
        for kind, maximum, code in (("direct", 127, "E0601"), ("alias", 127, "E1301"),
                                    ("nested", 101, "E1301")):
            for depth in (maximum, maximum + 1):
                with self.subTest(kind=kind, depth=depth):
                    lines = ["module reflection", "use std.rt (to_int)"]
                    if kind == "alias":
                        lines.append("type Same[T] = T")
                    for i in range(depth):
                        field = f'@element_type([@field_type(Z{i+1}[T], "x"); 1])'
                        if kind == "alias":
                            field = f"Same[{field}]"
                        elif kind == "nested":
                            field = f'@element_type(@element_type([[@field_type(Z{i+1}[T], "x"); 1]; 1]))'
                        lines.append(f"struct Z{i}[T] {{ x: {field} }}")
                    lines.extend([f"struct Z{depth}[T] {{ x: T }}",
                                  'fn make() -> Z0[U8] { panic("unused") }',
                                  'const N: Int = comptime { let n = loop { if false { break make().x } break 128 << 1 }; to_int(n) }',
                                  "type Required = [U8; N]", "fn main() { assert @len_of(Required) == 0 }"])
                    self.src.write_text("\n".join(lines) + "\n")
                    if depth <= maximum:
                        self.invoke("run", self.src, "--no-cache", "--human")
                    else:
                        errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                        self.assertEqual({e["code"] for e in errors if e["severity"] == "error"}, {code})

    def test_projection_dependencies(self):
        # The element, method, callback and tuple queries are independent
        # of N. Requesting the array's actual length must detect the cycle.
        prefix = """module reflection
type Required = [U8; N]
struct Cell[T] { x: T }
struct Pick {}
impl Pick {
  fn keep[T](x: T) -> T { panic("operand") }
  fn pack[...Ts](v: (...Ts)) -> (...Ts) { panic("operand") }
  fn invoke[T, effect E](f: fn(Int) E -> T) -> T { panic("operand") }
}
effect Ask[T] { fn ask() -> T }
comptime fn P(T: type) -> type { if @size_of(T) == 1 { Pick } else { Cell[T] } }
comptime fn C(T: type) -> type { if @size_of(T) == 1 { Cell[U8] } else { Cell[U16] } }
fn produce[T](x: T) -> C[T] { panic("operand") }
fn head[A, B](arg: (Cell[A], B)) -> A { panic("operand") }
fn tail[A, B](arg: Cell[A], v: B) -> B { panic("operand") }
fn reader[T](x: T) -> fn(Int) Ask[[T; @size_of(T)]] -> T { panic("operand") }
fn callback[T](x: T) -> fn(T) -> U8 { panic("operand") }
"""
        self.src.write_text(prefix + """const N: Int = comptime {
  let x = 1u8
  assert @size_of(@type_of(P.[@type_of(x)].keep([x; N])[0])) == 1
  assert @size_of(@type_of(P.[U8].pack.[[U8; N], U8](([x; N], x)).1)) == 1
  assert @size_of(@type_of(head((produce(x), [x; N])))) == 1
  assert @size_of(@type_of(tail(produce(x), [x; N])[0])) == 1
  assert @size_of(@type_of((if true { P.[U8].keep([x; N]) } else { [x; N] })[0])) == 1
  assert @size_of(@type_of(P.[U8].keep(reader([x; N])))) == @size_of(fn(Int) -> U8)
  assert @size_of(@type_of(P.[U8].invoke(reader(2u16)))) == 2
  assert @size_of(@type_of(P.[U8].invoke.[U8, Ask[[U8; 1]]](reader(x)))) == 1
  assert @type_name(@type_of((if true { callback([x; N]) } else { P.[U8].keep(callback([x; N])) })([x; N]))) == "U8"
  assert @type_name(@type_of((if false { P.[U8].keep(callback([x; N])) } else { callback([x; N]) })([x; N]))) == "U8"
  3
}
fn main() { assert @len_of(Required) == 3 }
""")
        self.invoke("run", self.src, "--no-cache", "--human")
        for expr in ("P.[U8].keep([1u8; N])", "tail(produce(1u8), [1u8; N])"):
            with self.subTest(expr=expr):
                self.src.write_text(prefix + "const N: Int = comptime @len_of(@type_of(" + expr + "))\nfn main() {}\n")
                errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                self.assertEqual([e["code"] for e in errors], ["E0404"], errors)

    def test_equal_width_joins(self):
        # Both directions are lossless. Use the first type accepting all
        # operands, even if a call hides it until layout resolution.
        self.src.write_text("""module reflection
type Required = [U8; N]
comptime fn Same(T: type) -> type { if @size_of(T) > 0 { T } else { U8 } }
fn same[T](x: T) -> Same[T] { panic("operand") }
const N: Int = comptime {
  assert @type_name(@type_of([1usize, 2u64, 3u32][0])) == "USize"
  assert @type_name(@type_of([1u64, 2usize, 3u32][0])) == "U64"
  assert @type_name(@type_of(if false { same(1isize) } else { same(2i64) })) == "ISize"
  assert @type_name(@type_of(match 0 { 0 { same(1i64) } _ { same(2isize) } })) == "Int"
  assert @type_name(@type_of([same(1i8), same(2u8), same(3i16)][0])) == "I16"
  7
}
fn main() { assert @len_of(Required) == 7 }
""")
        self.invoke("run", self.src, "--no-cache", "--human")

    def test_implicit_payloads(self):
        # Reflect an unselected constructor, its generic argument, and a
        # real Never payload. No call or initializer inside @type_of runs.
        self.src.write_text("""module reflection
type Required = [U8; N]
comptime fn Same(T: type) -> type { if @size_of(T) > 0 { T } else { U8 } }
fn same[T](x: T) -> Same[T] { panic("operand") }
fn absent() -> Option[Never] { panic("operand") }
fn success() -> Result[U8, Never] { panic("operand") }
const N: Int = comptime {
  let bound = Result.ok(1u8)
  assert @type_name(@type_of(bound)) == "Result[U8, Unit]"
  assert @type_name(@type_of(Option.none)) == "Option[Unit]"
  assert @type_name(@type_of(Result.err(()))) == "Result[Unit, Unit]"
  assert @type_name(@type_of(same(Result.ok(1u8)))) == "Result[U8, Unit]"
  assert @type_name(@type_of([Option.some(Result.err(false)); 2])) == "[Option[Result[Unit, Bool]]; 2]"
  assert @type_name(@type_of(if true { Result.ok(1u8) } else { same(bound) })) == "Result[U8, Unit]"
  assert @type_name(@type_of(if true { Result.ok(1u8) } else { success() })) == "Result[U8, Never]"
  assert @type_name(@type_of(if false { absent() } else { Option.none })) == "Option[Never]"
  5
}
fn main() { assert @len_of(Required) == 5 }
""")
        self.invoke("run", self.src, "--no-cache", "--human")

    def test_delayed_argument_kinds(self):
        prefix = """module reflection
effect Notice { fn notify() -> Int }
effect Ask[T] { fn ask() -> T }
struct Pick {}
impl Pick {
  fn pack[...Ts](v: (...Ts)) -> (...Ts) { panic("operand") }
  fn empty[...Ts]() -> (...Ts) { panic("operand") }
  fn choose[T](x: T) -> T { panic("operand") }
  fn action[T, effect E](x: T) -> T { panic("operand") }
}
comptime fn P(T: type) -> type { if @size_of(T) == 1 { Pick } else { T } }
"""
        for recv in ("P.[U8]", "P.[@type_of(x)]"):
            for call in ("pack.[U8, Notice]((1, 2))", "pack.[U8, io]((1, 2))",
                         "pack.[Ask[U8], U8]((1, 2))", "empty.[U8, Notice]()",
                         "choose.[Notice](1)", "action.[U8, U16](1)"):
                for demand in ("", "type Required = [U8; N]\n"):
                    with self.subTest(recv=recv, call=call, demand=demand):
                        self.src.write_text(prefix + demand + "const N: Int = comptime { let x = 1u8; "
                                            f"@size_of(@type_of({recv}.{call}))" + " }\nfn main() {}\n")
                        errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                        self.assertEqual([e["code"] for e in errors], ["E0601"], errors)
                        self.assertIn("effect", errors[0]["message"])

    def test_flat_deferred_joins(self):
        # Width and storage joins both have long left prefixes. A flat
        # collection must not exhaust the limit on nested type layouts.
        elements = ",\n    ".join(["(if true { x } else { byte(x) })"] * 256)
        self.src.write_text("""module reflection
type Required = [U8; N]
comptime fn Width(T: type) -> type { if @size_of(T) == 1 { U8 } else { U16 } }
fn byte[T](x: T) -> Width[T] { panic("unselected") }
const N: Int = comptime {
  let x = 1u8
  let items = [
    """ + elements + """, 128 << 1, 3u16, 128 << 1, 4u32]
  assert items[256] == 0 && items[258] == 256
  assert @size_of(@type_of(items[0])) == 4
  @len_of(@type_of(items))
}
fn main() { assert @len_of(Required) == 260 }
""")
        self.invoke("run", self.src, "--no-cache", "--human")

    def test_repeated_field_projection(self):
        # Revisiting the same declaration with a new receiver can lead
        # to a concrete type. A receiver that grows on every visit must
        # stop at the dependency limit, even before layouts are checked.
        def program(receiver, projected):
            return """module reflection
use std.rt (to_int)
struct Leaf { x: U8 }
struct Wrapped[T] { value: T }
struct Cell[T] { x: @field_type(""" + projected + """, "x") }
fn make[T]() -> T { panic("unselected") }
const N: Int = comptime {
  let v = loop { if false { break make.[""" + receiver + """]().x } break 128 << 1 }
  to_int(v)
}
const M: Int = comptime { 2 }
type Required = [U8; N]
fn main() { assert N == 0 }
"""
        self.src.write_text(program("Cell[" * 12 + "Leaf" + "]" * 12, "T"))
        self.invoke("run", self.src, "--no-cache", "--human")
        for target in ("Cell[Wrapped[T]]", "Cell[[U8; M]]"):
            with self.subTest(target=target):
                self.src.write_text(program("Cell[U8]", target))
                errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                self.assertEqual([e["code"] for e in errors if e["severity"] == "error"], ["E1302"])
                self.assertIn("nested type layout is too deep", errors[0]["message"])

    def test_field_layout_diagnostics(self):
        for projected, reason in (("Cell[Wrap[T]]", "nested type specialization is too deep"),
                                  ("Cell[T]", "recursive type has infinite size"),
                                  ("Cell[(T, T)]", "type layout exceeds the supported object size")):
            with self.subTest(projected=projected):
                self.src.write_text("""module reflection
struct Wrap[T] { value: T }
struct Cell[T] { x: @field_type(""" + projected + """, "x") }
fn make() -> Cell[U8] { panic("unselected") }
fn main() {}
""")
                errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                self.assertEqual([(e["code"], e["message"]) for e in errors if e["severity"] == "error"],
                                 [("E0601", reason)])

    def test_aggregate_layout_boundaries(self):
        # No value of this type is allocated. The last byte fits in a
        # signed displacement; one extra byte or tail padding does not.
        self.src.write_text("""module reflection
type Half = [[U8; 32768]; 32768]
type Less = [[U8; 32767]; 32768]
struct Fits { data: (Half, Less, [U8; 32767]) }
struct Pack[...Ts] { items: (...Ts) }
struct Parent { child: Box[Child], x: Int }
struct Child { parent: Option[Parent], y: U8 }
fn main() {
  assert @size_of(Fits) == 2147483647
  assert @size_of(Pack[Fits, Unit]) == 2147483647
  assert @size_of([Fits; 0]) == 0
  assert @size_of(Result[Half, Half]) == 1073741825
  assert @size_of(Child) == @size_of(Parent) + 16
}
""")
        self.invoke("run", self.src, "--no-cache", "--human")
        for source, lines in (
            ("struct TooBig { x: [Half; 2] }", [4]),
            ("struct TooBig { x: (Half, Half) }", [4]),
            ("struct TooBig { x: (U64, Half, Less, [U8; 32759]) }", [4]),
            ("struct TooBig { x: [Half; 2]\n  y: (Half, Half) }", [4, 5]),
            ("fn f(ref x: Half) { let _ = [x; 2] }", [4]),
            ("fn f(ref x: Half) { let _ = [x, x] }", [4]),
            ("fn f(ref x: Half) { let _ = (x, x) }", [4]),
            ("type Full = (Half, Less, [U8; 32767])\ntype A = [Option[Full]; 1]", [5]),
            ("type Full = (Half, Less, [U8; 32767])\nstruct S { x: Option[Full] }", [5]),
            ("type Full = (Half, Less, [U8; 32767])\nstruct S { x: [Result[Full, U8]; 0] }", [5]),
            ("type Full = (Half, Less, [U8; 32767])\ntype A = Result[Full, U8]\n"
             "type B = Result[U8, Full]", [5, 6]),
            ("type Full = (Half, Less, [U8; 32767])\nfn f(ref x: Full) { let _ = [Option.some(x); 1] }", [5]),
            ("type Full = (Half, Less, [U8; 32767])\nfn f(ref x: Full) { let _ = Result.err(x) }", [5]),
            ("type Full = (Half, Less, [U8; 32767])\nfn f(ref x: Full) fails U8 -> Full { x }", [5]),
            ("type Full = (Half, Less, [U8; 32767])\nfn f() fails Full -> U8 { 1 }", [5]),
            ("type Full = (Half, Less, [U8; 32767])\nfn f() {\n  let _ = fn() fails Full -> U8 { 1 }\n}", [6]),
            ("struct TooBig { a: Half, b: Half, c: Half, d: Half }", [4]),
        ):
            with self.subTest(source=source):
                self.src.write_text("""module reflection
type Half = [[U8; 32768]; 32768]
type Less = [[U8; 32767]; 32768]
""" + source + "\nfn main() {}\n")
                errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                self.assertCountEqual([(e["code"], e["message"], e["primary"]["start"]["line"])
                                       for e in errors if e["severity"] == "error"],
                                      [("E0601", "type layout exceeds the supported object size", line)
                                       for line in lines])

    def test_forward_layout_diagnostics(self):
        prefix = """module reflection
type Half = [[U8; 32768]; 32768]
type Less = [[U8; 32767]; 32768]
struct Pack[...Ts] { items: (...Ts) }
"""
        full = "struct Full { data: (Half, Less, [U8; 32767]) }\n"
        for fields in (["[Full; 2]", "(Full, U8)"], ["Option[Full]", "Option[Full]"],
                       ["[Result[Full, U8]; 0]"], ["Pack[Full, U8]"], ["(Full, Full, Full, Full)"]):
            record = "struct Record {\n" + "".join(
                f"  f{i}: {ty}\n" for i, ty in enumerate(fields)) + "}\n"
            for forward in (True, False):
                with self.subTest(fields=fields, forward=forward):
                    body = record + full if forward else full + record
                    self.src.write_text(prefix + body + "fn main() {}\n")
                    errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                    start = 6 if forward else 7
                    self.assertCountEqual(
                        [(e["code"], e["message"], e["primary"]["start"]["line"])
                         for e in errors if e["severity"] == "error"],
                        [("E0601", "type layout exceeds the supported object size", start + i)
                         for i in range(len(fields))])

    def test_inference_work_limit(self):
        # The first break supplies U8 even though the branch never runs.
        # If inference reaches its limit while reading distinct tuple types,
        # do not silently skip that break and compute the shift as Int.
        fields = ", ".join(["T"] * 2000)
        bindings = "".join(f'      let _item: Many[[U8; {i}]] = panic("unselected")\n' for i in range(1024))
        self.src.write_text("""module reflection
use std.rt (to_int)
type Many[T] = (""" + fields + """)
const N: Int = comptime {
  let v = loop {
    if false {
""" + bindings + """      break 1u8
    }
    break 128 << 1
  }
  to_int(v)
}
type Required = [U8; N]
fn main() { assert N == 0 }
""")
        errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
        self.assertEqual([(e["code"], e["message"]) for e in errors if e["severity"] == "error"],
                         [("E1302", "comptime type inference exceeded step limit")])

    def test_builtin_enum_metadata(self):
        # An Option payload ID can coincide with an unrelated annotated
        # declaration. A Result error type can exceed the symbol table.
        others = "".join(f'@attr("record")\nstruct Other{i} {{ v: U8 }}\n' for i in range(8))
        assertions = "".join(
            f'  assert @attributes(Option[Other{i}]).join(":") == ""\n'
            f'  assert @attributes(Result[Other{i}, U8]).join(":") == ""\n'
            f'  assert @attributes(Other{i}).join(":") == "record"\n' for i in range(8))
        self.src.write_text("module reflection\n" + others + """@attr("user")
@derive(Eq, Debug)
enum User[T] { empty
  pair(T, U32) }
type Comparable[T: Eq] = T
type Test = Comparable[Option[User[U8]]]
fn main() {
""" + assertions + """  assert @attributes(User[U8]).join(":") == "user:derive"
  assert @variants(Test).join(":") == "none:some"
  assert @variants(Result[U8, Int]).join(":") == "ok:err"
  assert @methods(Result[User[U8], U8]).join(":") == ""
}
""")
        self.invoke("run", self.src, "--no-cache")
        fields = ", ".join(["[U8; 2]"] * 2200)
        source = f"module reflection\ntype Big = ({fields})\ntype R = Result[U8, Big]\n"
        self.src.write_text(source + 'fn main() { assert @attributes(R).join(":") == "" }\n')
        self.invoke("run", self.src, "--no-cache")
        self.src.write_text(source + "type Show[T: Debug] = T\ntype Bad = Show[R]\nfn main() {}\n")
        errors = self.invoke("check", self.src, "--json", "--no-cache", reject=True)
        self.assertEqual([e["code"] for e in errors if e["severity"] == "error"], ["E0610"])

    def test_many_concrete_payloads(self):
        # Grow the type table independently of the AST and symbol tables.
        for handle in (True, False):
            with self.subTest(handle=handle):
                items = ["module reflection", "struct Tree0[T] { value: U8 }"]
                for i in range(1, 12):
                    children = [f"Tree{i - 1}[{ctor}[T]]" for ctor in ("List", "Box")]
                    if handle:
                        children = [f"Box[{ty}]" for ty in children]
                    items.append(f"struct Tree{i}[T] {{ left: {children[0]}, right: {children[1]} }}")
                items.append("type Root = Tree11[U8]")
                items.append(f"fn main() {{ assert @size_of(Root) == {16 if handle else 2048} }}")
                self.src.write_text("\n".join(items) + "\n")
                self.invoke("run", self.src, "--no-cache", "--strip")

    def test_nominal_depth_diagnostics(self):
        # Only unresolved dependencies consume the layout depth budget.
        # A failed lookup at the limit isn't a by-value cycle.
        for length in (127, 128):
            items = [f"struct Z{i} {{ a: Z{i + 1} }}" for i in range(length)]
            items.append(f"struct Z{length} {{ a: U8 }}")
            for root_first in (True, False):
                with self.subTest(length=length, root_first=root_first):
                    ordered = reversed(items) if root_first else items
                    source = "module reflection\n" + "\n".join(ordered) + "\nfn main() {}\n"
                    self.src.write_text(source)
                    if not root_first or length == 127:
                        self.invoke("check", self.src, "--no-cache", "--json")
                        continue
                    expected = [("E0601", "nested type specialization is too deep", 2)]
                    for extra in ("", "struct Broken { field: Missing }\n"):
                        self.src.write_text(source + extra)
                        errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                        if extra:
                            expected.append(("E0401", "unresolved type", source.count("\n") + 1))
                        self.assertCountEqual(
                            [(e["code"], e["message"], e["primary"]["start"]["line"])
                             for e in errors if e["severity"] == "error"], expected)

    def test_demand_diagnostics(self):
        for source, code, message in (
            ("const N: Int = comptime f(3)\nfn f(x: Int) -> @type_of(y) { x }",
             "E1302", "preceding parameter"),
            ("const N: Int = comptime f(3)\nfn f(x: Int) -> Unknown { 1 }",
             "E0401", "unresolved type"),
            ("""const N: Int = comptime @len_of(@type_of(row(1u16)))
fn row[T](x: T) -> [T; comptime get()] { panic("operand") }
fn get() -> Int { @len_of(@type_of(row(1u8))) }""", "E1302", "cyclic array length"),
        ):
            with self.subTest(source=source):
                self.src.write_text("module reflection\ntype Required = [U8; N]\n" + source + "\nfn main() {}\n")
                errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
                self.assertEqual([e["code"] for e in errors], [code], errors)
                self.assertIn(message, errors[0]["message"])
        self.src.write_text("""module reflection
const A: Int = comptime { assert false; 0 }
const B: Int = comptime { assert false; 0 }
fn main() {}
""")
        errors = self.invoke("check", self.src, "--no-cache", "--json", reject=True)
        self.assertEqual(sorted((e["code"], e["primary"]["start"]["line"]) for e in errors),
                         [("E1302", 2), ("E1302", 3)])

    @unittest.skipUnless(os.name == "posix", "requires an OS stack limit")
    def test_dependency_depth(self):
        import resource

        def limit_stack():
            resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))

        # Declarations are visited in reverse order. Resolve each whole
        # chain while its root is active, then try one additional link.
        chains = (
            ("const N{i}: Int = comptime {{ N{j} }}", "const N{i}: Int = 1", 255, 256, "constant dependency"),
            ("type Z{i} = [U8; comptime @size_of(Z{j})]", "type Z{i} = U8", 127, 128, "alias expansion"),
            ("struct Z{i} {{ a: [U8; comptime @size_of(Z{j})] }}", "struct Z{i} {{ a: U8 }}", 127, 128, "specialization"),
            ("fn f{i}() -> [U8; comptime {{ let _ = f{j}(); 1 }}] {{ [1; 1] }}",
             "fn f{i}() -> [U8; 1] {{ [1; 1] }}", 127, 128, "signature dependency"),
            ("const N{i}: Int = comptime {{ let a = [N{j}; 1]; a[0] }}",
             "const N{i}: Int = 1", 127, 240, "combined type and constant"),
        )
        for link, leaf, valid, excessive, message in chains:
            for length in (valid, excessive):
                with self.subTest(link=link, length=length):
                    items = [leaf.format(i=length)]
                    items.extend(link.format(i=i, j=i+1) for i in reversed(range(length)))
                    self.src.write_text("module reflection\n" + "\n".join(items) + "\nfn main() {}\n")
                    p = subprocess.run([SWEAT, "check", self.src, "--no-cache", "--json"], cwd=ROOT,
                                       text=True, capture_output=True, preexec_fn=limit_stack, timeout=20)
                    self.assertEqual(p.returncode, int(length == excessive), p.stderr)
                    if length == excessive:
                        self.assertIn(message, json.loads(p.stderr.splitlines()[0])["message"])
                        self.assertNotIn("recursive type has infinite size", p.stderr)

    def test_private_fields(self):
        (self.root / "sweat.json").write_text('{"name":"privacy","src":"src","version":"0.0.0"}')
        src = self.root / "src"
        src.mkdir()
        (src / "model.swt").write_text("module privacy.model\npub struct Record { hidden: U32, pub visible: U8 }\n"
                                       "impl Record { fn secret(ref self, x: Int) -> Int { x } }\n"
                                       "pub fn create() -> Record { Record(hidden: 1, visible: 2) }\n")
        for stmt in ('let _ = Record(..create(), hidden: 5)',
                     'let _ = @params(Record, "secret")',
                     'let _ = @field_offset(Record, "hidden")',
                     'let x: @field_type(Record, "hidden") = 2',
                     'comptime for field in @field_names(Record) {}'):
            (src / "main.swt").write_text("module privacy.main\nuse privacy.model (Record, create)\nfn main() { " + stmt + " }\n")
            errors = self.invoke("check", self.root, "--json", reject=True)
            self.assertTrue(any("private" in d["message"] for d in errors), errors)

    def test_bindgen_guards(self):
        header = self.root / "layout.h"
        header.write_text("struct Msg { unsigned char tag; unsigned int size; };\n"
                          "struct Packed { unsigned char tag; unsigned int size; } __attribute__((packed));\n")
        self.invoke("bindgen", header, "--check-layout", "-o", self.src)
        self.invoke("check", self.src)
        code = self.src.read_text()
        self.assertIn('@field_offset(Packed, "size") == 1', code)
        self.src.write_text(code.replace('@field_offset(Msg, "size") == 4', '@field_offset(Msg, "size") == 1'))
        self.assertEqual(self.invoke("check", self.src, "--json", reject=True)[0]["code"], "E1302")

    def test_motion_push_constants(self):
        motion = ROOT / "packages/sweat-motion"
        mods = json.loads(self.invoke("inspect", motion, "--json"))["modules"]
        pc = next(s for m in mods for s in m["structs"] if s["name"] == "FramePush")
        self.assertEqual(pc["size"], 128)
        names = [f["name"] for f in pc["fields"]]
        self.assertEqual([f["offset"] for f in pc["fields"]], list(range(0, 128, 4)))
        checked = 0
        for shader in (motion / "shaders").glob("*.comp"):
            block = re.search(r"uniform PC\s*\{(.*?)\}", shader.read_text(), re.S)
            if block:
                checked += 1
                self.assertEqual(re.findall(r"\bfloat\s+(\w+);", block[1]), names, shader.name)
        self.assertGreaterEqual(checked, 7)


if __name__ == "__main__":
    unittest.main()
