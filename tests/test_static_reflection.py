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
