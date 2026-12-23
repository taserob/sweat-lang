#!/usr/bin/env python3
"""sproto verification: parser, validator, JSON output, and generated code.

Builds apps/sproto, then:
- generates Sweat from a rich proto3 schema, compiles AND runs the generated
  code with the stage2 compiler, and compares encode() bytes against an
  independent Python reference implementation of the Protobuf v3 wire
  format (varint, zigzag, fixed32/64, float/double, length-delimited,
  packed/unpacked repeated, nested messages, oneof, maps, enums);
- checks unknown-field skipping and malformed-input rejection on the
  generated decoder;
- exercises --check, --json, -o/--out, --module, --help/--version, usage
  errors, and a battery of schema validation errors with line:col
  diagnostics.
Everything runs in a temp dir; nothing in the tree is written.
"""
import json
import os
import re
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
if "--compiler" in sys.argv[1:-1]:
    SWEAT = os.path.abspath(sys.argv[sys.argv.index("--compiler") + 1])

FAILED = 0


def check(name, ok, detail=""):
    global FAILED
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILED += 1
        if detail:
            print("      " + str(detail)[:2500].replace("\n", "\n      "))


def run(cmd, cwd=None):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, cwd=cwd, timeout=300)


# ---------- independent reference wire encoder ----------

MASK64 = (1 << 64) - 1


def varint(v):
    v &= MASK64
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def tag(num, wire):
    return varint((num << 3) | wire)


def ld(num, payload):
    return tag(num, 2) + varint(len(payload)) + payload


def zz(v, bits):
    return varint(((v << 1) ^ (v >> (bits - 1))) & ((1 << bits) - 1))


def reference_alltypes():
    parts = []
    parts.append(tag(1, 0) + varint(-150))
    parts.append(tag(2, 0) + varint(-9876543210987))
    parts.append(tag(3, 0) + varint(300))
    parts.append(tag(4, 0) + varint(MASK64))
    parts.append(tag(5, 0) + zz(-2, 32))
    parts.append(tag(6, 0) + zz(-1234567890123, 64))
    parts.append(tag(7, 0) + b"\x01")
    parts.append(tag(8, 5) + struct.pack("<I", 0xDEADBEEF))
    parts.append(tag(9, 1) + struct.pack("<Q", 0x0102030405060708))
    parts.append(tag(10, 5) + struct.pack("<i", -2))
    parts.append(tag(11, 1) + struct.pack("<q", -2))
    parts.append(tag(12, 5) + struct.pack("<f", 1.5))
    parts.append(tag(13, 1) + struct.pack("<d", 3.25))
    parts.append(ld(14, "héllo".encode("utf-8")))
    parts.append(ld(15, b"a\x00b"))
    parts.append(tag(16, 0) + varint(1))
    parts.append(tag(17, 0) + varint(-1))
    parts.append(ld(18, ld(1, b"hi")))
    parts.append(ld(19, varint(1) + varint(300) + varint(-1)))
    parts.append(tag(20, 0) + varint(4) + tag(20, 0) + varint(5))
    parts.append(ld(21, b"a") + ld(21, b""))
    parts.append(ld(22, b""))
    parts.append(tag(23, 0) + varint(0))
    parts.append(ld(25, b"XL"))
    parts.append(ld(27, ld(1, b"a") + tag(2, 0) + varint(1)))
    parts.append(ld(28, tag(1, 0) + varint(7) + ld(2, b"x")))
    return b"".join(parts)


def unknown_fields_bytes():
    parts = []
    parts.append(tag(1, 0) + varint(5))
    parts.append(tag(99, 0) + varint(42))
    parts.append(ld(100, b"abc"))
    parts.append(tag(101, 5) + b"\x01\x02\x03\x04")
    parts.append(tag(102, 1) + b"\x01" * 8)
    parts.append(tag(103, 3) + tag(1, 0) + varint(7) + tag(103, 4))
    parts.append(tag(14, 0) + varint(9))
    parts.append(tag(2, 0) + varint(150))
    return b"".join(parts)


# ---------- schemas ----------

RICH_SCHEMA = """syntax = "proto3";

package demo.core;

import "other.proto";

/* block comment
   spanning lines */
option java_package = "com.example";
option (my.opt) = "x";

enum Color {
  COLOR_RED = 0;
  COLOR_GREEN = 1;
  COLOR_BLUE = 2;
}

enum Sign {
  SIGN_ZERO = 0;
  SIGN_NEG = -1;
}

enum Alias {
  option allow_alias = true;
  ALIAS_A = 0;
  ALIAS_B = 0;
  ALIAS_C = 1;
  ALIAS_BIG = 1_000;
}

message Inner {
  string s = 1;
  reserved 5, 9 to 11;
  reserved "old_name";
}

message HexMsg {
  int32 a = 0x1f;
  int32 b = 2_0;
}

message AllTypes {
  int32 i32 = 1;
  int64 i64 = 2;
  uint32 u32 = 3;
  uint64 u64 = 4;
  sint32 s32 = 5;
  sint64 s64 = 6;
  bool flag = 7;
  fixed32 fx32 = 8;
  fixed64 fx64 = 9;
  sfixed32 sfx32 = 10;
  sfixed64 sfx64 = 11;
  float f32 = 12;
  double f64 = 13;
  string text = 14;
  bytes blob = 15;
  Color color = 16;
  Sign sign = 17;
  Inner inner = 18;
  repeated int32 nums = 19;
  repeated int32 raw_nums = 20 [packed = false];
  repeated string words = 21;
  repeated Inner inners = 22;
  optional int32 opt_num = 23;
  optional string opt_text = 24;
  oneof choice {
    string size = 25;
    int32 code = 26;
  }
  map<string, int32> attrs = 27;
  map<int32, string> labels = 28;
  reserved 29;
}
"""

FX64_LITERAL = str(0x0102030405060708)
FX32_LITERAL = str(0xDEADBEEF)
F32_BITS = struct.unpack("<I", struct.pack("<f", 1.5))[0]
F64_BITS = struct.unpack("<Q", struct.pack("<d", 3.25))[0]


def driver_source(gen_text, unknown_bytes, oneof_code_bytes, malformed):
    """Append a test main to generated code; insert the io import at top."""
    lines = gen_text.split("\n")
    assert lines[0].startswith("module ")
    lines.insert(1, "use std.io (println)")
    text = "\n".join(lines)

    def pushes(varname, data):
        out = [f"  var {varname}: Bytes = Bytes.empty()"]
        for b in data:
            out.append(f"  {varname}.push({b}u8)")
        return "\n".join(out)

    body = []
    body.append(pushes("bk_unk", unknown_bytes))
    body.append(pushes("bk_one", oneof_code_bytes))
    for key, data in malformed.items():
        body.append(pushes("bk_" + key, data))
    pushes_code = "\n".join(body)

    main = """
fn hex_of(ref b: Bytes) -> String {
  let hexd: String = "0123456789abcdef"
  var out: Bytes = Bytes.empty()
  var i = 0usize
  while i < b.len() {
    let by = b[i]
    out.push(hexd.byte_at(to_usize(by >> 4u64)))
    out.push(hexd.byte_at(to_usize(by & 15u8)))
    i += 1usize
  }
  out.as_string()
}

fn try_decode(ref b: Bytes) -> String {
  let r = AllTypes.decode(ref b)
  match r {
    .ok(x) {
      let _n = x.i32
      "ok"
    }
    .err(e) {
      let _m = e.len()
      "err"
    }
  }
}

fn main() io {
  var v = AllTypes.zero()
  v.i32 = 0 - 150
  v.i64 = 0 - 9876543210987
  v.u32 = 300u32
  v.u64 = 18446744073709551615u64
  v.s32 = 0 - 2
  v.s64 = 0 - 1234567890123
  v.flag = true
  v.fx32 = __FX32__u32
  v.fx64 = __FX64__u64
  v.sfx32 = 0 - 2
  v.sfx64 = 0 - 2
  v.f32 = 1.5f32
  v.f64 = 3.25f64
  v.text = "héllo"
  var bl: Bytes = Bytes.empty()
  bl.push(97u8)
  bl.push(0u8)
  bl.push(98u8)
  v.blob = bl
  v.color = Color.Green
  v.sign = Sign.Neg
  var inn = Inner.zero()
  inn.s = "hi"
  v.inner = inn
  v.nums.push(1)
  v.nums.push(300)
  v.nums.push(0 - 1)
  v.raw_nums.push(4)
  v.raw_nums.push(5)
  v.words.push("a")
  v.words.push("")
  v.inners.push(Inner.zero())
  v.opt_num = Option.some(0)
  v.opt_text = Option.none
  v.choice_tag = 1
  v.size = "XL"
  v.attrs.set("a", 1)
  v.labels.set(7, "x")
  let enc = v.encode()
  let hx = hex_of(enc)
  println("scalars_hex={hx}")
  let back = AllTypes.decode(ref enc) else { println("decode_failed=1"); return }
  println("i32={back.i32}")
  println("i64={back.i64}")
  println("u32={back.u32}")
  println("u64={back.u64}")
  println("s32={back.s32}")
  println("s64={back.s64}")
  println("flag={back.flag}")
  println("fx32={back.fx32}")
  println("fx64={back.fx64}")
  println("sfx32={back.sfx32}")
  println("sfx64={back.sfx64}")
  let fb32 = f32_bits(back.f32)
  println("f32bits={fb32}")
  let fb64 = f64_bits(back.f64)
  println("f64bits={fb64}")
  println("text={back.text}")
  let bh = hex_of(back.blob)
  println("blob_hex={bh}")
  let cv = Color_to_int(back.color)
  println("color={cv}")
  let sv = Sign_to_int(back.sign)
  println("sign={sv}")
  println("inner_s={back.inner.s}")
  let nlen = back.nums.len()
  println("nums_len={nlen}")
  let n0 = back.nums[0usize]
  println("nums_0={n0}")
  let n1 = back.nums[1usize]
  println("nums_1={n1}")
  let n2 = back.nums[2usize]
  println("nums_2={n2}")
  let rlen = back.raw_nums.len()
  println("raw_len={rlen}")
  let r0 = back.raw_nums[0usize]
  println("raw_0={r0}")
  let r1 = back.raw_nums[1usize]
  println("raw_1={r1}")
  let wlen = back.words.len()
  println("words_len={wlen}")
  let w0 = back.words[0usize]
  println("words_0={w0}")
  let w1 = back.words[1usize]
  println("words_1={w1}")
  let ilen = back.inners.len()
  println("inners_len={ilen}")
  match back.opt_num {
    .some(x) { println("opt_num=some{x}") }
    .none { println("opt_num=none") }
  }
  match back.opt_text {
    .some(x) { println("opt_text=some{x}") }
    .none { println("opt_text=none") }
  }
  println("choice_tag={back.choice_tag}")
  println("choice_size={back.size}")
  let rhx = hex_of(back.encode())
  println("reenc_hex={rhx}")
  let ma = back.attrs.get("a")
  match ma {
    .some(x) { println("map_a={x}") }
    .none { println("map_a=none") }
  }
  let ml = back.labels.get(7)
  match ml {
    .some(x) { println("map_label_7={x}") }
    .none { println("map_label_7=none") }
  }
__PUSHES__
  let unk = AllTypes.decode(ref bk_unk) else { println("unk_failed=1"); return }
  println("unk_i32={unk.i32}")
  println("unk_i64={unk.i64}")
  println("unk_text={unk.text}")
  let oc = AllTypes.decode(ref bk_one) else { println("one_failed=1"); return }
  println("choice_code_tag={oc.choice_tag}")
  println("choice_code={oc.code}")
  let tv1 = try_decode(ref bk_truncvarint)
  println("truncvarint={tv1}")
  let tv2 = try_decode(ref bk_truncstr)
  println("truncstr={tv2}")
  let tv3 = try_decode(ref bk_badwire)
  println("badwire={tv3}")
  let tv4 = try_decode(ref bk_overflow)
  println("overflow={tv4}")
  let tv5 = try_decode(ref bk_truncfixed)
  println("truncfixed={tv5}")
  let zero_enc = AllTypes.zero().encode()
  let zhx = hex_of(zero_enc)
  println("zero_hex={zhx}")
}
"""
    main = main.replace("__FX32__", FX32_LITERAL).replace("__FX64__", FX64_LITERAL)
    main = main.replace("__PUSHES__", pushes_code)
    return text + main


def compile_and_run(work, name, source):
    src_path = os.path.join(work, name + ".swt")
    bin_path = os.path.join(work, name + "_bin")
    with open(src_path, "w", encoding="utf-8") as fh:
        fh.write(source)
    r = run([SWEAT, "build", src_path, "-o", bin_path], cwd=ROOT)
    if r.returncode != 0:
        check(f"compile generated {name}", False, r.stdout + r.stderr)
        return None
    r = run([bin_path], cwd=ROOT)
    if r.returncode != 0:
        check(f"run generated {name}", False, f"exit={r.returncode} out={r.stdout} err={r.stderr}")
        return None
    out = {}
    for line in r.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
        else:
            out[line] = ""
    return out


VALIDATION_CASES = [
    ("dup field number",
     "syntax = \"proto3\";\nmessage M { int32 a = 1; string b = 1; }\n",
     "duplicate field number 1"),
    ("field number zero",
     "syntax = \"proto3\";\nmessage M { int32 a = 0; }\n",
     "invalid field number 0"),
    ("field number 19000",
     "syntax = \"proto3\";\nmessage M { int32 a = 19000; }\n",
     "invalid field number 19000"),
    ("field number too large",
     "syntax = \"proto3\";\nmessage M { int32 a = 536870912; }\n",
     "invalid field number 536870912"),
    ("dup field name",
     "syntax = \"proto3\";\nmessage M { int32 a = 1; string a = 2; }\n",
     "duplicate field name 'a'"),
    ("unknown type",
     "syntax = \"proto3\";\nmessage M { Nope a = 1; }\n",
     "unknown type 'Nope'"),
    ("reserved number collision",
     "syntax = \"proto3\";\nmessage M { reserved 2; int32 a = 2; }\n",
     "collides with reserved"),
    ("reserved name collision",
     "syntax = \"proto3\";\nmessage M { reserved \"a\"; int32 a = 1; }\n",
     "collides with reserved"),
    ("enum dup value name",
     "syntax = \"proto3\";\nenum E { A = 0; A = 1; }\n",
     "duplicate enum value name 'A'"),
    ("enum dup number no alias",
     "syntax = \"proto3\";\nenum E { A = 0; B = 0; }\n",
     "duplicate enum value number 0"),
    ("enum first value nonzero",
     "syntax = \"proto3\";\nenum E { A = 1; }\n",
     "must be 0"),
    ("enum empty",
     "syntax = \"proto3\";\nenum E { }\n",
     "at least one value"),
    ("enum reserved collision",
     "syntax = \"proto3\";\nenum E { A = 0; reserved 1; B = 1; }\n",
     "collides with reserved"),
    ("dup type name",
     "syntax = \"proto3\";\npackage duptest;\nmessage M { int32 a = 1; }\nmessage M { int32 b = 1; }\n",
     "duplicate type name"),
    ("invalid map key",
     "syntax = \"proto3\";\nmessage M { map<float, string> m = 1; }\n",
     "invalid map key type"),
    ("missing semicolon",
     "syntax = \"proto3\";\nmessage M { int32 a = 1 }\n",
     "expected ';'"),
    ("proto2 rejected",
     "syntax = \"proto2\";\nmessage M { int32 a = 1; }\n",
     "only syntax"),
    ("empty oneof",
     "syntax = \"proto3\";\nmessage M { oneof c { } int32 a = 1; }\n",
     "has no fields"),
    ("unterminated message",
     "syntax = \"proto3\";\nmessage M {\n",
     "unexpected end of input"),
    ("required in proto3",
     "syntax = \"proto3\";\nmessage M { required int32 a = 1; }\n",
     "'required' is not allowed"),
]


def main():
    with tempfile.TemporaryDirectory() as work:
        sproto = os.path.join(work, "sproto_bin")
        r = run([SWEAT, "build", os.path.join(ROOT, "apps", "sproto"),
                 "--release", "--strip", "--no-cache", "-o", sproto], cwd=ROOT)
        check("build sproto", r.returncode == 0, r.stdout + r.stderr)
        if r.returncode != 0:
            return 1

        rich_path = os.path.join(work, "rich.proto")
        with open(rich_path, "w", encoding="utf-8") as fh:
            fh.write(RICH_SCHEMA)

        # CLI behaviour
        r = run([sproto, "--version"])
        check("--version", r.returncode == 0 and r.stdout.strip() == "sproto 0.1.0",
              f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        r = run([sproto, "--help"])
        check("--help", r.returncode == 0 and "Usage: sproto" in r.stdout,
              f"rc={r.returncode} err={r.stderr!r}")
        r = run([sproto])
        check("no args exit 2", r.returncode == 2, f"rc={r.returncode}")
        r = run([sproto, "--bogus", rich_path])
        check("unknown option exit 2", r.returncode == 2 and "unknown option" in r.stderr,
              f"rc={r.returncode} err={r.stderr!r}")
        r = run([sproto, os.path.join(work, "does_not_exist.proto")])
        check("missing file exit 1", r.returncode == 1 and "cannot read" in r.stderr,
              f"rc={r.returncode} err={r.stderr!r}")
        r = run([sproto, "-o"])
        check("-o missing value exit 2", r.returncode == 2, f"rc={r.returncode}")
        r = run([sproto, rich_path, rich_path])
        check("extra argument exit 2", r.returncode == 2, f"rc={r.returncode}")
        r = run([sproto, "--check", rich_path])
        check("--check valid", r.returncode == 0 and r.stdout == "",
              f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        # generation defaults and overrides
        r = run([sproto, rich_path])
        first = r.stdout.splitlines()[0] if r.stdout.splitlines() else ""
        check("default module from package", r.returncode == 0 and first == "module core",
              f"rc={r.returncode} first={first!r} err={r.stderr!r}")
        gen_text = r.stdout
        r = run([sproto, "--module", "custom.name", rich_path])
        first = r.stdout.splitlines()[0] if r.stdout.splitlines() else ""
        check("--module override", first == "module custom.name", f"first={first!r}")
        r = run([sproto, "--module=test", rich_path])
        first = r.stdout.splitlines()[0] if r.stdout.splitlines() else ""
        check("--module=test sanitized", first == "module test_f", f"first={first!r}")
        nopkg_path = os.path.join(work, "thing.proto")
        with open(nopkg_path, "w") as fh:
            fh.write("syntax = \"proto3\";\nmessage T { int32 a = 1; }\n")
        r = run([sproto, nopkg_path])
        first = r.stdout.splitlines()[0] if r.stdout.splitlines() else ""
        check("default module from filename", first == "module thing", f"first={first!r}")
        out_path = os.path.join(work, "out.swt")
        r = run([sproto, "-o", out_path, rich_path])
        disk = open(out_path, encoding="utf-8").read() if os.path.exists(out_path) else ""
        check("-o writes file", r.returncode == 0 and disk == gen_text and r.stdout == "",
              f"rc={r.returncode} same={disk == gen_text}")

        # --json
        r = run([sproto, "--json", rich_path])
        ok = r.returncode == 0
        detail = r.stderr
        if ok:
            try:
                doc = json.loads(r.stdout)
                msgs = {m["name"]: m for m in doc["messages"]}
                enums = {e["name"]: e for e in doc["enums"]}
                fields = {f["name"]: f for f in msgs["AllTypes"]["fields"]}
                ok = (
                    doc["package"] == "demo.core"
                    and doc["imports"] == ["other.proto"]
                    and msgs["Inner"]["reserved_ranges"] == [[5, 5], [9, 11]]
                    and msgs["Inner"]["reserved_names"] == ["old_name"]
                    and msgs["HexMsg"]["fields"][0]["number"] == 31
                    and msgs["HexMsg"]["fields"][1]["number"] == 20
                    and fields["attrs"]["kind"] == "map"
                    and fields["attrs"]["map_key"] == "string"
                    and fields["attrs"]["map_value"] == "int32"
                    and fields["attrs"]["type"] == "map<string, int32>"
                    and fields["nums"]["packed"] is True
                    and fields["raw_nums"]["packed"] is False
                    and fields["i32"]["oneof"] is None
                    and fields["size"]["oneof"] == "choice"
                    and fields["color"]["resolved"] == "demo.core.Color"
                    and fields["inner"]["kind"] == "message"
                    and enums["Color"]["values"][1] == {"name": "COLOR_GREEN", "number": 1}
                    and enums["Alias"]["allow_alias"] is True
                    and enums["Sign"]["values"][1]["number"] == -1
                )
                detail = json.dumps(doc)[:1500]
            except Exception as exc:  # noqa: BLE001
                ok = False
                detail = f"{exc}: {r.stdout[:500]}"
        check("--json structure", ok, detail)

        # validation battery
        for idx, (name, src, needle) in enumerate(VALIDATION_CASES):
            p = os.path.join(work, f"bad{idx}.proto")
            with open(p, "w") as fh:
                fh.write(src)
            r = run([sproto, "--check", p])
            positioned = re.search(r":\d+:\d+: error:", r.stderr) is not None
            check(f"invalid schema: {name}",
                  r.returncode == 1 and needle in r.stderr and positioned,
                  f"rc={r.returncode} err={r.stderr!r}")

        # generated code: compile, run, compare wire bytes
        malformed = {
            "truncvarint": bytes([0x08, 0x80]),
            "truncstr": tag(14, 2) + varint(5) + b"hi",
            "badwire": bytes([(1 << 3) | 6, 0x00]),
            "overflow": tag(1, 0) + b"\xff" * 9 + b"\x7f",
            "truncfixed": tag(8, 5) + b"\x01\x02",
        }
        src = driver_source(gen_text, unknown_fields_bytes(),
                            tag(26, 0) + varint(5), malformed)
        out = compile_and_run(work, "alltypes", src)
        if out is not None:
            ref_hex = reference_alltypes().hex()
            expected = {
                "scalars_hex": ref_hex,
                "reenc_hex": ref_hex,
                "zero_hex": "",
                "i32": "-150",
                "i64": "-9876543210987",
                "u32": "300",
                "u64": str(MASK64),
                "s32": "-2",
                "s64": "-1234567890123",
                "flag": "true",
                "fx32": str(0xDEADBEEF),
                "fx64": str(0x0102030405060708),
                "sfx32": "-2",
                "sfx64": "-2",
                "f32bits": str(F32_BITS),
                "f64bits": str(F64_BITS),
                "text": "héllo",
                "blob_hex": "610062",
                "color": "1",
                "sign": "-1",
                "inner_s": "hi",
                "nums_len": "3",
                "nums_0": "1",
                "nums_1": "300",
                "nums_2": "-1",
                "raw_len": "2",
                "raw_0": "4",
                "raw_1": "5",
                "words_len": "2",
                "words_0": "a",
                "words_1": "",
                "inners_len": "1",
                "opt_num": "some0",
                "opt_text": "none",
                "choice_tag": "1",
                "choice_size": "XL",
                "choice_code_tag": "2",
                "choice_code": "5",
                "map_a": "1",
                "map_label_7": "x",
                "unk_i32": "5",
                "unk_i64": "150",
                "unk_text": "",
                "truncvarint": "err",
                "truncstr": "err",
                "badwire": "err",
                "overflow": "err",
                "truncfixed": "err",
            }
            for key in sorted(expected):
                check(f"wire[{key}]", out.get(key) == expected[key],
                      f"got={out.get(key)!r} want={expected[key]!r}")

        # enum-only generated code compiles and converts
        enum_path = os.path.join(work, "enums.proto")
        with open(enum_path, "w") as fh:
            fh.write("syntax = \"proto3\";\npackage epkg;\n"
                     "enum Color { COLOR_RED = 0; COLOR_GREEN = 1; COLOR_BLUE = 2; }\n"
                     "enum Alias { option allow_alias = true; ALIAS_A = 0; ALIAS_B = 0; ALIAS_C = 1; }\n")
        r = run([sproto, enum_path])
        if r.returncode != 0:
            check("enum-only generation", False, r.stderr)
        else:
            lines = r.stdout.split("\n")
            lines.insert(1, "use std.io (println)")
            enum_src = "\n".join(lines) + """
fn main() io {
  let bl = Color_to_int(Color.Blue)
  println("blue={bl}")
  let a = Alias_from_int(0)
  let av = Alias_to_int(a)
  println("alias0={av}")
  let b = Alias_from_int(1)
  let bv = Alias_to_int(b)
  println("alias1={bv}")
  let c = Alias_from_int(99)
  let cvv = Alias_to_int(c)
  println("alias99={cvv}")
}
"""
            out = compile_and_run(work, "enums", enum_src)
            if out is not None:
                check("enum conversions",
                      out.get("blue") == "2" and out.get("alias0") == "0"
                      and out.get("alias1") == "1" and out.get("alias99") == "0",
                      repr(out))

        # empty schema (package only) still yields compilable code
        empty_path = os.path.join(work, "empty.proto")
        with open(empty_path, "w") as fh:
            fh.write("syntax = \"proto3\";\npackage emptypkg;\n")
        r = run([sproto, empty_path])
        if r.returncode != 0:
            check("empty schema generation", False, r.stderr)
        else:
            lines = r.stdout.split("\n")
            lines.insert(1, "use std.io (println)")
            empty_src = "\n".join(lines) + "\nfn main() io { println(\"empty_ok=1\") }\n"
            out = compile_and_run(work, "empty", empty_src)
            if out is not None:
                check("empty schema compiles", out.get("empty_ok") == "1", repr(out))

    if FAILED:
        print(f"sproto: {FAILED} check(s) failed")
        return 1
    print("sproto: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
