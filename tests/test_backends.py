#!/usr/bin/env python3
"""Comprehensive end-to-end backend tests for Sweat:
- Full AArch64 parity (closures, std.thread, cooperative async, dyn Trait/ABI,
  DWARF -g, ELF64 relocatable .o, 792 B hello --strip) executed under qemu-aarch64-static
  and inspected via readelf / llvm-objdump.
- Native zero-external-tool --target wasm32 backend (Wasm binary section validation,
  standalone WASI hello, zero-import exported library, full language + CoW + closures +
  fails + linear-memory RC allocator with 0 leaks, runtime safety traps) executed via Node.
"""

import argparse
import ctypes
from decimal import Decimal
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
import random
import resource
import os
from pathlib import Path
import shutil
import subprocess
import struct
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64") or "/usr/bin/qemu-aarch64"
NODE = shutil.which("node") or "/usr/bin/node"
READELF = shutil.which("readelf") or "/usr/bin/readelf"
LLVM_OBJDUMP = shutil.which("llvm-objdump") or "/usr/bin/llvm-objdump"

passed = 0
failed = 0


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(args, cwd=None, timeout=60):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def make_pkg(td, name, src, kind=None):
    d = os.path.join(td, name)
    os.makedirs(os.path.join(d, "src"), exist_ok=True)
    if kind:
        manifest = f'{{"name":"{name}","version":"0.1.0","entry":"src/main.swt","kind":"{kind}"}}\n'
    else:
        manifest = f'{{"name":"{name}","version":"0.1.0","entry":"src/main.swt"}}\n'
    with open(os.path.join(d, "sweat.json"), "w") as f:
        f.write(manifest)
    with open(os.path.join(d, "src", "main.swt"), "w") as f:
        f.write(src)
    return d


def build(compiler, pkg_dir, out_path, extra_args=None):
    cmd = [compiler, "build", pkg_dir, "--no-cache", "-o", out_path, "--human"]
    if extra_args:
        cmd.extend(extra_args)
    return run_cmd(cmd)


def aggregate_layout_source():
    rng = random.Random(237)
    types = [("U8", ctypes.c_uint8), ("U32", ctypes.c_uint32), ("Int", ctypes.c_int64)]
    declarations = ["module layout_matrix.main"]
    assertions = []
    for i in range(64):
        # Alternate scalar and nested fields to exercise padding in both directions.
        a_name, a_type = rng.choice(types[:3] if i % 2 == 0 else types)
        b_name, b_type = rng.choice(types if i % 2 == 0 else types[:3])
        count = rng.randint(1, 4)
        packed = i % 3 == 0
        if packed:
            declarations.append("@repr(packed)")
        declarations.extend([
            f"struct Record{i}[A, B] {{ left: A, right: [B; {count}] }}",
            f"type Value{i} = Record{i}[{a_name}, {b_name}]",
        ])
        attrs = {"_fields_": [("left", a_type), ("right", b_type * count)]}
        if packed:
            attrs["_pack_"] = 1
            attrs["_layout_"] = "ms"
        oracle = type(f"Oracle{i}", (ctypes.Structure,), attrs)
        types.append((f"Value{i}", oracle))
        assertions.append(f"  assert @size_of(Value{i}) == {ctypes.sizeof(oracle)}")
        assertions.append(f"  assert @align_of(Value{i}) == {ctypes.alignment(oracle)}")
    return "\n".join(declarations + ["fn main() {"] + assertions + ["}", ""])


def parse_wasm_sections(buf):
    """Parse Wasm 1.0 MVP binary header and return list of (section_id, payload_len)."""
    assert len(buf) >= 8, "truncated wasm"
    assert buf[:4] == b"\x00asm", f"bad magic: {buf[:4]!r}"
    assert buf[4:8] == b"\x01\x00\x00\x00", f"bad version: {buf[4:8]!r}"
    pos = 8
    sections = []
    while pos < len(buf):
        sid = buf[pos]
        pos += 1
        slen = 0
        shift = 0
        while True:
            b = buf[pos]
            pos += 1
            slen |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        assert pos + slen <= len(buf), f"section {sid} overflows file"
        sections.append((sid, slen))
        pos += slen
    assert pos == len(buf)
    return sections


def run_wasm_wasi(wasm_path):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({wasm_path!r});
if (!WebAssembly.validate(buf)) {{
  console.error('WebAssembly.validate failed');
  process.exit(2);
}}
const wasi = new WASI({{ version: 'preview1' }});
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
const rc = wasi.start(inst);
if (rc) process.exit(rc);
"""
    return run_cmd([NODE, "--no-warnings", "-e", script])


def check_target_program(compiler, td, name, source, description, compile_only=(), *, expected=None):
    pkg = make_pkg(td, name, source)
    for target in ("x86_64", "aarch64", "wasm32", *compile_only):
        out = os.path.join(td, name + "-" + target)
        for opt in ("--release", "--no-opt"):
            result = build(compiler, pkg, out, ["--target", target, opt])
            if result.returncode == 0 and target not in compile_only:
                if target == "wasm32":
                    result = run_wasm_wasi(out)
                else:
                    result = run_cmd(([QEMU] if target == "aarch64" else []) + [out])
                if result.returncode == 0 and expected is not None:
                    check((result.stdout, result.stderr) == expected,
                          f"{target} {opt} exact output ({name})",
                          f"stdout {result.stdout[:80]!r}, stderr {result.stderr[:80]!r}")
            check(result.returncode == 0, f"{target} {opt} {description} ({name})", result.stderr)


def test_print_lines(compiler, td):
    # Exercise the byte boundary on either side of the short line buffer.
    # Reuse the same string after each write to catch changes to shared data.
    values = ["", "\n", "a\0b", "🍇", "π" * 32, *("x" * n for n in (1, 62, 63, 64, 65, 4097))]
    literals = ", ".join(json.dumps(s, ensure_ascii=False).replace(r"\u0000", r"\0") for s in values)
    source = f"""module print_lines.main
use std.io (print, println, eprint, eprintln)
fn main() io {{
  let values: [String; {len(values)}] = [{literals}]
  for value in values {{
    println(value)
    eprintln(value)
    print(value)
    eprint(value)
    println(value)
    eprintln(value)
  }}
  println("done")
  eprintln("done")
}}
"""
    output = "".join(s + "\n" + s + s + "\n" for s in values) + "done\n"
    check_target_program(compiler, td, "print_lines", source, "literal and dynamic line output",
                         ("macos-aarch64", "windows-x64"), expected=(output, output))


def test_buffer_wipe(compiler, td):
    source = """module buffer_wipe.main
use std.pqc (secure_zero)
use std.rt (fence_acquire, fence_release, heap_alloc_count, heap_live_count)
fn check_wipe(n: USize) {
  var b: Bytes = Bytes.empty()
  for _ in 0usize..n { b.push(165u8) }
  let saved = b
  unsafe { fence_release() }
  secure_zero(inout b)
  unsafe { fence_acquire() }
  assert b.len() == n && saved.len() == n
  for i in 0usize..n {
    assert saved[i] == 165u8 && b[i] == 0u8
    b[i] = 255u8
  }
  let count = heap_alloc_count()
  secure_zero(inout b)
  assert heap_alloc_count() == count
  for v in b { assert v == 0u8 }
}
fn main() {
  for n in 0usize..66usize { check_wipe(n) }
  assert heap_live_count() == 0
}
"""
    check_target_program(compiler, td, "buffer_wipe", source, "fences and copy-on-write")


def test_float_store_order(compiler, td):
    # Compare the bits with a scalar expression on the same target. Distinct
    # NaN payloads expose operand reversal. The odd lengths leave scalar tails.
    for width, nan in ((32, 0x7fc00000), (64, 0x7ff8000000000000)):
        name = f"store_order_{width}"
        ty = f"F{width}"
        bits = f"f{width}_bits"
        value = f"f{width}_from_bits"
        source = f"""module {name}.main
use std.rt ({value}, {bits}, heap_live_count)

fn same(ref c: List[{ty}], expected: {ty}) {{
  for i in 0usize..c.len {{ assert {bits}(c[i]) == {bits}(expected) }}
}}

fn stores(n: Int, x: {ty}, y: {ty}, k: {ty}, m: {ty}) {{
  var a = List[{ty}]()
  var b = List[{ty}]()
  for _ in 0..n {{ a.push(x); b.push(y) }}
  var c = b
  for i in 0..n {{ c[i] += a[i] * k }}
  same(c, y + x * k)
  same(b, y)
  for i in 0..n {{ c[i] = a[i] * b[i] }}
  same(c, x * y)
  c = b
  for i in 0..n {{ c[i] *= a[i] }}
  same(c, y * x)
  same(b, y)
  for i in 0..n {{ c[i] = a[i] * k + b[i] }}
  same(c, x * k + y)
  for i in 0..n {{ c[i] = k * a[i] + b[i] }}
  same(c, k * x + y)
  for i in 0..n {{ c[i] = b[i] + k * a[i] }}
  same(c, y + k * x)
  for i in 0..n {{ c[i] = a[i] * k + b[i] * m }}
  same(c, x * k + y * m)
  // Start off-center so a partial vector and an empty range both occur.
  var j = 1
  while j < n {{
    c[j] = b[j] * m + a[j] * k
    j += 1
  }}
  assert j == n
  for i in 0..n {{
    let expected = if i == 0 {{ x * k + y * m }} else {{ y * m + x * k }}
    assert {bits}(c[i]) == {bits}(expected)
  }}
  for i in 0..n {{ c[i] = k * a[i] }}
  same(c, k * x)
  for i in 0..n {{ c[i] = a[i] * k }}
  same(c, x * k)
}}

fn main() {{
  let minus = {value}({1 << (width - 1)}u{width})
  let one = 1.0f{width}
  for n in [1, 7, 8, 15, 16, 23, 24, 31, 53] {{
    stores(n, {value}({nan + 1}u{width}), {value}({nan + 2}u{width}),
              {value}({nan + 3}u{width}), {value}({nan + 4}u{width}))
    stores(n, minus, minus, one, one)
    stores(n, minus, 0.0f{width}, one, -one)
  }}
  assert heap_live_count() == 0
}}
"""
        check_target_program(compiler, td, name, source, f"{ty} stores preserve NaN payloads and signed zero")


def test_array_iteration(compiler, td):
    plain = """@forbid(unsafe)
module arrays.main
fn sum(ref xs: [Int; 4]) -> Int {
  var s = 0
  for x in xs {
    if x == 2 { continue }
    if x == 5 { break }
    s += x
  }
  s
}
fn main() {
  assert sum([1, 2, 4, 5]) == 5
  let empty: [Int; 0] = []
  for _ in empty { panic("empty") }
  var total = 0
  for a in [[1, 2], [3, 4]] {
    for v in a { total += v }
  }
  for (x, y) in [(1, 2), (3, 4)] { total += x * y }
  for v in [7; 3] { total += v }
  assert total == 45
}
"""
    owned = """@forbid(unsafe)
module array_values.main
use std.rt (heap_live_count)
fn pair(inout calls: Int) -> [String; 2] {
  calls += 1
  [String.from_int(calls), String.from_int(calls + 1)]
}
fn keep() -> String {
  var calls = 0
  for v in pair(inout calls) {
    if v == "1" { continue }
    assert calls == 1
    return v
  }
  ""
}
fn main() {
  for _ in 0..64 { assert keep() == "2" }
  assert heap_live_count() == 0
}
"""
    repeats = """@forbid(unsafe)
module array_repeats.main
use std.rt (f32_bits, f32_from_bits, f64_bits, f64_from_bits, to_u8)

struct Pattern { first: U64, second: U64 }
@repr(packed)
struct Guarded { start: U8, data: [Pattern; 36], stop: U8 }

fn next_pattern(inout n: Int) -> Pattern {
  n += 1
  Pattern(first: 0x0123456789abcdefu64, second: 0xfedcba9876543210u64)
}

fn next_word(inout n: Int) -> U16 {
  n += 1
  0xa35fu16
}

fn main() {
  var calls = 0
  let one = [next_word(inout calls); 1]
  let small = [next_word(inout calls); 7]
  let eight = [-12345i16; 8]
  let words = [next_word(inout calls); 257]
  assert calls == 3
  assert one[0usize] == 0xa35fu16
  for v in small { assert v == 0xa35fu16 }
  for v in eight { assert v == -12345i16 }
  for v in words { assert v == 0xa35fu16 }
  let nan = [f32_from_bits(0x7fc01234u32); 33]
  let sign = [f64_from_bits(0x8000000000000000u64); 9]
  for v in nan { assert f32_bits(v) == 0x7fc01234u32 }
  for v in sign { assert f64_bits(v) == 0x8000000000000000u64 }
  let signed = [-97i8; 67]
  for v in signed { assert v == -97i8 }
  let small_pair = [next_pattern(inout calls); 2]
  let odd_pair = [next_pattern(inout calls); 257]
  let guarded = Guarded(start: 3u8, stop: 5u8, data: [next_pattern(inout calls); 36])
  assert calls == 6
  assert guarded.start == 3u8 && guarded.stop == 5u8
  for p in guarded.data {
    assert p.first == 0x0123456789abcdefu64 && p.second == 0xfedcba9876543210u64
  }
  for p in odd_pair {
    assert p.first == small_pair[1usize].first && p.second == small_pair[0usize].second
  }
  let odd = [[1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8, 9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8]; 11]
  let full = [[4, 5, 6, 7]; 9]
  let more = [[0xceu8; 33]; 3]
  let wide = [[0x5bu8; 4097]; 3]
  for i in 0usize..11usize {
    for j in 0usize..15usize { assert odd[i][j] == to_u8(j + 1usize) }
  }
  assert full[8usize][0usize] == 4 && full[8usize][3usize] == 7
  assert more[2usize][32usize] == 0xceu8
  assert wide[1usize][0usize] == 0x5bu8 && wide[2usize][4096usize] == 0x5bu8
}
"""
    for name, source in (("arrays", plain), ("array_values", owned), ("array_repeats", repeats)):
        extra = ("macos-aarch64", "windows-x64", "uefi-x64") if name in ("arrays", "array_repeats") else ()
        check_target_program(compiler, td, name, source, "fixed array loops", extra)

    cases = [
        ("E1042", """struct Owned { first: Int, second: Int }
impl Drop for Owned { fn drop(inout self) {} }
fn main() { let _ = [Owned(first: 1, second: 2); 33] }"""),
        ("E1048", "fn main() { var xs = [1, 2, 3]; for x in xs { xs[0usize] = x } }"),
        ("E1044", """struct Item { v: Int }
impl Drop for Item { fn drop(inout self) -> Unit {} }
fn main() { let xs = [Item(v: 1)]; for x in xs { assert x.v == 1 } }"""),
    ]
    for code, source in cases:
        pkg = make_pkg(td, "bad_array_" + code, source)
        result = run_cmd([compiler, "check", pkg, "--human"])
        check(result.returncode != 0 and code in result.stderr, f"array loop rejects {code}", result.stderr)


def test_wasi_stdin(compiler, td):
    src = """use std.io (read_line, read_line_fd, BufReader)
use std.rt (heap_alloc_count, heap_live_count)

fn expect(value: Option[String], want: String) {
  match value { .some(s) { assert s == want } .none { panic("expected a line") } }
}

fn read_input() io fails IoError -> Unit {
  match read_line_fd(-1) { .err(e) { assert e.code > 0 } .ok(_) { panic("expected descriptor error") } }
  expect(read_line()?, "")
  expect(read_line_fd(0)?, "alpha")
  var reader = BufReader.with_capacity(0, 3usize)
  expect((inout reader).read_line()?, "")
  assert String.from_bytes((inout reader).read_bytes(2usize)?) == "xy"
  expect((inout reader).read_line()?, "ok")
  expect((inout reader).read_line_bounded(2usize)?, "ab")
  match (inout reader).read_line_bounded(1usize) {
    .err(e) { assert e.code == 27 }
    .ok(_) { panic("expected limit") }
  }
  (inout reader).skip_line()?
  var dst = "????".as_bytes()
  (inout reader).read_exact_into(inout dst)?
  assert dst.as_string() == "last"
  expect(read_line()?, "tail\\r")
  assert (inout reader).read_all_bounded(0usize)? == ""
  match (inout reader).read_line()? { .none {} .some(_) { panic("expected buffered EOF") } }
  match read_line()? { .none {} .some(_) { panic("expected EOF") } }
  // A fresh reader at EOF needs at most one staging buffer and one
  // destination. WASI must not build either buffer with repeated pushes.
  let before = heap_alloc_count()
  var fresh = BufReader.new(0)
  assert fresh.read_bytes(4096usize)?.is_empty()
  assert heap_alloc_count() <= before + 2u64
}

fn main() io {
  match read_input() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
}
"""
    pkg = make_pkg(td, "stdin_lines", src)
    data = "\nalpha\r\n\nxyok\nab\r\nlong\nlasttail\r"
    native = os.path.join(td, "stdin_native")
    result = build(compiler, pkg, native)
    if result.returncode == 0:
        result = subprocess.run([native], input=data, capture_output=True, text=True, timeout=10)
    check(result.returncode == 0, "Linux stdin preserves blank lines, CRLF and final partial lines", result.stderr)

    wasm = os.path.join(td, "stdin.wasm")
    result = build(compiler, pkg, wasm, ["--target", "wasm32"])
    if result.returncode == 0:
        script = """
const assert = require('node:assert/strict');
const {WASI} = require('node:wasi');
const mod = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
const wasi = new WASI({version: 'preview1', returnOnExit: true});
const imports = wasi.getImportObject();
assert.deepEqual(WebAssembly.Module.imports(mod).map(x => x.name), ['fd_read']);
const read = imports.wasi_snapshot_preview1.fd_read;
let calls = 0;
imports.wasi_snapshot_preview1.fd_read = (...args) => ++calls === 1 ? 27 : read(...args);
assert.equal(wasi.start(new WebAssembly.Instance(mod, imports)), 0);
assert.ok(calls > 1);
"""
        result = subprocess.run([NODE, "--no-warnings", "-e", script, wasm], input=data,
                                capture_output=True, text=True, timeout=10)
    check(result.returncode == 0, "WASI stdin retries EINTR and preserves buffered lines, partial reads and EOF", result.stderr)


def test_static_reachability(compiler, td):
    # Omit a private array used only by an unreachable function. Later
    # retained arrays must still point to the correct data after compaction.
    pkg = make_pkg(td, "static_reach", """module static_reach.main
@align(64)
const DEAD: [U16; 32] = [0xdeadu16; 32]
fn unused(i: Int) -> U16 { DEAD[i] }
@align(128)
const LIVE: [Int; 2] = [13, 23]
@align(32)
pub const PUBLIC: [U16; 16] = [0xbeefu16; 16]
@section(".rodata.keep")
const PLACED: [U16; 16] = [0xcafeu16; 16]
trait Read { fn read(ref self) -> Int }
struct Index { i: Int }
impl Read for Index { fn read(ref self) -> Int { LIVE[self.i] } }
fn dispatch(x: dyn Read) -> Int { x.read() }
fn main() {
  let value = Index(i: 1)
  let callback: fn(dyn Read) -> Int = dispatch
  assert callback(ref value) == 23
}
""")
    for target in ("x86_64", "aarch64", "wasm32"):
        out = os.path.join(td, "static_reach-" + target)
        for mode in ("--release", "--no-opt"):
            result = build(compiler, pkg, out, ["--target", target, mode, "--strip"])
            label = f"{target} {mode} dead, public and sectioned arrays with live vtable reference"
            if result.returncode:
                check(False, label, result.stderr)
                continue
            data = Path(out).read_bytes()
            present = (b"\xad\xde" * 32 in data, b"\xef\xbe" * 16 in data, b"\xfe\xca" * 16 in data)
            if target == "wasm32":
                result = run_wasm_wasi(out)
            else:
                result = run_cmd([QEMU, out] if target == "aarch64" else [out])
            check(result.returncode == 0 and present == (mode == "--no-opt", True, True),
                  label, f"present={present} {result.stderr}")


def test_wasi_streams(compiler, td):
    src = """@forbid(unsafe)
module streams.main
use std.io (BufReader, BufWriter, StackBufWriter)
use std.rt (heap_live_count)

fn run() io fails IoError {
  var r = BufReader.with_capacity(0, 3usize)
  let original = "????".as_bytes()
  var dst = original
  assert r.read_until_into(0u8, inout dst)? == 4usize
  assert dst[0usize] == 120u8 && dst[3usize] == 0u8
  assert original.as_string() == "????"
  match r.read_until_into(0u8, inout dst) {
    .err(e) { assert e.code == 27 && dst.as_string() == "long" }
    .ok(_) { panic("expected limit") }
  }
  r.skip_until(0u8)?
  let tail = r.read_all_bytes_bounded(4usize)?
  assert tail.as_string() == "tail"
  r.close()
  assert r.as_raw_fd() == -1i32 && r.read_line().is_err()
  var borrowed = BufWriter.with_capacity(1, 8usize)
  borrowed.write_bytes(tail)?
  borrowed.write_prefix(dst, 2usize)?
  borrowed.write_int_line(-12)?
  borrowed.write_line("hello world")?
  borrowed.write_u64_line(U64.max)?
  borrowed.close()?
  assert borrowed.write("closed").is_err()
  // WASI gives the first preopened directory descriptor 3.
  var owned = BufReader.new(3)
  owned.close()
  owned.close()
  var w = StackBufWriter.new(4)
  w.write("abcdef")?
  match w.flush() {
    .err(e) { assert e.code == 6 && w.buffered() == 4usize }
    .ok(_) { panic("expected would block") }
  }
  w.flush()?
  w.write("!")?
  match w.close() {
    .err(e) { assert e.code == 8 }
    .ok(_) { panic("expected close error") }
  }
  w.close()?
  assert w.buffered() == 0usize && w.write("closed").is_err()
  var failing = BufWriter.new(5)
  failing.write("test")?
  match failing.close() {
    .err(e) { assert e.code == 6 }
    .ok(_) { panic("expected flush error") }
  }
  failing.close()?
  for fd in [6, 7] {
    var bad = BufWriter.new(fd)
    bad.write("bad count")?
    match bad.close() {
      .err(e) { assert e.code == 29 && bad.buffered() == 0usize }
      .ok(_) { panic("expected bad count") }
    }
  }
}

fn main() io {
  match run() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
}
"""
    path = os.path.join(td, "streams.wasm")
    script = """
const assert = require('node:assert/strict');
const {WASI} = require('node:wasi');
const mod = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
const dir = require('node:path').dirname(process.argv[1]);
const wasi = new WASI({version: 'preview1', returnOnExit: true, preopens: {'/test': dir}});
assert.deepEqual(WebAssembly.Module.imports(mod).map(x => x.name).sort(), ['fd_close', 'fd_read', 'fd_write']);
const imports = wasi.getImportObject();
const api = imports.wasi_snapshot_preview1;
const {fd_write, fd_close} = api;
const released = [], attempts = [];
let instance;
api.fd_close = fd => {
  released.push(fd);
  if (fd === 3) {
    assert.equal(fd_close(fd), 0);
    return 0;
  }
  return 8;
};
api.fd_write = (fd, iov, count, out) => {
  if (fd === 1 || fd === 2) return fd_write(fd, iov, count, out);
  assert.equal(count, 1);
  const mem = Buffer.from(instance.exports.memory.buffer);
  const ptr = mem.readUInt32LE(iov), len = mem.readUInt32LE(iov + 4);
  if (fd === 4) {
    attempts.push(mem.toString('utf8', ptr, ptr + len));
    if (attempts.length === 1) return 27; // EINTR
    if (attempts.length === 3) return 6; // EAGAIN after a short write
    mem.writeUInt32LE(attempts.length === 2 ? 2 : len, out);
    return 0;
  }
  if (fd === 5) return 6;
  mem.writeUInt32LE(fd === 6 ? 0 : len + 1, out);
  return 0;
};
instance = new WebAssembly.Instance(mod, imports);
assert.equal(wasi.start(instance), 0);
assert.deepEqual(released, [3, 4, 5, 6, 7]);
assert.deepEqual(attempts, ['abcdef', 'abcdef', 'cdef', 'cdef', '!']);
"""
    for writer in ("BufWriter", "StackBufWriter"):
        pkg = make_pkg(td, "streams", src.replace("StackBufWriter.new(4)", f"{writer}.new(4)"))
        for mode in ("--release", "--no-opt"):
            result = build(compiler, pkg, path, ["--target", "wasm32", mode])
            if result.returncode == 0:
                result = subprocess.run([NODE, "--no-warnings", "-e", script, path], input="xyz\0longer\0tail",
                                        capture_output=True, text=True, timeout=10)
            check(result.returncode == 0 and result.stdout == "taillo-12\nhello world\n18446744073709551615\n",
                  f"WASI {writer}, partial writes and descriptor ownership {mode}", result.stderr)


def test_wasm_reachability(compiler, td):
    # This export needs the callback, trait implementation, drop and handler.
    # Wasm folds the dead I/O branch even in a --no-opt build.
    # Enum tags share storage with intrinsic IDs. Exercise the full byte
    # range without pulling in any WASI imports from the constructors.
    variants = "\n".join(f"  v{i}(Int)" for i in range(256))
    calls = "\n".join(f"  let _ = Tag.v{i}(before)" for i in range(256))
    pkg = make_pkg(td, "reach", """use std.io (println, BufReader, BufWriter)
use std.time (sleep_ms)
use std.uuid (v4)

enum Tag {
""" + variants + """
}

trait Read { fn read(ref self) -> Int }
struct Guard { count: Box[Int] }
impl Read for Guard { fn read(ref self) -> Int { self.count.get() } }
impl Drop for Guard { fn drop(inout self) { self.count.set(self.count.get() + 1) } }
fn read(x: dyn Read) -> Int { x.read() }
fn guarded(counter: Box[Int]) -> Int {
  let g = Guard(count: counter)
  read(ref g)
}

effect Bonus { fn get() -> Int }
fn bonus() Bonus -> Int { perform Bonus.get() }

export "C" fn probe() io -> Int {
  if false { println("dead"); sleep_ms(1u64); let _ = v4() }
  if false {
    var reader = BufReader.new(3)
    reader.close()
    var writer = BufWriter.new(4)
    let _ = writer.close()
  }
  let counter = Box.new(4)
  let callback: fn(Box[Int]) -> Int = guarded
  let before = callback(counter)
""" + calls + """
  let value = Option.some(before)
  let extra = handle { bonus() } with Bonus { fn get(resume) { resume(3) * 2 } }
  assert value.unwrap_or(-1) == 4 && counter.get() == 5
  extra
}
""", kind="lib")
    path = os.path.join(td, "reach.wasm")
    script = """
const assert = require('node:assert/strict');
const mod = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
assert.deepEqual(WebAssembly.Module.imports(mod), []);
assert.equal(new WebAssembly.Instance(mod).exports.probe(), 6n);
"""
    for mode in ("--no-opt", "--release"):
        result = build(compiler, pkg, path, ["--target", "wasm32", mode])
        if result.returncode == 0:
            result = run_cmd([NODE, "-e", script, path])
        check(result.returncode == 0, f"Wasm reachable callbacks and effects without dead imports {mode}",
              result.stderr)


def test_wasi_clocks(compiler, td):
    src = """use std.log (Logger, LOG_INFO)
use std.time (now_unix_ms, now_unix_sec, monotonic_ns, sleep_ms)
use std.proc as proc
use std.rt (heap_alloc_count)
fn main() io {
  let count = heap_alloc_count()
  let wall = now_unix_ms()
  let seconds = now_unix_sec()
  assert seconds >= wall / 1000u64 && seconds <= wall / 1000u64 + 10u64
  let start = monotonic_ns()
  sleep_ms(2u64)
  proc.sleep_ms(3u64)
  assert monotonic_ns() - start >= 5000000u64
  assert proc.monotonic_ms() >= start / 1000000u64
  assert heap_alloc_count() == count
  let fields: Map[String, String] = Map.empty()
  Logger.new("clock", LOG_INFO).info("ready", ref fields)
}
"""
    path = os.path.join(td, "clocks.wasm")
    result = build(compiler, make_pkg(td, "clocks", src), path, ["--target", "wasm32"])
    before = time.time_ns() // 1_000_000
    if result.returncode == 0:
        result = run_wasm_wasi(path)
    after = time.time_ns() // 1_000_000
    try:
        record = json.loads(result.stderr)
    except ValueError:
        record = {}
    timestamp = record.get("ts")
    check(result.returncode == 0 and isinstance(timestamp, int) and before <= timestamp <= after
          and record == {"level": "INFO", "service": "clock", "msg": "ready", "ts": timestamp},
          "WASI clocks, allocation-free sleeps and a timestamped JSON log record", result.stderr)

    clock_src = """use std.time (now_unix_sec, now_unix_ms, monotonic_ns, monotonic_ms)
use std.io (read_line)
fn unused_input() io fails IoError -> Option[String] { read_line()? }
export "C" fn seconds() io -> U64 { now_unix_sec() }
export "C" fn wall_ms() io -> U64 { now_unix_ms() }
export "C" fn nanos() io -> U64 { monotonic_ns() }
export "C" fn millis() io -> U64 { monotonic_ms() }
"""
    clock_path = os.path.join(td, "read_clock.wasm")
    result = build(compiler, make_pkg(td, "read_clock", clock_src, kind="lib"),
                   clock_path, ["--target", "wasm32"])
    sleep_src = """use std.proc (sleep_ms)
export "C" fn wait_ms(ms: U64) io { sleep_ms(ms) }
"""
    sleep_path = os.path.join(td, "wait_clock.wasm")
    if result.returncode == 0:
        result = build(compiler, make_pkg(td, "wait_clock", sleep_src, kind="lib"),
                       sleep_path, ["--target", "wasm32"])
    if result.returncode == 0:
        result = run_cmd([NODE, "-e", """
const assert = require('node:assert/strict');
const fs = require('node:fs');
const moduleAt = path => new WebAssembly.Module(fs.readFileSync(path));
const imports = mod => WebAssembly.Module.imports(mod).map(x => x.module + '.' + x.name).sort();
const clockModule = moduleAt(process.argv[1]);
const sleepModule = moduleAt(process.argv[2]);
const prefix = 'wasi_snapshot_preview1.';
assert.deepEqual(imports(clockModule), [prefix + 'clock_time_get']);
assert.deepEqual(imports(sleepModule), [prefix + 'clock_time_get', prefix + 'poll_oneoff']);
let mem, now = 9876543210n, clockErr = 0;
const wall = (1n << 64n) - 1n;
function clock_time_get(id, precision, out) {
  assert.equal(precision, 1n);
  assert.equal(out % 8, 0);
  assert.ok(id === 0 || id === 1);
  mem.setBigUint64(out, id === 0 ? wall : now, true);
  return clockErr;
}
let e = new WebAssembly.Instance(clockModule, {wasi_snapshot_preview1: {clock_time_get}}).exports;
mem = new DataView(e.memory.buffer);
assert.equal(e.seconds(), wall / 1000000000n);
assert.equal(e.wall_ms(), wall / 1000000n);
assert.equal(e.nanos(), now);
assert.equal(e.millis(), now / 1000000n);
clockErr = 28;
assert.throws(() => e.seconds(), WebAssembly.RuntimeError);
clockErr = 0;
let polls = [], mode = 'retry';
function poll_oneoff(input, out, count, written) {
  assert.equal(input % 8, 0);
  assert.equal(out % 8, 0);
  assert.equal(count, 1);
  assert.equal(mem.getUint8(input + 8), 0);
  assert.equal(mem.getUint32(input + 16, true), 1);
  assert.equal(mem.getUint16(input + 40, true), 0);
  const ns = mem.getBigUint64(input + 24, true);
  polls.push(ns);
  if (mode === 'poll error') return 28;
  mem.setUint32(written, mode === 'no events' ? 0 : 1, true);
  mem.setUint8(out + 10, mode === 'wrong event' ? 1 : 0);
  let errno = mode === 'event error' ? 28 : 0;
  if (mode === 'retry' && polls.length <= 3) {
    now += 1000000n;
    if (polls.length === 1) return 27;
    if (polls.length === 2) errno = 27;
  } else {
    now += ns;
  }
  mem.setUint16(out + 8, errno, true);
  return 0;
}
e = new WebAssembly.Instance(sleepModule, {wasi_snapshot_preview1: {clock_time_get, poll_oneoff}}).exports;
mem = new DataView(e.memory.buffer);
e.wait_ms(0n);
assert.deepEqual(polls, []);
e.wait_ms(5n);
assert.deepEqual(polls, [5000000n, 4000000n, 3000000n, 2000000n]);
mode = 'success';
polls = [];
e.wait_ms(2147483648n);
assert.deepEqual(polls, [2147483647000000n, 1000000n]);
for (mode of ['poll error', 'event error', 'wrong event', 'no events']) {
  assert.throws(() => e.wait_ms(1n), WebAssembly.RuntimeError, mode);
}
""", clock_path, sleep_path])
    check(result.returncode == 0, "WASI import selection, clock units, interrupted waits and host errors",
          result.stderr)

    intrinsic_src = """use std.rt (wasi_clock_time_get)
fn main() io { var ns = 0u64; let out = unsafe { addr_of(ns) }; let _ = unsafe { wasi_clock_time_get(0u32, 1u64, out) } }
"""
    pkg = make_pkg(td, "clock_intrinsic", intrinsic_src)
    result = run_cmd([compiler, "check", pkg, "--target", "x86_64", "--human"])
    check(result.returncode != 0 and "wasi_clock_time_get" in result.stderr,
          "native targets diagnose the WASI-only clock intrinsic", result.stderr)
    for name, bad_call, code in [
        ("arity", "unsafe { wasi_clock_time_get(0u32) }", "E0601"),
        ("pointer", "unsafe { wasi_clock_time_get(0u32, 1u64, 4u32) }", "E0601"),
        ("unsafe", "wasi_clock_time_get(0u32, 1u64, out)", "E0801"),
    ]:
        src = intrinsic_src.replace("unsafe { wasi_clock_time_get(0u32, 1u64, out) }", bad_call)
        pkg = make_pkg(td, "clock_" + name, src)
        result = run_cmd([compiler, "check", pkg, "--target", "wasm32", "--human"])
        check(result.returncode != 0 and code in result.stderr,
              f"WASI clock intrinsic checks {name}", result.stderr)


def test_wasi_random(compiler, td):
    src = """use std.uuid (v4, v7)
use std.pqc (random_bytes)
use std.rt (heap_alloc_count, heap_live_count)
fn sample(n: USize) io fails IoError -> Unit {
  let b = random_bytes(n)?
  assert b.len() == n
}
fn main() io fails IoError -> Unit {
  let before = heap_alloc_count()
  let a = v4()
  let b = v7()
  assert a.version() == 4u8 && a.variant() == 2u8
  assert b.version() == 7u8 && b.variant() == 2u8 && b.timestamp_ms() > 0u64
  sample(0usize)?
  assert heap_alloc_count() == before
  sample(4097usize)?
  assert heap_alloc_count() == before + 1u64
  assert heap_live_count() == 0
}
"""
    check_target_program(compiler, td, "random_os", src, "stack UUIDs and direct OS random bytes")

    lib = """use std.uuid (v4, v7)
use std.pqc (random_bytes)
use std.rt (heap_live_count, to_u8)
export "C" fn four() io {
  let id = v4()
  assert id.hi == 0xf0f1f2f3f4f546f7u64 && id.lo == 0xb8f9fafbfcfdfeffu64
}
export "C" fn sample(n: USize) io -> Int {
  var result = 0
  match random_bytes(n) {
    .ok(b) {
      assert b.len() == n
      for i in 0usize..n { assert b[i] == to_u8((i + 240usize) & 255usize) }
    }
    .err(e) { result = e.code }
  }
  assert heap_live_count() == 0
  result
}
"""
    seven = """export "C" fn seven() io {
  let id = v7()
  assert id.hi == 0x0123456789ab76f7u64 && id.lo == 0xb8f9fafbfcfdfeffu64
}
"""
    paths = []
    for name, program in (("random_only", lib), ("random_clock", lib + seven)):
        paths.append(os.path.join(td, name + ".wasm"))
        result = build(compiler, make_pkg(td, name, program, kind="lib"), paths[-1],
                       ["--target", "wasm32", "--release"])
        if result.returncode != 0:
            break
    if result.returncode == 0:
        result = run_cmd([NODE, "-e", """
const assert = require('node:assert/strict');
const fs = require('node:fs');
const modules = process.argv.slice(1).map(p => new WebAssembly.Module(fs.readFileSync(p)));
const prefix = 'wasi_snapshot_preview1.';
const imports = mod => WebAssembly.Module.imports(mod).map(x => x.module + '.' + x.name).sort();
assert.deepEqual(imports(modules[0]), [prefix + 'random_get']);
assert.deepEqual(imports(modules[1]), [prefix + 'clock_time_get', prefix + 'random_get']);
let e, errors = [], reads = [];
function random_get(out, len) {
  reads.push(len);
  const dst = new Uint8Array(e.memory.buffer, out, len);
  for (let i = 0; i < len; i++) dst[i] = 240 + i;
  return errors.shift() ?? 0;
}
function clock_time_get(id, precision, out) {
  assert.equal(id, 0);
  new DataView(e.memory.buffer).setBigUint64(out, 0x0123456789abn * 1000000n, true);
  return 0;
}
const instantiate = mod => new WebAssembly.Instance(mod, {wasi_snapshot_preview1: {
  random_get, clock_time_get
}}).exports;
e = instantiate(modules[0]);
assert.equal(e.sample(0n), 0n);
assert.deepEqual(reads, []);
errors = [27, 27]; // WASI EINTR, twice
assert.equal(e.sample(4097n), 0n);
e.four();
assert.deepEqual(reads, [4097, 4097, 4097, 16]);
for (const code of [29, 65536, -1]) {
  errors = [code];
  assert.equal(e.sample(17n), BigInt(code >>> 0));
}
errors = [29];
assert.throws(() => e.four(), WebAssembly.RuntimeError);
e = instantiate(modules[1]);
e.seven();
errors = [65536];
assert.throws(() => e.seven(), WebAssembly.RuntimeError);
""", *paths])
    check(result.returncode == 0, "WASI entropy imports, byte order, retries and errors", result.stderr)

    call = "unsafe { wasi_random_get(out, 8u32) }"
    source = """use std.rt (wasi_random_get)
fn main() io { var buf = 0u64; let out = unsafe { addr_of(buf) }; let _ = CALL }
"""
    for name, target, program, code in (
        ("native", "x86_64", source.replace("CALL", call), "wasi_random_get"),
        ("arity", "wasm32", source.replace("CALL", call.replace(", 8u32", "")), "E0601"),
        ("pointer", "wasm32", source.replace("CALL", call.replace("out", "8u32")), "E0601"),
        ("length", "wasm32", source.replace("CALL", call.replace("8u32", "out")), "E0601"),
        ("unsafe", "wasm32", source.replace("CALL", "wasi_random_get(out, 8u32)"), "E0801"),
        ("io", "wasm32", source.replace("CALL", call).replace("main() io", "main()"), "E0801"),
    ):
        pkg = make_pkg(td, "entropy_" + name, program)
        result = run_cmd([compiler, "check", pkg, "--target", target, "--human"])
        check(result.returncode != 0 and code in result.stderr,
              f"WASI random_get intrinsic checks {name}", result.stderr)


def test_pool_portability(compiler, td):
    src = """@forbid(unsafe)
use pool (Pool, FrameBuffers)
fn main() io {
  var p: Pool[Int] = Pool.new(2usize)
  var h = p.insert(11) else panic("insert")
  let old = p.recycle(inout h, 13) else panic("recycle")
  let item = p.remove(h) else panic("remove")
  assert old == 11 && item == 13
  assert FrameBuffers.new(3usize, 16usize).capacity() == 3usize
}
"""
    pkg = Path(make_pkg(td, "portable_pool", src))
    (pkg / "sweat.json").write_text(json.dumps({
        "name": pkg.name, "entry": "src/main.swt",
        "dependencies": {"pool": {"path": str(Path(ROOT) / "packages/pool")}}
    }))
    for target in ("wasm32", "windows-x64", "macos-aarch64"):
        path = str(pkg / ("pool-" + target))
        flags = ["--target", target, "--release"]
        if target != "wasm32":
            flags.append("--desktop-runtime")
        result = build(compiler, str(pkg), path, flags)
        if target == "wasm32" and result.returncode == 0:
            result = run_wasm_wasi(path)
        check(result.returncode == 0, f"{target} pool and frame owners with OS entropy", result.stderr)


def core_string_conformance_program():
    source = [r"""module core_strings.main
use std.io (println)
use std.rt (f64_from_bits, heap_live_count, to_u32)
const TAIL: String = comptime "éXYZ".slice(2usize, 100usize)
const EMPTY: String = comptime "abc".slice(3usize, 1usize)
fn number(bits: U64) io {
  let value = f64_from_bits(bits)
  println(String.from_f64(value))
  println(String.from_f64_shortest(value))
}
fn main() io {
  assert String.from_f64_shortest(0.125 / 16.0) == "0.0078125"
  assert "".first().is_none()
  assert TAIL == "éXYZ".slice(2usize, 100usize) && TAIL == "XYZ"
  assert EMPTY == "abc".slice(3usize, 1usize) && EMPTY == ""
  assert "aé".slice(2usize, 3usize).first().unwrap_or('?') == '\u{fffd}'
  assert "😺".slice(0usize, 3usize).first().unwrap_or('?') == '\u{fffd}'
"""]
    for cp in [0, 0x7f, 0x80, 0x7ff, 0x800, 0x20ac, 0xd7ff, 0xe000, 0xffff, 0x10000, 0x1f63a, 0x10ffff]:
        source.append(f'  assert to_u32("\\u{{{cp:x}}}!".first().unwrap_or(\'?\')) == {cp}u32')
    source.append("""  for exp in 0u64..2048u64 {
    let bits = exp << 52u64
    number(bits)
    number(bits | 0x800fffffffffffffu64)
    number(bits | ((exp * 1099511628211u64) & 0xfffffffffffffu64))
  }""")
    bits_to_check = []
    for exp in range(2048):
        bits = exp << 52
        bits_to_check.extend((bits, bits | 0x800fffffffffffff, bits | ((exp * 1099511628211) & ((1 << 52) - 1))))
    # The two values near 2**50 end in .25 and .75 exactly. The shortest
    # decimals end in .2 and .8, testing nearest-even rounding both ways.
    # Include fixed rounding carries and changes of notation on either side.
    for v in (0.0078125, 0.9999995, 999999999.9999995, 2**50 + 0.25, 2**50 + 0.75,
              1e-4, 1e16, 1e23, 1.0000000000000002):
        mid = int.from_bytes(struct.pack(">d", v), "big")
        for bits in [mid - 1, mid, mid + 1, mid | (1 << 63)]:
            bits_to_check.append(bits)
            source.append(f"  number({bits}u64)")
    for bits in [1 << 63, 1, 2, 3, (1 << 52) - 1, 0x7fefffffffffffff, 0xfff0000000000000]:
        bits_to_check.append(bits)
        source.append(f"  number({bits}u64)")
    source.append("  assert heap_live_count() == 0u64\n}")
    expected = []
    for bits in bits_to_check:
        value, = struct.unpack(">d", bits.to_bytes(8, "big"))
        if value != value:
            expected.append("NaN")
        elif abs(value) == float("inf"):
            expected.append("-inf" if value < 0 else "inf")
        else:
            n, d = abs(value).as_integer_ratio()
            scaled = (2 * n * 1_000_000 + d) // (2 * d)
            prefix = "-" if bits >> 63 else ""
            expected.append(f"{prefix}{scaled // 1_000_000}.{scaled % 1_000_000:06d}")
        # Python repr uses the same exponent cutoffs but adds .0 to integers.
        expected.append("NaN" if value != value else repr(value).removesuffix(".0"))
    return "\n".join(source), expected


def json_conformance_program():
    controls = "".join(chr(i) for i in range(32))
    values = [None, True, False, 0, -(1 << 63), (1 << 63) - 1, 1 << 100,
              {controls: [controls, 'quotes " and backslash \\', 'é汉𝄞']}, [], {}]
    documents = [json.dumps(x, ensure_ascii=ascii_only) for x in values for ascii_only in (True, False)]
    # Cross the lazy object index boundary, then replace keys on either side.
    for width in (15, 16, 17, 96):
        fields = [f'"k{i}":{i}' for i in range(width)]
        fields += [r'"\u006b0":true', f'"k{width - 1}":null', '"extra":[false,[],{}]']
        documents.append("{" + ",".join(fields) + "}")
    documents += [json.dumps(list(range(512))), '{"nested":' + documents[-1] + '}',
                  r'"ascii prefix ending in \u00e9"', r'"prefix\u0000suffix"', '"café"']
    # Brackets and commas inside strings and empty containers inflate the
    # reservation estimate. Whitespace and nested values exercise growth.
    documents += [json.dumps([",[{\\" * 128, [], {}, "x"]),
                  json.dumps({",[{" * 32: [[]] * 65, "tail": {"n": 5}}),
                  "  " + json.dumps([[[i]] for i in range(65)])]
    rng = random.Random(7521)
    # Exercise the integer writer across the full signed range and digit boundaries.
    magnitudes = [10**p + offset for p in range(19) for offset in (-1, 0, 1)]
    documents.append(json.dumps(magnitudes + [-v for v in magnitudes] +
                                [rng.randrange(-(1 << 63), 1 << 63) for _ in range(64)]))
    for _ in range(96):
        coefficient = rng.randint(-(10 ** 17), 10 ** 17)
        documents.append(f'{{"decimal":[{coefficient}.{rng.randrange(1000):03}e{rng.randrange(-90, 91):+}]}}')
    documents += ['-0', '-0.000E-50', '1e400', '1E-400', ' -12.50e+3 \t', '"\\/\\b\\f"',
                  '[999999999999999999,1000000000000000000,9223372036854775808,-9223372036854775809]',
                  '[10000000000000000000,99999999999999999999,1.0,0e0,1e-0]',
                  '"\\u0000\\u007f\\u07ff\\u0800\\ud800\\udc00\\udbff\\udfff"']
    rejected = ["", "1.", "1e", "-.1", "00", "-01", "-00.1", "+0", "1e+", "1E-",
                "18446744073709551616x", "9223372036854775807.", "true false", "[]x", "[1,]", '"\\x"',
                "t", "tru", "frue", "fals", "false0", "nu", "nulls", "[nul]", "[trua]",
                '"\\uD800"', '"\\uDC00"', '"\\u000"', '"\\uD800\\u0000"']
    # Build an index over a reused prefix, then replace a decoded key
    # across a growth boundary with a nested object using its own index.
    fields = ",".join(f'"k{i}":{i}' for i in range(23))
    wide = "{" + fields + "}"
    repeated = "[" + wide + ",{" + fields + r',"\u006b0":' + wide + ',"k22":true}]'
    documents.append(repeated)
    # Repeated, shorter, and divergent prefixes on both sides of the object index.
    for width in (1, 8, 16, 17, 32):
        row = {f"field{i}": i for i in range(width)}
        prefix = dict(list(row.items())[:-1])
        documents.append(json.dumps([row, row, prefix, row, dict(prefix, suffix=True),
                                     {"different": 1}, row, dict(row, extra=False)]))
    documents += [r'[{"x":1},{"x":2,"\u0078":3}]', r'[{"":0,"n":{"α":1}},{"":2,"n":{"α":3}}]',
                  r'[{"a":"\n","b":"x"},{"a":"\t","b":true}]']
    rejected += ['[{"x":1},{"x":2,}]', '[{"x":1},{"x" 2}]', '[{"a":0},{"a":1,"b":}]',
                 r'[{"\u0022":1},{""":2}]', r'[{"\u005c":1},{"\":2}]']
    # Exercise each byte lane of the shared ASCII scan, including a final
    # partial word and a closing quote followed by more input.
    for size in range(8, 16):
        prefix = "a" * size
        documents.append(json.dumps([prefix, prefix + '"tail', prefix + "\\tail",
                                     prefix + "é漢字", prefix + "\nrest"], ensure_ascii=False))
        rejected.extend(['"' + prefix, '"' + prefix + r'\xinvalid"'])
        # The bytes C2 A2 DC 80 contain the low seven bits of a quote,
        # a backslash and a control. Keep real delimiters in every lane.
        mixed = "¢\u0700" * 4 + prefix
        documents.append(json.dumps([mixed, mixed + '"tail', {mixed: mixed + "\\tail"}],
                                    ensure_ascii=False))
    # Spilling short decoded strings must preserve escapes and UTF-8 on
    # either side of the split, including surrogate pairs and NUL.
    for size in (0, 30, 31, 32, 33, 64):
        prefix = "x" * size
        for ascii_only in (False, True):
            documents.append(json.dumps([prefix + "\n", prefix + "\0é", "\t" + prefix + "漢",
                                         "🙂" + prefix + "\\", prefix + "🙂\r"], ensure_ascii=ascii_only))
        rejected.extend(['"' + prefix + r'\n\x"', '"' + prefix + r'\uD800!"'])
    source = ["""module json_values.main
use std.json (JsonDoc, parse, parse_bounded, parse_unique_bounded, parse_unique_prefix, scan_number)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_usize)
fn scalar_array(raw: String) {
  let start = heap_alloc_count()
  let doc = parse_unique_bounded(raw, 1025usize) else { assert false; return }
  assert doc.arr_len(doc.root) == 1024usize
  // Storage grows geometrically. Neither direction needs per-token strings.
  assert heap_alloc_count() - start < 64u64
  let written = heap_alloc_count()
  assert doc.serialize() == raw
  assert heap_alloc_count() - written < 64u64
  match parse_bounded(raw, 1024usize) {
    .ok(_) { assert false }
    .err(message) { assert message == "JSON node limit exceeded" }
  }
}
fn roundtrip(raw: String) io {
  let doc = parse(raw) else { assert false; return }
  let encoded = doc.serialize()
  let exact = doc.serialize_bounded(encoded.len()) else { assert false; return }
  assert encoded == exact
  match doc.serialize_bounded(encoded.len() - 1usize) {
    .ok(_) { assert false }
    .err(_) {}
  }
  println(encoded)
}
fn invalid(raw: String) {
  let doc = parse(raw) else { return }
  let _ = doc
  assert false
}
fn duplicate(raw: String) {
  match parse_unique_bounded(raw, 64usize) {
    .ok(_) { assert false }
    .err(message) { assert message == "duplicate JSON object key" }
  }
}
fn retained_json() -> JsonDoc {
  // The concatenated input dies on return. Both keys and values must survive.
  let key = "start-" + "αβ"
  let raw = "{\\"" + key + "\\":\\"héllo\\",\\"\\":\\"\\",\\"nested\\":[\\"x\\\\ty\\"]}"
  parse_unique_bounded(raw, 5usize) else panic("valid object")
}
fn retained_prefix() -> JsonDoc {
  let raw = "xx " + "{\\"field\\":\\"héllo\\",\\"n\\":1.25},null"
  var pos = 2usize
  let d = parse_unique_prefix(raw, inout pos, 3usize, 1) else panic("valid prefix")
  assert raw.byte_at(pos) == 44u8
  d
}
fn string_boundaries() {
  let d = retained_json()
  assert d.serialize() == "{\\"start-αβ\\":\\"héllo\\",\\"\\":\\"\\",\\"nested\\":[\\"x\\\\ty\\"]}"
  assert retained_prefix().serialize() == "{\\"field\\":\\"héllo\\",\\"n\\":1.25}"
  // A truncated scalar before a closing quote cannot use later input.
  let raw = "\\"abcdefgh" + String.from_byte(0xe2u8) + "\\""
  let before = heap_alloc_count()
  match parse(raw) {
    .ok(_) { assert false }
    .err(message) { assert message == "invalid UTF-8 in JSON string" }
  }
  // Validate the unescaped span before allocating a decoded copy.
  assert heap_alloc_count() == before
  var pos = 2usize
  match parse_unique_prefix("x " + raw + ",0", inout pos, 1usize, 1) {
    .ok(_) { assert false }
    .err(message) { assert message == "invalid UTF-8 in JSON string" && pos == 2usize }
  }
  let bad = "{\\"abcdefg" + String.from_byte(0xc2u8) + "\\":null}"
  match parse_unique_bounded(bad, 2usize) {
    .ok(_) { assert false }
    .err(message) { assert message == "invalid UTF-8 in JSON string" }
  }
  let tail = String.from_byte(0x80u8) + "\\""
  for prefix in ["", "abcdefghijklmnopqrstuvwxyz0123456789"] {
    match parse("\\"" + prefix + "\\\\n" + tail) {
      .ok(_) { assert false }
      .err(message) { assert message == "invalid UTF-8 in JSON string" }
    }
  }
}
fn quoted_fields() {
  // Builders can contain raw bytes that the parser would reject.
  let bad = "tail" + String.from_byte(0xc2u8)
  for value in ["", "abcdefg", "abcdefgh", "a\\"b\\\\c", "x\\0y", "é漢", bad] {
    var d = JsonDoc.empty_object()
    let id = d.add_str(value)
    d.obj_set(d.root, value, id)
    let q = value.json_quote()
    let want = "{" + q + ":" + q + "}"
    let got = d.serialize_bounded(want.len()) else panic("exact quote limit")
    assert got == want
    for bound in [q.len() + 1usize, want.len() - 1usize] {
      match d.serialize_bounded(bound) {
        .ok(_) { assert false }
        .err(message) { assert message == "JSON output limit exceeded" }
      }
    }
  }
  var d = JsonDoc.empty_object()
  let raw = "é\\n\\t\\""
  let text = d.add_str(raw)
  d.root = text
  // The raw bytes fit, but the escaped string does not.
  let raw_limit = raw.len() + 2usize
  let before = heap_alloc_count()
  match d.serialize_bounded(raw_limit) {
    .ok(_) { assert false }
    .err(_) {}
  }
  assert heap_alloc_count() == before
  d.root = d.add_array()
  for _ in 0..128 { d.arr_push(d.root, text) }
  let expected = 1usize + 128usize * (raw.json_quote().len() + 1usize)
  let initial = heap_alloc_count()
  let result = d.serialize()
  assert result.len() == expected && heap_alloc_count() - initial < 16u64
}
fn indexed_keys(raw: String) {
  let start = heap_alloc_count()
  let doc = parse_unique_bounded(raw, 1025usize) else panic("wide object")
  // The parser owns one string per key. Only the bucket index and
  // document lists grow with the object.
  assert heap_alloc_count() - start < 1056u64
  assert doc.serialize() == raw
}
fn repeated_keys(raw: String) {
  let start = heap_alloc_count()
  var doc = parse_unique_bounded(raw, 225usize) else panic("records")
  // Each record keeps its own values. Repeated keys can share storage
  // even when a nested object or its list of values grows.
  assert heap_alloc_count() - start < 120u64
  assert doc.serialize() == raw
  let snapshot = doc
  let right = doc.pointer("/1") else panic("second record")
  let child = doc.pointer("/1/n") else panic("nested object")
  doc.nodes[to_usize(right)].keys[0usize] = "renamed"
  doc.nodes[to_usize(child)].keys[0usize] = "inner"
  let extra = doc.add_int(17)
  doc.obj_set(right, "extra", extra)
  assert doc.pointer("/0/a").is_some() && doc.pointer("/1/a").is_none()
  assert doc.pointer("/1/renamed").is_some() && doc.pointer("/2/renamed").is_none()
  assert doc.pointer("/0/n/x").is_some() && doc.pointer("/1/n/x").is_none()
  assert doc.pointer("/1/n/inner").is_some() && doc.pointer("/2/n/inner").is_none()
  assert doc.pointer("/1/extra").unwrap_or(-1) == extra && doc.pointer("/0/extra").is_none()
  assert snapshot.serialize() == raw
}
fn decimal_ranges() {
  let token = "x-1.25E+03" + String.from_byte(0u8) + "9"
  let initial = heap_alloc_count()
  let (frac, decimal) = scan_number(token, 1usize)
  assert frac == 10usize && decimal.is_none()
  let (huge, absent) = scan_number(token, USize.max)
  assert huge == USize.max && absent.is_none()
  let (top, largest) = scan_number("x9223372036854775807,", 1usize)
  let (bottom, smallest) = scan_number("x-9223372036854775808]", 1usize)
  assert top == 20usize && largest.unwrap_or(0) == Int.max
  assert bottom == 21usize && smallest.unwrap_or(0) == Int.min
  // Failed scans keep the supplied offset even after consuming a sign
  // or entering a fraction or exponent. A genuine zero still has a value.
  for bad in ["x-", "x-00", "x0.", "x1e+", "x-3.14E-"] {
    let (same, missing) = scan_number(bad, 1usize)
    assert same == 1usize && missing.is_none()
  }
  let (zero_end, zero) = scan_number("x-0,", 1usize)
  assert zero_end == 3usize && zero.unwrap_or(1) == 0
  // Consume all digits, even if the low 64 bits alone would fit in Int.
  for wide in ["9223372036854775808", "-9223372036854775809", "18446744073709551616",
               "-18446744073709551617", "340282366920938463463374607431768211457"] {
    let (end, value) = scan_number(wide, 0usize)
    assert end == wide.len() && value.is_none()
  }
  assert heap_alloc_count() == initial
  let signed = "x-9223372036854775808,+42;"
  assert signed.parse_int_range(1usize, 21usize).unwrap_or(0) == Int.min
  assert signed.parse_int_range(22usize, 25usize).unwrap_or(0) == 42
  assert signed.parse_int_range(1usize, 2usize).is_none()
  assert signed.parse_int_range(2usize, 21usize).is_none()
  assert signed.parse_int_range(1usize, 22usize).is_none()
  assert signed.parse_int_range(0usize, 0usize).is_none()
  assert signed.parse_int_range(2usize, 1usize).is_none()
  assert signed.parse_int_range(22usize, 999usize).is_none()
  assert "x9223372036854775807".parse_int_range(1usize, 20usize).unwrap_or(0) == Int.max
  assert "x-9223372036854775809".parse_int_range(1usize, 21usize).is_none()
  let padded = "0000000000000000000000"
  assert (padded + "-1").parse_int().is_none()
  assert ("-" + padded + "9223372036854775808").parse_int().unwrap_or(0) == Int.min
  assert (padded + "18446744073709551615").parse_u64().unwrap_or(0u64) == U64.max
  assert (padded + "18446744073709551616").parse_u64().is_none()
  // Distinct weights in the eight- and four-byte groups, at an odd offset.
  let digits = "901827364550"
  let framed = "x" + digits + "!"
  let before = heap_alloc_count()
  assert framed.parse_int_range(1usize, 13usize).unwrap_or(0) == 901827364550
  assert framed.parse_u64_range(1usize, 13usize).unwrap_or(0u64) == 901827364550u64
  assert heap_alloc_count() == before
  for i in 0usize..digits.len() {
    for byte in [0u8, 47u8, 58u8, 127u8, 128u8, 255u8] {
      let bad = digits.slice(0usize, i) + String.from_byte(byte) + digits.slice(i + 1usize, digits.len())
      assert bad.parse_int().is_none() && bad.parse_u64().is_none()
    }
  }
}
fn json_limits() {
  // Parse consecutive values from the same backing text. The delimiter
  // belongs to the caller. A failed read never advances the cursor.
  let stream = "xx [1] , {\\"k\\":2}  "
  var pos = 2usize
  let head = parse_unique_prefix(stream, inout pos, 2usize, 127) else panic("prefix")
  assert pos == 7usize && head.serialize() == "[1]"
  pos += 1usize
  let tail = parse_unique_prefix(stream, inout pos, 2usize, 0) else panic("suffix")
  assert pos == stream.len() && tail.serialize() == "{\\"k\\":2}"
  match parse_unique_prefix(stream, inout pos, 1usize, 0) {
    .ok(_) { assert false }
    .err(_) { assert pos == stream.len() }
  }
  pos = 1usize
  let leaf = parse_unique_prefix("[42]", inout pos, 1usize, 128) else panic("scalar leaf")
  assert pos == 3usize && leaf.as_int(leaf.root).unwrap_or(-1) == 42
  for depth in [-1, 128, 129] {
    pos = 2usize
    match parse_unique_prefix(stream, inout pos, 2usize, depth) {
      .ok(_) { assert false }
      .err(_) { assert pos == 2usize }
    }
  }
  pos = USize.max
  match parse_unique_prefix(stream, inout pos, 2usize, 1) {
    .ok(_) { assert false }
    .err(_) { assert pos == USize.max }
  }
  pos = 2usize
  match parse_unique_prefix(stream, inout pos, 1usize, 1) {
    .ok(_) { assert false }
    .err(msg) { assert pos == 2usize && msg == "JSON node limit exceeded" }
  }
  let dup = "x {\\"a\\":0,\\"\\\\u0061\\":1},false"
  match parse_unique_prefix(dup, inout pos, 3usize, 1) {
    .ok(_) { assert false }
    .err(msg) { assert pos == 2usize && msg == "duplicate JSON object key" }
  }
  invalid(stream.slice(2usize, stream.len()))
  // The duplicate value is replaced, but its original node still occupies space.
  let raw = "{\\"a\\":[0],\\"a\\":true}"
  match parse_bounded(raw, 3usize) {
    .ok(_) { assert false }
    .err(_) {}
  }
  let doc = parse_bounded(raw, 4usize) else { assert false; return }
  assert doc.serialize() == "{\\"a\\":true}"
  duplicate(raw)
  let separate = parse_unique_bounded("[{\\"a\\":0},{\\"a\\":1}]", 5usize) else { assert false; return }
  assert separate.arr_len(separate.root) == 2usize
  match parse_unique_bounded("[1,2]", 2usize) {
    .ok(_) { assert false }
    .err(message) { assert message == "JSON node limit exceeded" }
  }
  match parse_bounded("null", 0usize) {
    .ok(_) { assert false }
    .err(_) {}
  }
  var d = JsonDoc.empty_object()
  let a = d.add_array()
  let b = d.add_array()
  d.root = a
  d.arr_push(a, b)
  d.arr_push(a, b)
  d.arr_push(b, a)
  d.arr_push(b, b)
  assert d.serialize() == "[[null,null],[null,null]]"
  assert d.serialize_node(-1) == "null"
  d.arr_push(a, 999)
  assert d.serialize() == "[[null,null],[null,null],null]"
  // A shared subtree expands exponentially. The byte limit stops the walk.
  var prev = d.add_null()
  for _ in 0usize..40usize {
    let next = d.add_array()
    d.arr_push(next, prev)
    d.arr_push(next, prev)
    prev = next
  }
  d.root = prev
  match d.serialize_bounded(128usize) {
    .ok(_) { assert false }
    .err(_) {}
  }
  var deep = JsonDoc.empty_object()
  deep.root = deep.add_array()
  prev = deep.root
  for _ in 0usize..128usize {
    let next = deep.add_array()
    deep.arr_push(prev, next)
    prev = next
  }
  // Containers stop at depth 128. A scalar leaf there still fits.
  let text = deep.serialize()
  assert text.len() == 260usize
  let check = parse(text) else { assert false; return }
  assert check.serialize() == text
}
fn pointers() {
  let raw = "{\\"list\\":[{\\"x\\":123},null],\\"\\":1,\\"a/b\\":2,\\"~\\":3,\\"~1\\":4,\\"00\\":5,\\"é\\":6,\\"~2\\":7,\\"é/~\\":8}"
  let d = parse(raw) else { assert false; return }
  let allocations = heap_alloc_count()
  assert d.pointer("").unwrap_or(-1) == d.root
  let x = d.pointer("/list/0/x") else { assert false; return }
  assert d.as_int(x).unwrap_or(-1) == 123
  assert d.pointer("/list/1").is_some()
  assert d.pointer("/list/2").is_none() && d.pointer("/missing").is_none()
  assert heap_alloc_count() == allocations
  assert d.pointer("list").is_none() && d.pointer("#/list").is_none()
  assert d.pointer("/list/").is_none() && d.pointer("/list/-").is_none()
  assert d.pointer("/list/00").is_none() && d.pointer("/list/+1").is_none()
  assert d.pointer("/list/-0").is_none() && d.pointer("/list/ 1").is_none()
  assert d.pointer("/list/4294967296").is_none()
  assert d.pointer("/list/18446744073709551615").is_none()
  assert d.pointer("/list/18446744073709551616").is_none()
  assert d.pointer("/list/1/x").is_none() && d.pointer("/list/0/x/0").is_none()
  assert d.pointer("/~").is_none() && d.pointer("/~2").is_none()
  assert d.pointer("/é").is_none()
  assert d.pointer("/a%2Fb").is_none()
  var expected = 0
  for path in ["/", "/a~1b", "/~0", "/~01", "/00", "/é", "/~02", "/é~1~0"] {
    expected += 1
    let id = d.pointer(path) else { assert false; return }
    assert d.as_int(id).unwrap_or(-1) == expected
  }
  var malformed = JsonDoc.empty_object()
  malformed.obj_set(malformed.root, "x", -1)
  assert malformed.pointer("/x").is_none()
  malformed.root = 999
  assert malformed.pointer("").is_none()
}
fn builder() io {
  var d = JsonDoc.empty_object()
  let a = d.add_array()
  let t = d.add_bool(true)
  let i = d.add_int(-42)
  let s = d.add_str("hello")
  let z = d.add_null()
  d.obj_set(d.root, "a", a)
  d.arr_push(a, t)
  d.arr_push(a, i)
  d.arr_push(a, s)
  d.arr_push(a, z)
  assert d.obj_get(d.root, "a").unwrap_or(-1) == a && d.arr_len(a) == 4usize
  assert d.arr_get(a, 1usize).unwrap_or(-1) == i && d.as_bool(t).unwrap_or(false)
  assert d.as_int(i).unwrap_or(0) == -42 && d.as_str(s).unwrap_or("") == "hello"
  assert d.as_int(t).is_none() && d.as_str(i).is_none() && d.as_bool(s).is_none()
  assert d.obj_get(d.root, "absent").is_none() && d.obj_get(a, "a").is_none()
  assert d.as_number_text(i).unwrap_or("") == "-42"
  let n = parse("42.00e-60") else { assert false; return }
  assert n.as_number_text(n.root).unwrap_or("") == "42.00e-60"
  assert n.as_u64(n.root).is_none() && d.as_u64(i).is_none() && d.as_u64(s).is_none()
  let big = parse("18446744073709551615") else { assert false; return }
  assert big.as_u64(big.root).unwrap_or(0u64) == 0xffffffffffffffffu64
  let over = parse("18446744073709551616") else { assert false; return }
  assert over.as_u64(over.root).is_none()
  let small = parse("17") else { assert false; return }
  assert small.as_u64(small.root).unwrap_or(0u64) == 17u64
  assert "000123".parse_u64().unwrap_or(0u64) == 123u64
  assert "".parse_u64().is_none() && "-1".parse_u64().is_none()
  assert "+1".parse_u64().is_none() && " 1".parse_u64().is_none()
  assert "184467440737095516150".parse_u64().is_none()
  println(d.serialize())
  let snapshot = d
  d.arr_push(a, i)
  d.obj_set(d.root, "a", i)
  d.obj_set(d.root, "new", s)
  assert snapshot.arr_len(a) == 4usize && d.arr_len(a) == 5usize
  assert snapshot.obj_get(snapshot.root, "a").unwrap_or(-1) == a
  assert snapshot.obj_get(snapshot.root, "new").is_none()
  assert d.obj_get(d.root, "a").unwrap_or(-1) == i
}
fn main() io {
  decimal_ranges()
  json_limits()
  string_boundaries()
  quoted_fields()
  pointers()
  builder()"""]
    source.extend(f"  roundtrip({json.dumps(s, ensure_ascii=False)})" for s in documents)
    scalars = json.dumps([True, False, None, -1234] * 256, separators=(",", ":"))
    source.append(f"  scalar_array({json.dumps(scalars)})")
    wide = json.dumps({f"k{i}": i for i in range(1024)}, separators=(",", ":"))
    source.append(f"  indexed_keys({json.dumps(wide)})")
    source.extend(f"  invalid({json.dumps(s)})" for s in rejected)
    rows = [{"a": i, "b": False, "c": i, "n": {"x": 2, "y": 3}} for i in range(32)]
    records = json.dumps(rows, separators=(",", ":"))
    source.append(f"  repeated_keys({json.dumps(records)})")
    source.append(r'  invalid("[{\"\\u0001\":0},{\"" + String.from_byte(1u8) + "\":1}]")')
    source.append(r'  duplicate("[{\"x\":1},{\"x\":2,\"\\u0078\":3}]")')
    # Exercise decoded duplicate keys in both the small and indexed object paths.
    for count in (0, 15, 16, 30):
        fields = "".join(f'"k{i}":{i},' for i in range(count))
        duplicate = '[{' + fields + r'"a":1,"\u0061":2}]'
        source.append(f"  duplicate({json.dumps(duplicate)})")
    source.extend([r'  invalid("\"" + String.from_byte(1u8) + "\"")',
                   r'  invalid("\"" + String.from_byte(255u8) + "\"")',
                   r'  invalid("\"long ASCII prefix" + String.from_byte(255u8) + "\"")',
                   r'  invalid("\"éabcdefghi" + String.from_byte(1u8) + "01234567\"")',
                   r'  invalid("\"éabcdefghi" + String.from_byte(0x80u8) + "01234567\"")',
                   '  assert heap_live_count() == 0u64', '}'])
    expected = [{"a": [True, -42, "hello", None]}, *(json.loads(s, parse_float=Decimal) for s in documents)]
    return "\n".join(source) + "\n", expected


def aarch64_encoding_cases():
    for dst, lhs, rhs in [(0, 1, 2), (17, 28, 6), (30, 23, 17), (7, 0, 30)]:
        for width in ("s", "d"):
            for op in ("fadd", "fsub", "fmul", "fdiv"):
                yield f"{op}_{width}", (dst, lhs, rhs), f"{op} {width}{dst},{width}{lhs},{width}{rhs}"
            yield f"fcmp_{width}", (dst, lhs), f"fcmp {width}{dst},{width}{lhs}"
        for op in ("fadd", "fmul", "fmla"):
            yield f"{op}_v2d", (dst, lhs, rhs), f"{op} v{dst}.2d,v{lhs}.2d,v{rhs}.2d"
        for name, instruction in [
            ("dup_v2d_d0", f"dup v{dst}.2d,v{lhs}.d[0]"),
            ("faddp_d", f"faddp d{dst},v{lhs}.2d"),
            ("scvtf_dx", f"scvtf d{dst},x{lhs}"), ("fcvtzs_xd", f"fcvtzs x{dst},d{lhs}"),
            ("fmov_sw", f"fmov s{dst},w{lhs}"), ("fmov_ws", f"fmov w{dst},s{lhs}"),
            ("fcvt_ds", f"fcvt d{dst},s{lhs}"), ("fcvt_sd", f"fcvt s{dst},d{lhs}"),
            ("fmov_d_rr", f"fmov d{dst},d{lhs}"), ("sxtb", f"sxtb x{dst},w{lhs}"),
            ("uxth", f"uxth w{dst},w{lhs}"), ("rev16_32", f"rev16 w{dst},w{lhs}"),
        ]:
            yield name, (dst, lhs), instruction
        yield "movi_v2d_zero", (dst,), f"movi v{dst}.2d,#0"
        for op in ("ldar", "stlr", "ldaxr"):
            yield f"{op}64", (dst, lhs), f"{op} x{dst},[x{lhs}]"
        yield "stlxr64", (dst, lhs, rhs), f"stlxr w{dst},x{lhs},[x{rhs}]"
        for slots in (-64, -1, 0, 2, 63):
            args = (dst, lhs, rhs, f"{slots}i32")
            pair = f"x{dst},x{lhs}"
            offset, post = f"[x{rhs},#{slots * 8}]", f"[x{rhs}],#{slots * 8}"
            for op in ("ldp", "stp"):
                yield f"{op}_off", args, f"{op} {pair},{offset}"
                yield f"{op}_post", args, f"{op} {pair},{post}"
            yield "stp_pre", args, f"stp {pair},{offset}!"
            yield "stp_d_pre", args, f"stp d{dst},d{lhs},{offset}!"
            yield "ldp_d_post", args, f"ldp d{dst},d{lhs},{post}"
            for op in ("ldp", "stp"):
                yield f"{op}_q_post", args, f"{op} q{dst},q{lhs},[x{rhs}],#{slots * 16}"
        # Unscaled byte displacements and the first and last large scaled offsets.
        for name, suffix, reg, size in [
            ("64", "", "x", 8), ("32", "", "w", 4), ("_d", "", "d", 8),
            ("h", "h", "w", 2), ("b", "b", "w", 1),
            ("sw", "sw", "x", 4), ("sh", "sh", "x", 2), ("sb", "sb", "x", 1),
        ]:
            for op in (("ld",) if suffix.startswith("s") else ("ld", "st")):
                for offset in (-256, -1, 0, 255, 256, 4095 * size):
                    mnemonic = op + ("ur" if offset < 256 else "r") + suffix
                    yield op + "r" + name, (dst, lhs, f"{offset}i32"), f"{mnemonic} {reg}{dst},[x{lhs},#{offset}]"
        for offset in (-256, -1, 0, 255):
            args = (dst, lhs, f"{offset}i32")
            for op in ("ldr", "str"):
                post = f"[x{lhs}],#{offset}"
                yield f"{op}b_post", args, f"{op}b w{dst},{post}"
                yield f"{op}64_post", args, f"{op} x{dst},{post}"
                yield f"{op}_q_post", args, f"{op} q{dst},{post}"
        for shift in (1, 16, 31):
            yield "asr32_imm", (dst, lhs, shift), f"asr w{dst},w{lhs},#{shift}"
        for imm in (0, 255, 4095):
            yield "cmp32_imm", (dst, imm), f"cmp w{dst},#{imm}"
        for hint in ("pldl1keep", "pstl1keep"):
            yield f"prfm_{hint}", (dst,), f"prfm {hint},[x{dst}]"
        for width, reg in [(32, "w"), (64, "x")]:
            for op in ("clz", "rbit", "rev"):
                yield f"{op}{width}", (dst, lhs), f"{op} {reg}{dst},{reg}{lhs}"
            yield f"rorv{width}", (dst, lhs, rhs), f"rorv {reg}{dst},{reg}{lhs},{reg}{rhs}"
        for op in ("ldr", "str"):
            for offset in (0, 16, 4096, 65520):
                yield f"{op}_q", (dst, lhs, offset), f"{op} q{dst},[x{lhs},#{offset}]"
    # Unaligned, too negative, and past imm12 must compute the complete address.
    yield "str64", (22, 29, "257i32"), "add x16,x29,#257\nstur x22,[x16]"
    yield "ldrsh", (30, 31, "-257i32"), "sub x16,sp,#257\nldursh x30,[x16]"
    yield "ldr32", (0, 31, "16388i32"), "add x16,sp,#4,lsl #12\nldr w0,[x16,#4]"
    yield "str_d", (17, 29, "-4104i32"), "sub x16,x29,#2,lsl #12\nstr d17,[x16,#4088]"
    yield "ldr64", (12, 29, "4097i32"), "add x16,x29,#1,lsl #12\nadd x16,x16,#1\nldur x12,[x16]"
    yield "lea_disp", (16, 31, "-2147483648i32"), "movz x17,#32768,lsl #16\nsub x16,sp,x17,uxtx"
    # A store value in X16 must not be clobbered by the address scratch.
    yield "str64", (16, 29, "257i32"), "add x17,x29,#257\nstur x16,[x17]"
    yield "str64", (16, 29, "-4104i32"), "sub x17,x29,#2,lsl #12\nstr x16,[x17,#4088]"
    yield "strb", (16, 31, "-257i32"), "sub x17,sp,#257\nsturb w16,[x17]"


def x86_encoding_cases():
    # Register numbers 1, 6, 9 and 14 exercise legacy and REX encodings.
    for dst, names, src in [
        (1, ("cl", "cx", "ecx", "rcx"), (4, "esp", "rsp")),
        (6, ("sil", "si", "esi", "rsi"), (2, "edx", "rdx")),
        (9, ("r9b", "r9w", "r9d", "r9"), (15, "r15d", "r15")),
        (14, ("r14b", "r14w", "r14d", "r14"), (7, "edi", "rdi")),
    ]:
        for width, reg in zip((8, 16, 32, 64), names):
            for op in ("rol", "ror"):
                for count in (3, 7):
                    yield f"{op}{width}_ri", (dst, f"{count}u8"), f"{op} {reg},{count}"
        for width, reg, other in zip((32, 64), names[2:], src[1:]):
            for op in ("bsr", "bsf"):
                yield f"{op}{width}_rr", (dst, src[0]), f"{op} {reg},{other}"
        for op in ("inc", "dec", "not"):
            yield f"{op}_r", (dst,), f"{op} {names[3]}"
        yield "popcnt64_rr", (dst, src[0]), f"popcnt {names[3]},{src[2]}"
        yield "popcnt32_rr", (dst, src[0]), f"popcnt {names[2]},{src[1]}"
        yield "neg32_r", (dst,), f"neg {names[2]}"
        yield "movsx_r64_r8", (src[0], dst), f"movsx {src[2]},{names[0]}"
        for width, reg in zip((8, 16), names):
            for op in ("rol", "ror"):
                yield f"{op}{width}_cl", (dst,), f"{op} {reg},cl"
        for op in ("addsd", "subsd", "mulsd", "divsd", "addss", "subss", "mulss", "divss",
                   "ucomiss", "cvtsd2ss", "cvtss2sd", "xorpd", "movss", "movsd",
                   "psubb", "psadbw", "pminub", "pmaxub", "pcmpeqb", "por", "pandn"):
            yield f"{op}_rr", (dst, src[0]), f"{op} xmm{dst},xmm{src[0]}"
        yield "movd_xr", (dst, src[0]), f"movd xmm{dst},{src[1]}"
        yield "movd_rx", (dst, src[0]), f"movd {names[2]},xmm{src[0]}"
        yield "cvtsi2sd_xr", (dst, src[0]), f"cvtsi2sd xmm{dst},{src[2]}"
        yield "cvttsd2si_rx", (dst, src[0]), f"cvttsd2si {names[3]},xmm{src[0]}"
    for dst, lhs, rhs in [(0, 1, 2), (8, 9, 15), (15, 12, 8), (3, 11, 1)]:
        for op, name in [("vpxor", "vpxor_ymm"), ("vpcmpeqb", "vpcmpeqb_y"),
                         ("vmulpd", "vmulpd_y"), ("vfmadd231pd", "vfmadd231pd_y")]:
            yield name, (dst, lhs, rhs), f"{op} ymm{dst},ymm{lhs},ymm{rhs}"
    for dst, lhs, rhs in [(0, 1, 2), (8, 7, 15), (17, 4, 30), (15, 22, 3), (31, 30, 29)]:
        for op in ("vmulpd", "vfmadd231pd", "vaddpd", "vpxord"):
            yield f"{op}_z", (dst, lhs, rhs), f"{op} zmm{dst},zmm{lhs},zmm{rhs}"
        for offset in (-8256, -8192, -64, 0, 63, 8128, 8192):
            yield "vmulpd_zm", (dst, lhs, 12, f"{offset}i32"), f"vmulpd zmm{dst},zmm{lhs},[r12{offset:+d}]"


def check_argument_access(compiler, td):
    package = make_pkg(td, "arguments", """module arguments.main
use std.env (ArgView, arg_at, arg_count, arg_view, args)
use std.rt (heap_live_count, heap_alloc_count, to_int)

fn byte_sum(ref text: ArgView) -> Int {
  var total = 0
  var i = 0
  while i < text.size {
    total += text[i]
    i += 1
  }
  var other = 0
  for j in 0..text.size { other += text[j] }
  assert other == total
  var through_copy = 0
  for byte in text { through_copy += byte }
  assert through_copy == total
  total
}

@inline(never)
fn prefixes(view: ArgView) -> Int {
  let s = view.to_string()
  var a = 0
  for i in 0usize..s.len() - 1usize { a += to_int(s.byte_at(i)) }
  let copy = view
  var b = 0
  var j = 0usize
  while j < copy.len() - 1usize {
    b += to_int(copy.byte_at(j))
    j += 1usize
  }
  var c = 0
  for k in 0..view.size - 1 { c += view[k] }
  assert a == b && b == c
  a
}

@inline(never)
fn first_repeat(view: ArgView) -> Int {
  var seen = [0; 256]
  for i in view.size {
    let byte = view[i]
    if seen[byte] != 0 { return i }
    seen[byte] = 1
  }
  -1
}

@inline(never)
fn neighbors(view: ArgView, mode: Int) -> Int {
  var total = 0
  if mode == 1 {
    for i in 2..view.size - 1 { total += view[i - 3] }
  } else if mode == 2 {
    for i in 2..view.size - 1 { total += view[i + 2] }
  } else if mode == 3 {
    for i in 2usize..view.len() { total += to_int(view.byte_at(i - 3usize)) }
  } else {
    for i in 2..view.size - 1 { total += view[i - 2] * 3 + view[i + 1] }
    let s = view.to_string()
    for i in 2usize..s.len() - 1usize { total += to_int(s.byte_at(i - 2usize)) }
    var j = 0usize
    while j < view.len() - 1usize {
      total += to_int(view.byte_at(j + 1usize))
      j += 1usize
    }
    for i in 257..view.size - 257 { total += view[i - 257] + view[i + 257] }
  }
  total
}

fn check_bytes(view: ArgView) {
  let before = heap_alloc_count()
  var i = 0
  var cursor = view
  for b in cursor {
    assert b == view[i]
    i += 1
    // The loop owns its copy even when the source advances independently.
    assert cursor.next().unwrap_or(-1) == b
  }
  assert i == view.size && cursor.is_empty()
  assert cursor.next().is_none() && cursor.next().is_none()
  cursor = view
  for b in inout cursor {
    assert b == view[0]
    break
  }
  var j = if view.is_empty() { 0 } else { 1 }
  for b in inout cursor {
    assert b == view[j]
    j += 1
  }
  assert cursor.next().is_none() && j == view.size
  assert heap_alloc_count() == before
}

fn verify() io {
  let all = args()
  assert all.len() == 10usize && arg_count() == all.len()
  let retained = arg_at(3usize) else panic("missing")
  for i in 0usize..all.len() {
    let value = arg_at(i) else panic("argument")
    assert value == all[i]
    let view = arg_view(i) else panic("missing view")
    assert view.len() == value.len() && view.is_empty() == value.is_empty()
    assert view.size == to_int(value.len()) && view.to_string() == value
    assert view.get(view.len()).is_none()
    check_bytes(view)
    var sum = 0
    for j in 0usize..view.len() {
      assert view.byte_at(j) == value.byte_at(j)
      assert (view.get(j) else panic("missing byte")) == value.byte_at(j)
      assert view[to_int(j)] == to_int(value.byte_at(j))
      sum += to_int(value.byte_at(j))
    }
    assert sum == byte_sum(view)
  }
  assert retained == "café🍵"
  assert arg_at(1usize).unwrap_or("missing") == ""
  assert arg_at(4usize).unwrap_or("") == "--"
  assert arg_at(10usize).is_none()
  assert arg_at(0xffffffffffffffffusize).is_none()
  let before = heap_alloc_count()
  assert arg_view(arg_count()).is_none() && arg_view(USize.max).is_none()
  let empty = arg_view(1usize) else panic("empty")
  assert empty.is_empty && empty.parse_int().is_none() && empty.parse_u64().is_none()
  let spaced = arg_view(2usize) else panic("spaces")
  assert spaced.parse_int().is_none() && spaced.parse_u64().is_none()
  assert spaced.subslice(2usize, USize.max).parse_int().unwrap_or(-1) == 4
  let text = arg_view(3usize) else panic("UTF-8")
  let part = text.subslice(3usize, 9usize)
  assert part.size == 6 && part[0] == 195 && part[1] == 169
  check_bytes(part)
  assert part.subslice(6usize, 6usize).is_empty()
  assert part.subslice(USize.max, 0usize).is_empty()
  let low = arg_view(5usize) else panic("min")
  let high = arg_view(6usize) else panic("max")
  let umax = arg_view(7usize) else panic("unsigned")
  let overflow = arg_view(8usize) else panic("overflow")
  let digits = arg_view(9usize) else panic("leading zeros")
  assert low.parse_int().unwrap_or(0) == Int.min && low.parse_u64().is_none()
  assert high.parse_int().unwrap_or(0) == Int.max && high.parse_u64().is_none()
  assert umax.parse_int().is_none() && umax.parse_u64().unwrap_or(0u64) == U64.max
  assert overflow.parse_int().is_none() && overflow.parse_u64().is_none()
  assert digits.parse_int().unwrap_or(-1) == 42 && digits.parse_u64().unwrap_or(0u64) == 42u64
  assert heap_alloc_count() == before
  assert part.subslice(2usize, USize.max).to_string() == "🍵"
}

fn main() io {
  if arg_count() == 2usize {
    let view = arg_view(1usize) else panic("missing")
    let a = prefixes(view)
    assert a == byte_sum(view) - view[view.size - 1]
    let expected = if view.size < 2 { -1 } else { 1 }
    assert first_repeat(view) == expected
    return
  }
  if arg_count() == 3usize {
    let view = arg_view(1usize) else panic("missing")
    let index = arg_view(2usize) else panic("missing index")
    let _ = view[index.parse_int().unwrap_or(0)]
    return
  }
  if arg_count() == 4usize {
    let view = arg_view(1usize) else panic("missing")
    let mode = arg_view(2usize) else panic("missing mode")
    let expected = arg_view(3usize) else panic("missing result")
    assert neighbors(view, mode.parse_int().unwrap_or(-1)) == expected.parse_int().unwrap_or(-1)
    return
  }
  let live = heap_live_count()
  verify()
  assert heap_live_count() == live
}
""")
    for target, runner in (("x86_64-linux", []), ("aarch64-linux", [QEMU])):
        for mode in ("--release", "--no-opt"):
            label = f"argument access {target} {mode}"
            exe = os.path.join(td, f"arguments-{target}{mode}")
            result = build(compiler, package, exe, [
                "--target", target, mode, "--strip", "--verify-codegen", "--forbid-unsafe",
                "--features", "leak-check",
            ])
            check(result.returncode == 0, f"{label} builds", result.stderr)
            if result.returncode == 0:
                result = run_cmd([*runner, exe, "", "2 4", "café🍵", "--", str(-2**63),
                                  f"+{2**63 - 1}", str(2**64 - 1), str(2**64), "0" * 40 + "42"])
                check(result.returncode == 0, f"{label} agrees with args and releases copies", result.stderr)
                # The sum must stop before the omitted byte, including at
                # vector boundaries where the full length has an extra batch.
                for n in (1, 15, 16, 17, 32, 33):
                    result = run_cmd([*runner, exe, "A" * n])
                    check(result.returncode == 0, f"{label} prefix of {n} bytes", result.stderr)
                result = run_cmd([*runner, exe, ""])
                check(result.returncode == 101 and "integer overflow" in result.stderr and
                      "in prefixes" in result.stderr, f"{label} checked length subtraction", result.stderr)
                # Use distinct bytes to distinguish a valid offset from i
                # itself, including offsets outside a signed byte or imm9.
                for text in ("x", "abc", "AéB", "café🍵" * 64):
                    data = text.encode()
                    expected = sum(data[i-2] * 4 + data[i+1] for i in range(2, len(data)-1))
                    expected += sum(data[1:])
                    expected += sum(data[i-257] + data[i+257] for i in range(257, len(data)-257))
                    result = run_cmd([*runner, exe, text, "0", str(expected)])
                    check(result.returncode == 0, f"{label} offsets in {len(data)} bytes", result.stderr)
                for test, reason in [("1", "out of bounds"), ("2", "out of bounds"), ("3", "integer overflow")]:
                    result = run_cmd([*runner, exe, "abcde", test, "-1"])
                    check(result.returncode == 101 and reason in result.stderr and "neighbors (" in result.stderr,
                          f"{label} checked offset {test}", result.stderr)
                for text, index in [("abc", "-1"), ("abc", "3"), ("", "0"), ("a", str(2**63 - 1))]:
                    result = run_cmd([*runner, exe, text, index])
                    check(result.returncode == 101 and "out of bounds" in result.stderr,
                          f"{label} traps on {text!r}[{index}]", result.stderr)


def check_environment_lookup(compiler, td):
    package = make_pkg(td, "env_access", r'''@forbid(unsafe)
module env_access.main
use std.env (all_env, take_and_scrub, var_opt, var_view)
use std.rt (heap_alloc_count, heap_live_count)

fn verify() io {
  // Longer than any of the entries. Neither lookup may examine a byte
  // beyond a shorter entry's NUL or copy unrelated values.
  let long = "K".repeat(65536usize)
  let before = heap_alloc_count()
  assert var_opt(long).is_none() && take_and_scrub(long).is_none()
  assert var_opt("MISS").is_none() && var_opt("KE").is_none()
  assert var_opt("KEY\0suffix").is_none() && var_opt("KEY=x").is_none()
  assert var_opt("").is_none()
  assert var_opt("EMPTY").unwrap_or("missing") == ""
  assert var_view(long).is_none() && var_view("").is_none()
  assert var_view("KE").is_none() && var_view("MISS").is_none()
  assert var_view("KEY\0suffix").is_none() && var_view("KEY=x").is_none()
  let empty = var_view("EMPTY") else panic("missing empty")
  assert empty.is_empty()
  let borrowed = var_view("KEY") else panic("missing view")
  assert #borrowed == 8194 && borrowed[0] == 120 && borrowed[1] == 61
  var fields = borrowed
  let key = (inout fields).read_until(61u8) else panic("missing key")
  assert key.size == 1 && key[0] == 120 && fields.size == 8192
  let value = (inout fields).read_until(61u8) else panic("missing value")
  assert value.size == 8192 && value[8191] == 169
  assert fields.is_empty() && (inout fields).read_until(61u8).is_none()
  assert #borrowed == 8194
  assert take_and_scrub("").is_none() && take_and_scrub("KEY=x").is_none()
  assert take_and_scrub("KEY\0suffix").is_none() && take_and_scrub("EMPTY").is_none()
  assert heap_alloc_count() == before

  let saved = var_opt("KEY") else panic("missing")
  assert heap_alloc_count() == before + 1u64
  let bytes = take_and_scrub("KEY") else panic("missing bytes")
  assert heap_alloc_count() == before + 2u64
  assert #borrowed == 8194 && borrowed[0] == 0 && borrowed[8193] == 0
  assert value[8191] == 0 && key[0] == 0
  let scrubbed = var_view("KEY") else panic("removed key")
  assert scrubbed.is_empty()
  assert saved == "x=" + "é".repeat(4096usize) && String.from_bytes(bytes) == saved
  assert take_and_scrub("KEY").is_none()
  assert var_opt("KEY").unwrap_or("missing") == ""
  assert var_opt("KEYS").unwrap_or("") == "untouched"
  assert var_opt("K").unwrap_or("") == "short"
  let env = all_env()
  for entry in env {
    if entry.starts_with("KEY=") { assert entry == "KEY=" }
  }
}

fn main() io {
  let live = heap_live_count()
  verify()
  assert heap_live_count() == live
}
''')
    env = {"K": "short", "KEYS": "untouched", "EMPTY": ""}
    env.update({f"OTHER_{i}": "unused" for i in range(96)})
    env["KEY"] = "x=" + "é" * 4096
    for target, runner in (("x86_64-linux", []), ("aarch64-linux", [QEMU])):
        for mode in ("--release", "--no-opt"):
            label = f"environment lookup {target} {mode}"
            exe = os.path.join(td, f"env-{target}{mode}")
            result = build(compiler, package, exe, [
                "--target", target, mode, "--strip", "--verify-codegen", "--forbid-unsafe",
                "--features", "leak-check",
            ])
            check(result.returncode == 0, f"{label} builds", result.stderr)
            if result.returncode == 0:
                result = subprocess.run([*runner, exe], env=env, capture_output=True, text=True, timeout=30)
                check(result.returncode == 0 and not result.stdout and not result.stderr,
                      f"{label} copies only the matching value and scrubs it once", result)
    # Heap counters are Linux-only. Exercise the portable view API separately.
    views = make_pkg(td, "startup_fields", r'''@forbid(unsafe)
module startup_fields.main
use std.env (var_view)

fn main() io {
  let input = var_view("FIELDS") else panic("missing fields")
  var fields = input
  let first = (inout fields).read_until(58u8) else panic("missing first")
  assert first.to_string() == "abc" && fields.size == 1 && fields[0] == 255
}
''')
    for target in ("x86_64-linux-android", "aarch64-linux-android", "macos-aarch64", "windows-x64"):
        flags = [] if target.endswith("android") else ["--desktop-runtime"]
        exe = os.path.join(td, "startup-" + target)
        result = build(compiler, views, exe, ["--target", target, "--release", "--strip",
                                              "--forbid-unsafe", *flags])
        check(result.returncode == 0, f"borrowed startup fields build for {target}", result.stderr)
        if result.returncode == 0 and target.endswith("android"):
            runner = [QEMU] if target.startswith("aarch64") else []
            result = subprocess.run([*runner, exe], env={b"FIELDS": b"abc:\xff"},
                                    capture_output=True, timeout=30)
            check(result.returncode == 0 and not result.stdout and not result.stderr,
                  f"{target} preserves non-UTF-8 fields", result)


def check_environment_duplicates(compiler, td):
    # A mapping cannot express the duplicate and nameless entries that execve
    # permits. Use a separate process to install a synthetic native envp.
    launch = r"""
from ctypes import CDLL, POINTER, c_char_p, get_errno
import os, sys
entry = os.fsencode(sys.argv[1])
env = [b"NOEQ", b"=nameless", b"", b"DUP=first", b"DUP=second", b"KEEP=a=b",
       b"BLANK=", b"BLANK=later", b"BLANK=last", b"DUPS=other"]
execve = CDLL(None, use_errno=True).execve
execve.argtypes = (c_char_p, POINTER(c_char_p), POINTER(c_char_p))
execve(entry, (c_char_p * 2)(entry, None), (c_char_p * (len(env) + 1))(*env, None))
raise OSError(get_errno(), "execve")
"""
    package = make_pkg(td, "env_duplicates", r'''@forbid(unsafe)
module env_duplicates.main
use std.env (all_env, arg_count, current_exe, take_and_scrub, var_opt, var_view)
use std.proc (Command)

fn check_scrubbed(overridden: Bool) io {
  let expected = if overridden { "DUP=new" } else { "DUP=" }
  let copies = if overridden { 1 } else { 2 }
  var dup = 0
  var blank = 0
  for entry in all_env() {
    if entry.starts_with("DUP=") {
      assert entry == expected
      dup += 1
    }
    if entry.starts_with("BLANK=") { assert entry == "BLANK="; blank += 1 }
  }
  assert blank == 3 && dup == copies
  assert var_opt("KEEP").unwrap_or("") == "a=b"
  assert var_opt("DUPS").unwrap_or("") == "other"
}

fn main() io fails IoError -> Unit {
  if arg_count() > 1usize { check_scrubbed(arg_count() == 3usize); return }
  assert var_opt("").is_none() && var_opt("NOEQ").is_none() && var_opt("KEEP=a").is_none()
  assert var_opt("DUP").unwrap_or("") == "first"
  assert var_opt("BLANK").unwrap_or("missing") == ""
  assert var_view("NOEQ").is_none() && var_view("").is_none()
  let view = var_view("DUP") else panic("missing duplicate")
  let blank = var_view("BLANK") else panic("missing blank")
  assert view.to_string() == "first" && blank.is_empty()
  let first = take_and_scrub("DUP") else panic("missing first")
  let second = take_and_scrub("BLANK") else panic("missing later")
  assert String.from_bytes(first) == "first" && String.from_bytes(second) == "later"
  assert take_and_scrub("DUP").is_none() && take_and_scrub("BLANK").is_none()
  check_scrubbed(false)
  var cmd = Command.new(current_exe()?)
  (inout cmd).arg("child")
  var child = cmd.spawn_child()?
  let status = (inout child).wait()?
  assert status.success()
  (inout cmd).arg("override")
  (inout cmd).env("DUP", "new")
  var changed = cmd.spawn_child()?
  let after = (inout changed).wait()?
  assert after.success()
}
''')
    for mode in ("--release", "--no-opt"):
        label = f"native duplicate environment {mode}"
        exe = os.path.join(td, f"env-dups{mode}")
        result = build(compiler, package, exe, [mode, "--strip", "--verify-codegen", "--forbid-unsafe"])
        check(result.returncode == 0, f"{label} builds", result.stderr)
        if result.returncode == 0:
            result = subprocess.run([sys.executable, "-c", launch, exe], capture_output=True,
                                    text=True, timeout=30)
            check(result.returncode == 0 and not result.stdout and not result.stderr,
                  f"{label} scrubs all values and overrides all copies in a child", result)


def check_instruction_encodings(compiler, td):
    assembler = shutil.which("llvm-mc")
    objcopy = shutil.which("llvm-objcopy")
    if not assembler or not objcopy:
        print("  [SKIP] LLVM assembler cross-check requires llvm-mc and llvm-objcopy")
        return
    for arch, backend, generator in [
        ("aarch64", "a64", aarch64_encoding_cases), ("x86_64", "x64", x86_encoding_cases),
    ]:
        package = Path(td) / f"encode_{backend}"
        source = package / "src"
        source.mkdir(parents=True)
        (package / "sweat.json").write_text('{"name":"sweatc","src":"src"}')
        for name in ("sys", "host", "mem", backend):
            shutil.copyfile(Path(ROOT) / "compiler" / "src" / f"{name}.swt", source / f"{name}.swt")
        cases = list(generator())
        imports = {f"{backend}_{name}" for name, _, _ in cases} | {f"{backend}_new"}
        calls = []
        for name, arguments, _ in cases:
            operands = ", ".join(f"{arg}u32" if isinstance(arg, int) else arg for arg in arguments)
            calls.append(f"    {backend}_{name}(inout arena, inout code, {operands})")
        (source / "main.swt").write_text("\n".join([
            "module sweatc.main", "use std.rt (buf_alloc, buf_free)", "use sweatc.mem (arena_from_memory)",
            "use sweatc.sys (write_all)", f"use sweatc.{backend} ({', '.join(sorted(imports))})",
            "fn main() io {", "  unsafe {", "    let buf = buf_alloc(8388608usize)",
            "    var arena = arena_from_memory(buf.ptr, buf.cap)",
            f"    var code = {backend}_new(inout arena)", *calls,
            "    assert write_all(1, code.code.ptr, code.code.len)", "    buf_free(buf)", "  }", "}",
        ]) + "\n")
        asm = package / "reference.s"
        syntax = ".intel_syntax noprefix\n" if backend == "x64" else ""
        asm.write_text(syntax + ".text\n" + "\n".join(s for _, _, s in cases) + "\n")
        obj, reference, binary = (package / name for name in ("ref.o", "ref.bin", "encoder"))
        subprocess.run([assembler, "-triple=" + arch + "-linux-gnu", "-filetype=obj", asm, "-o", obj], check=True)
        subprocess.run([objcopy, "-O", "binary", "--only-section=.text", obj, reference], check=True)
        build = run_cmd([compiler, "build", str(package), "--no-cache", "--no-opt", "-o", str(binary), "--human"])
        got = subprocess.run([binary], capture_output=True) if build.returncode == 0 else None
        expected = reference.read_bytes()
        matches = got is not None and got.returncode == 0 and got.stdout == expected
        detail = build.stderr if got is None else f"expected {len(expected)} bytes, got {len(got.stdout)}, rc={got.returncode}"
        check(matches, f"{arch} assembler matches LLVM for {len(cases)} instruction encodings", detail)


def check_live_executable_replacement(compiler, td, hello, output, cache):
    # Use a Sweat-built line echo rather than a copy of host `cat`: multicall
    # coreutils (uutils on Ubuntu 26.04, busybox) dispatch on argv[0] and exit
    # at once when the copy is named "running".
    echo_pkg = make_pkg(td, "line_echo", "module line_echo.main\nuse std.io (println, read_line)\n"
                        "fn main() io {\n  while true {\n    match read_line() else Option.none {\n"
                        "      .some(line) { println(line) }\n      .none { break }\n    }\n  }\n}\n")
    echo = os.path.join(td, "line-echo")
    made = build(compiler, echo_pkg, echo)
    if made.returncode != 0:
        check(False, "live executable replacement helper builds", made.stderr)
        return
    for label in ("fresh build", "cache hit"):
        shutil.copyfile(echo, output)
        os.chmod(output, 0o755)
        old_inode = os.stat(output).st_ino
        with subprocess.Popen([output], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as live:
            # A response establishes that the kernel is executing this inode.
            live.stdin.write(b"ready\n")
            live.stdin.flush()
            ready = live.stdout.readline()
            alive = live.poll() is None
            cmd = [compiler, "build", hello, "--cache-dir", cache, "-o", output, "--human"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30,
                                    env={**os.environ, "SWEAT_CACHE_TRACE": "1"})
            try:
                old_stdout, old_stderr = live.communicate(b"still running\n", timeout=5)
            except subprocess.TimeoutExpired:
                live.kill()
                old_stdout, old_stderr = live.communicate()
        new_inode = os.stat(output).st_ino if os.path.exists(output) else None
        ran = run_cmd([output]) if result.returncode == 0 else result
        cache_ok = ("cache hit" in result.stderr) == (label == "cache hit")
        detail = (f"ready={ready!r} alive_before_build={alive} old_stdout={old_stdout!r} "
                  f"old_stderr={old_stderr!r} old_rc={live.returncode} inode {old_inode}->{new_inode} "
                  f"build_rc={result.returncode} build_stderr={result.stderr!r} new_rc={ran.returncode} "
                  f"new_stdout={ran.stdout!r} new_stderr={ran.stderr!r} cache_ok={cache_ok}")
        check(ready == b"ready\n" and alive and old_stdout == b"still running\n" and live.returncode == 0
              and new_inode != old_inode and ran.returncode == 0 and "Hello" in ran.stdout and cache_ok,
              f"{label} replaces the executable while its old process keeps running", detail)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)

    if not os.path.exists(compiler):
        print(f"ERROR: compiler not found: {compiler}", file=sys.stderr)
        return 1
    if not os.path.exists(QEMU):
        print(f"ERROR: qemu-aarch64-static not found: {QEMU}", file=sys.stderr)
        return 1
    if not os.path.exists(NODE):
        print(f"ERROR: node not found: {NODE}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as td:
        check_instruction_encodings(compiler, td)
        check_argument_access(compiler, td)
        check_environment_lookup(compiler, td)
        check_environment_duplicates(compiler, td)
        # renameat2 is syscall 316 on x86-64, but 276 on AArch64.
        rename = make_pkg(td, "no_replace", """module no_replace.main
use std.env (args)
use std.os (rename_noreplace)
fn main() io {
  let paths = args()
  match rename_noreplace(paths[1usize], paths[2usize]) {
    .ok(_) { panic("destination overwritten") }
    .err(e) { assert e.code == 17 }
  }
  assert rename_noreplace(paths[1usize], paths[3usize]).is_ok()
}
""")
        for target in ("x86_64", "aarch64"):
            output = os.path.join(td, "rename-" + target)
            original, occupied, moved = (output + suffix for suffix in (".from", ".taken", ".to"))
            with open(original, "wb") as f:
                f.write(b"move")
            with open(occupied, "wb") as f:
                f.write(b"keep")
            result = build(compiler, rename, output, ["--target", target, "--release"])
            if result.returncode == 0:
                result = run_cmd(([QEMU] if target == "aarch64" else []) + [output, original, occupied, moved])
            ok = result.returncode == 0 and not os.path.exists(original) and os.path.isfile(moved)
            if ok:
                with open(occupied, "rb") as old, open(moved, "rb") as new:
                    ok = old.read() == b"keep" and new.read() == b"move"
            check(ok, f"{target} std.os.rename_noreplace preserves occupied destinations", result.stderr)

        for fixture, description in (
            ("file_stamp_links", "Descriptor metadata, child confinement, times and link counts"),
            ("descriptor_permissions", "NewFile and Directory permissions survive path replacement"),
            ("directory_creation", "Directory child creation and publication under path replacement"),
            ("directory_watcher", "DirectoryWatcher pinned directory, nonblocking invalidation, final symlink refusal and Drop"),
            ("command_null", "Command null stdio redirects all streams and permits later pipe overrides"),
            ("process_limits", "Linux process CPU and address space caps only tighten"),
            ("pidfd", "PidFd validation, close-on-exec, signalling, stale handle and Drop"),
            ("process_priority", "set_priority validates arguments and sets the owned child nice value"),
            ("sealed_buffer", "SealedBuffer streaming, sealing, Drop and exec inheritance"),
        ):
            source = os.path.join(ROOT, "tests", "fixtures", fixture + ".swt")
            for target in ("x86_64", "aarch64"):
                output = os.path.join(td, fixture + "-" + target)
                result = build(compiler, source, output, ["--target", target, "--release"])
                if result.returncode == 0:
                    result = run_cmd(([QEMU] if target == "aarch64" else []) + [output])
                check(result.returncode == 0, f"{target} {description}", result.stdout + result.stderr)

        # Verify real kernel behavior natively. QEMU user-mode can acknowledge
        # RLIMIT_AS without installing it, and has its own parent signal state.
        source = os.path.join(ROOT, "tests", "fixtures", "worker_hardening.swt")
        output = os.path.join(td, "worker-hardening")
        result = build(compiler, source, output, ["--release"])
        if result.returncode == 0:
            result = run_cmd([sys.executable, os.path.join(ROOT, "tests", "test_worker_hardening.py"), output],
                             timeout=10)
        check(result.returncode == 0, "Linux worker resource ceilings, dumpability and parent death",
              result.stdout + result.stderr)

        for fixture, description in (
            ("assignment_places", "indexed assignment preserves owners and index order"),
            ("borrowed_callbacks", "borrowed callbacks preserve named functions and captured environments"),
            ("nested_temp_view", "nested temporary views stay alive through the enclosing call"),
            ("ref_match", "match ref enum dispatches on the pointee tag in statement, value and return position"),
        ):
            source = os.path.join(ROOT, "tests", "fixtures", fixture + ".swt")
            for target in ("x86_64", "aarch64", "wasm32"):
                for mode in ("--no-opt", "--release"):
                    output = os.path.join(td, fixture + "-" + target)
                    result = build(compiler, source, output, ["--target", target, mode])
                    if result.returncode == 0:
                        if target == "wasm32":
                            result = run_wasm_wasi(output)
                        else:
                            result = run_cmd(([QEMU] if target == "aarch64" else []) + [output])
                    check(result.returncode == 0, f"{target} {description} ({mode})", result.stderr)

        # A repeat always evaluates its operand once. This includes arrays
        # without slots and nonempty arrays whose elements occupy no bytes.
        repeats = make_pkg(td, "repeat_values", """module repeat_values.main
const EARLY: Bool = comptime copies()
@inline(never)
fn bump(inout x: Int) -> Int { x++; x }
fn copies() -> Bool {
  var i = 0
  let empty = [bump(inout i); 0]
  if i != 1 || #empty != 0usize { return false }
  let units = [if i == 1 { i++ } else { i += 5 }; 4]
  if i != 2 || #units != 4usize { return false }
  let rows: [[Int; 0]; 3] = [if i == 2 { i++; [] } else { [] }; 3]
  if i != 3 || #rows != 3usize { return false }
  var pair = ([1, 2], 3)
  var a = [if i == 3 { i++; pair } else { ([5, 6], 7) }; 2]
  pair.0[0] = 8
  a[0].0[1] = 9
  i == 4 && a[0].0 == [1, 9] && a[1].0 == [1, 2] && pair.0 == [8, 2]
}
@inline(never)
fn exit(flag: Bool) -> Int {
  let a = [if flag { return 7 } else { 4 }; 0]
  if #a == 0usize { 2 } else { 0 }
}
fn main() {
  let late = comptime copies()
  assert EARLY && late && copies()
  assert exit(true) == 7 && exit(false) == 2
  assert comptime exit(true) == 7
}
""")
        repeat_overflow = make_pkg(td, "repeat_overflow", """module repeat_overflow.main
@inline(never)
fn inc(inout x: Int) -> Int { x++; x }
fn main() {
  var x = Int.max
  let empty = [inc(inout x); 0]
  assert #empty == 0usize
}
""")
        for target in ("x86_64", "aarch64", "wasm32"):
            for mode in ("--no-opt", "--release"):
                for source, trap in ((repeats, False), (repeat_overflow, True)):
                    output = os.path.join(td, "repeat-" + target)
                    result = build(compiler, source, output, ["--target", target, mode, "--verify-codegen"])
                    built = result.returncode == 0
                    if built:
                        if target == "wasm32":
                            result = run_wasm_wasi(output)
                        else:
                            result = run_cmd(([QEMU] if target == "aarch64" else []) + [output])
                    if trap:
                        trapped = (result.returncode != 0 and "unreachable" in result.stderr
                                   if target == "wasm32" else
                                   result.returncode == 101 and "integer overflow" in result.stderr)
                        check(built and trapped, f"{target} empty repeat keeps checked overflow ({mode})", result.stderr)
                    else:
                        check(built and result.returncode == 0,
                              f"{target} repeat side effects, exits and independent copies ({mode})", result.stderr)

        hello = os.path.join(ROOT, "examples", "hello")
        output = os.path.join(td, "running")
        cache = os.path.join(td, "publish-cache")
        check_live_executable_replacement(compiler, td, hello, output, cache)
        projects = {}
        for name in ("alpha", "beta"):
            projects[name] = make_pkg(td, name, f'module {name}.main\nuse std.io (println)\nfn main() io {{ println("{name}") }}\n')
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [(name, pool.submit(run_cmd, [compiler, "run", projects[name], "-o", output, "--human"]))
                    for name in ("alpha", "beta") * 4]
            results = [(name, job.result()) for name, job in jobs]
        check(all(result.returncode == 0 and result.stdout.strip() == name for name, result in results),
              "concurrent run commands sharing an output execute their own compiled image",
              repr([(name, res.stdout, res.stderr) for name, res in results if res.stdout.strip() != name]))
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(run_cmd, [compiler, "build", pkg, "-o", output, "--cache-dir", cache])
                    for pkg in projects.values()]
            built = all(job.result().returncode == 0 for job in jobs)
        restored = []
        for name, pkg in projects.items():
            dst = os.path.join(td, "restored-" + name)
            hit = subprocess.run([compiler, "build", pkg, "-o", dst, "--cache-dir", cache],
                                 capture_output=True, text=True, timeout=30, env={**os.environ, "SWEAT_CACHE_TRACE": "1"})
            restored.append(hit.returncode == 0 and "cache hit" in hit.stderr and run_cmd([dst]).stdout.strip() == name)
        check(built and all(restored), "concurrent build outputs restore under their originating cache keys")
        destination = os.path.join(td, "protected")
        with open(destination, "wb") as file:
            file.write(b"original")
        link = os.path.join(td, "build-link")
        os.symlink(destination, link)
        refused = build(compiler, hello, link)
        with open(destination, "rb") as file:
            intact = file.read() == b"original"
        check(refused.returncode != 0 and os.path.islink(link) and intact
              and not any(name.startswith(".sweat-build-") for name in os.listdir(td)),
              "a refused symlink output preserves the original and removes staging files", refused.stderr)

        trait_pkg = make_pkg(td, "trait_dispatch", """module trait_dispatch.main
use std.rt (to_int)
unsafe trait Share {}
trait First {
  fn get(ref self) -> Int
  fn echo(ref self, s: String) -> String
}
trait Second { fn get(ref self) -> Int }
trait Convert[T] { fn convert(ref self, x: T) -> T }
struct Wrapped[T] { value: T, n: Int }
unsafe impl[T] Share for Wrapped[T] {}
impl[T] First for Wrapped[T] { fn get(ref self) -> Int { self.n }
  fn echo(ref self, s: String) -> String { s }
}
impl[T] Second for Wrapped[T] { fn get(ref self) -> Int { self.n + 1 } }
impl Convert[Int] for Wrapped[Bool] { fn convert(ref self, x: Int) -> Int { x } }
trait Rows { fn count(ref self) -> Int }
impl[T] Rows for Wrapped[List[T]] { fn count(ref self) -> Int { to_int(self.value.len()) } }
fn first(v: dyn First) -> Int { v.get() }
fn echo(v: dyn First, text: String) -> String { v.echo(text) }
fn second(v: dyn Second) -> Int { v.get() }
fn count[T: Rows](ref x: T) -> Int { x.count() }
fn main() {
  let w = Wrapped.[Bool](value: true, n: 37)
  assert first(ref w) == 37 && second(ref w) == 38
  assert echo(w, "dispatch") == "dispatch"
  assert second(Wrapped.[Int](value: 7, n: 40)) == 41
  assert first(Wrapped.[U8](value: 1u8, n: 42)) == 42
  assert first(Wrapped.[U32](value: 2u32, n: 43)) == 43
  assert first(Wrapped.[U64](value: 3u64, n: 44)) == 44
  assert echo(w, "again") == "again" && second(ref w) == 38
  var xs: List[Int] = List.empty()
  (inout xs).push(19)
  let rows = Wrapped.[List[Int]](value: xs, n: 12)
  assert count(ref rows) == 1
}
""")
        for target in ("x86_64", "aarch64", "wasm32"):
            for release in (False, True):
                out = os.path.join(td, "traits." + target)
                result = build(compiler, trait_pkg, out, ["--target", target] + (["--release"] if release else []))
                if result.returncode == 0:
                    result = run_wasm_wasi(out) if target == "wasm32" else run_cmd(([QEMU] if target == "aarch64" else []) + [out])
                check(result.returncode == 0, f"{target} generic trait dispatch and receiver matching (release={release})", result.stderr)

        layout_pkg = make_pkg(td, "layout_matrix", aggregate_layout_source())
        for target in ("x86_64", "aarch64"):
            output = os.path.join(td, "layout." + target)
            result = build(compiler, layout_pkg, output, ["--target", target])
            if result.returncode == 0:
                command = [QEMU, output] if target == "aarch64" else [output]
                result = run_cmd(command)
            check(result.returncode == 0, f"{target} matches ctypes size and alignment for 64 nested generic records",
                  result.stderr)

        # Patterned rows expose swapped halves and skipped chunks. Odd widths
        # misalign the second row at each copy-loop and tail boundary.
        copy_src = ["module copy_values.main", "use std.rt (to_u8)",
                    "@inline(never)", "fn echo[T](value: T) -> T { value }", "fn main() {"]
        for width in (2, 3, 5, 7, 9, 15, 16, 17, 31, 127, 128, 129, 143, 159,
                      255, 256, 257, 511, 512, 513, 4097):
            copy_src.extend([f"  var seed{width} = [0u8; {width}]",
                             f"  for i in 0..{width} {{ seed{width}[i] = to_u8((i * 71 + 13) % 251) }}",
                             "  @align(64)", f"  let rows{width} = [seed{width}; 3]",
                             "  @align(64)", f"  let first{width} = echo(rows{width}[1])",
                             "  @align(64)", f"  var last{width} = rows{width}[2]",
                             f"  last{width}[0] = 17u8",
                             f"  for i in 0..{width} {{",
                             f"    assert first{width}[i] == seed{width}[i]",
                             f"    assert rows{width}[2][i] == seed{width}[i]",
                             f"    if i > 0 {{ assert last{width}[i] == seed{width}[i] }}",
                             "  }", f"  assert last{width}[0] == 17u8"])
        copy_pkg = make_pkg(td, "copy_values", "\n".join(copy_src + ["}", ""]))
        for target in ("x86_64", "aarch64"):
            output = os.path.join(td, "copies." + target)
            result = build(compiler, copy_pkg, output, ["--target", target, "--release"])
            if result.returncode == 0:
                result = run_cmd([QEMU, output] if target == "aarch64" else [output])
            check(result.returncode == 0, f"{target} repeated arrays and over-aligned let/var copy all bytes", result.stderr)

        handler_pkg = make_pkg(td, "aligned_handler", """module aligned_handler.main
effect Count { fn adjust(x: Int) -> Int }
fn sum(inout bonus: Int) -> Int {
  @align(64)
  var total = 4
  @align(128)
  let bytes = [3, 7, 11]
  let result = handle {
    perform Count.adjust(bytes[1])
  } with Count {
    fn adjust(x, resume) {
      total += x
      bonus += 2
      resume(total + bonus)
    }
  }
  assert total == 11 && bonus == 7
  result
}
fn main() { var bonus = 5; assert sum(inout bonus) == 18 && bonus == 7 }
""")
        for target in ("x86_64", "aarch64"):
            output = os.path.join(td, "handler." + target)
            result = build(compiler, handler_pkg, output, ["--target", target, "--release"])
            if result.returncode == 0:
                result = run_cmd([QEMU, output] if target == "aarch64" else [output])
            check(result.returncode == 0, f"{target} handler captures aligned locals and an inout parameter", result.stderr)

        test_static_reachability(compiler, td)
        static_pkg = os.path.join(ROOT, "tests", "fixtures", "static_storage.swt")
        cleanup = ["module deep_cleanup.main", "use std.rt (heap_live_count)",
                   "var DROPS: Int = 0", "var SUM: Int", "struct Note { text: String, count: Int }",
                   "impl Drop for Note { fn drop(inout self) { DROPS += 1; SUM += self.count } }"]
        levels = 32
        child = "Note"
        for i in range(levels):
            cleanup.append(f"struct Level{i} {{ field: {child} }}")
            child = f"Level{i}"
        cleanup.extend(["fn nest(seed: String) {", '  let note = Note(text: "note " + seed, count: 1)'])
        value = "note"
        for i in range(levels):
            cleanup.append(f"  let value{i} = Level{i}(field: {value})")
            value = f"value{i}"
        cleanup.append("""}
fn give(seed: String) -> Note {
  @align(64)
  let x = Note(text: seed + "!", count: 3)
  x
}
fn both(seed: String) {
  @align(128)
  let first = give(seed)
  @align(64)
  var second = Note(text: seed + "?", count: 7)
  second = Note(text: seed + ".", count: 9)
  second.count = 11
  assert first.count == 3 && second.count == 11
}
fn main() {
  nest("ready")
  assert DROPS == 1 && SUM == 1 && heap_live_count() == 0u64
  both("str")
  assert DROPS == 4 && SUM == 22 && heap_live_count() == 0u64
}""")
        deep_pkg = make_pkg(td, "deep_cleanup", "\n".join(cleanup) + "\n")
        collections_pkg = make_pkg(td, "collections", """module collections.main
use std.core (Map, Set, Slice)
use std.rt (heap_live_count)
fn check_map() {
  var m: Map[Int,String] = Map.empty()
  (inout m).set(0, "anchor")
  for i in 0usize..500usize {
    (inout m).set(1, "sample-" + String.from_u64(std.rt.to_u64(i)))
    assert m.len() == 2usize && m.remove(1).is_some()
  }
  assert heap_live_count() < 40u64
  let snapshot = m
  for i in 1..42 { m.set(i, String.from_int(i)) }
  m.rehash(3usize)
  m.rehash(77usize)
  for i in 1..42 { assert m.get(i).unwrap_or("") == String.from_int(i) }
  assert snapshot.len() == 1usize && snapshot.get(0).unwrap_or("") == "anchor"
  assert m.values()[1] == "1"
  for i in 1..42 { let _ = m.remove(i) }
  assert m.keys()[0] == 0 && m.len() == 1usize
  m.rehash(0usize)
  var vals: List[Int] = List.empty()
  for i in 0..12 { vals.push(i) }
  let all = Slice.[Int].all(vals)
  let small = all.subslice(4usize,9usize)
  assert small.to_list()[4] == 8 && small.get(5usize).is_none()
  assert Slice.[Int].from_list(vals,300usize,2usize).is_empty()
  var keys: Set[Int] = Set.empty()
  assert keys.insert(7)
  assert keys.to_list()[0] == 7
}
fn main() { check_map(); assert heap_live_count() == 0u64 }
""")
        # Independent vectors straddle both the 112-byte padding threshold and
        # the 128-byte block boundary. Every snapshot must permit more updates.
        sha_source = """module sha_stream.main
use std.pqc (Sha512)
use std.rt (to_u8, heap_live_count)
fn chunk(start: USize, end: USize) -> Bytes {
  var data: Bytes = Bytes.empty()
  for i in start..end { data.push(to_u8(i % 256usize)) }
  data
}
fn check_stream() {
  var h = Sha512.new()
"""
        message = bytearray()
        for n in (0, 1, 110, 1, 15, 1, 1, 0, 513, 126, 128):
            start = len(message)
            message.extend(i % 256 for i in range(start, start + n))
            sha_source += f"""  h.update(chunk({start}usize, {len(message)}usize))
  assert h.finish_hex() == "{hashlib.sha512(message).hexdigest()}"
"""
        sha_source += """  var large = Sha512.new()
  var block: Bytes = Bytes.empty()
  while block.len() < 1000usize { block.push(97u8) }
  let before = heap_live_count()
  for _ in 0usize..1000usize { large.update(block) }
  assert heap_live_count() == before
  assert large.finish_hex() == large.finish_hex()
"""
        sha_source += f'  assert large.finish_hex() == "{hashlib.sha512(b"a" * 1000000).hexdigest()}"\n'
        sha_source += "}\nfn main() { check_stream(); assert heap_live_count() == 0u64 }\n"
        sha_pkg = make_pkg(td, "sha_stream", sha_source)
        for target in ("x86_64", "aarch64", "wasm32"):
            for name, pkg in (("static_storage", static_pkg), ("deep_cleanup", deep_pkg),
                              ("map_set_slice", collections_pkg), ("sha_stream", sha_pkg)):
                output = os.path.join(td, name + "." + target)
                result = build(compiler, pkg, output, ["--target", target, "--release"])
                if result.returncode == 0:
                    if target == "wasm32":
                        result = run_wasm_wasi(output)
                    else:
                        result = run_cmd([QEMU, output] if target == "aarch64" else [output])
                check(result.returncode == 0, f"{target} {name}", result.stderr)

        empty = Path(td) / "empty.swt"
        empty.write_text("""module empty
struct Empty {}
struct Pair { left: Empty, right: Empty }
var TRACE: Int = 0
fn tick(n: Int) -> Empty { TRACE = TRACE * 10 + n; Empty() }
trait First { fn read(ref self) -> Int }
trait Second { fn read(ref self) -> Int }
impl First for Empty { fn read(ref self) -> Int { 1 } }
impl Second for Empty { fn read(ref self) -> Int { 2 } }
fn borrow(ref pair: Pair) -> Int { TRACE }
fn main() {
  assert First.read(Empty()) + Second.read(Empty()) == 3
  assert borrow(Pair(left: tick(1), right: tick(2))) == 12
  assert TRACE == 12
}
""")
        for target in ("x86_64", "aarch64", "wasm32"):
            for mode in ("--no-opt", "--release"):
                output = os.path.join(td, "empty." + target)
                result = build(compiler, str(empty), output, ["--target", target, mode])
                if result.returncode == 0:
                    result = run_wasm_wasi(output) if target == "wasm32" else run_cmd(
                        [QEMU, output] if target == "aarch64" else [output])
                check(result.returncode == 0, f"{target} {mode} zero-size receivers and field side effects",
                      result.stderr)

        arithmetic = os.path.join(ROOT, "tests", "fixtures", "checked_arithmetic.swt")
        for target in ("x86_64", "aarch64", "wasm32"):
            output = os.path.join(td, "checked_casts." + target)
            result = build(compiler, arithmetic, output, ["--target", target, "--release"])
            if result.returncode == 0:
                result = run_wasm_wasi(output) if target == "wasm32" else run_cmd(
                    [QEMU, output] if target == "aarch64" else [output])
            check(result.returncode != 0 and result.stdout.strip() == "ARITHMETIC_OK",
                  f"{target} full-width scalar conversions agree with comptime before checked overflow",
                  result.stderr or result.stdout)

        # Stripping enables the x86-64 byte-bitset matcher. It must decline
        # the fixture's inclusive U64.MAX range without overflowing itself.
        for target in ("x86_64-linux", "x86_64-linux-android"):
            output = os.path.join(td, "checked_stripped." + target)
            result = build(compiler, arithmetic, output, ["--target", target, "--release", "--strip"])
            if result.returncode == 0:
                result = run_cmd([output])
            check(result.returncode == 101 and result.stdout.strip() == "ARITHMETIC_OK",
                  f"{target} stripped inclusive U64.MAX loop completes before checked overflow",
                  result.stderr or result.stdout)

        string_source, expected_lines = core_string_conformance_program()
        string_pkg = make_pkg(td, "core_strings", string_source)
        for target in ("x86_64", "aarch64", "wasm32"):
            output = os.path.join(td, "core_strings." + target)
            result = build(compiler, string_pkg, output, ["--target", target, "--release"])
            if result.returncode == 0:
                result = run_wasm_wasi(output) if target == "wasm32" else run_cmd(
                    [QEMU, output] if target == "aarch64" else [output])
            actual = result.stdout.splitlines()
            mismatch = next((f"line {i + 1}: {a!r} != {e!r}"
                             for i, (a, e) in enumerate(zip(actual, expected_lines)) if a != e), "")
            check(result.returncode == 0 and actual == expected_lines,
                  f"{target} Unicode first, comptime slices and {len(expected_lines)} exact F64 formats",
                  result.stderr or mismatch or f"{len(actual)} lines")

        json_source, expected = json_conformance_program()
        json_pkg = make_pkg(td, "json_values", json_source)
        for target in ("x86_64", "aarch64", "wasm32"):
            output = os.path.join(td, "json." + target)
            result = build(compiler, json_pkg, output, ["--target", target, "--release"])
            if result.returncode == 0:
                result = run_wasm_wasi(output) if target == "wasm32" else run_cmd(
                    [QEMU, output] if target == "aarch64" else [output])
            try:
                actual = [json.loads(line, parse_float=Decimal) for line in result.stdout.split("\n") if line]
            except ValueError as error:
                actual = str(error)
            check(result.returncode == 0 and actual == expected,
                  f"{target} std.json round trips {len(expected)} values and rejects incomplete documents",
                  result.stderr or str(actual)[:300])

        global_pkg = make_pkg(td, "global_access", "module global_access.main\nvar COUNT: Int\nfn main() { COUNT = 3 }\n")
        for target in ("macos-aarch64", "windows-x64", "uefi-x64"):
            output = os.path.join(td, "global." + target)
            result = build(compiler, global_pkg, output, ["--target", target])
            check(result.returncode != 0 and "E1401" in result.stderr and not os.path.exists(output),
                  f"{target} diagnoses unsupported mutable static storage", result.stderr)

        shadow_pkg = make_pkg(td, "shadow_frame", """module shadow_frame.main
use std.rt (addr_of, int_from_ptr)
var SENTINEL: Int = 31
fn use_frame() {
  @align(4096)
  var padding = [3u8; 180000]
  @align(256)
  let word = 5u16
  let a = unsafe { int_from_ptr(addr_of(padding)) }
  let b = unsafe { int_from_ptr(addr_of(word)) }
  assert a % 4096usize == 0usize && b % 256usize == 0usize
  padding[179999] = 19u8
  assert padding[0] == 3u8 && padding[179999] == 19u8 && SENTINEL == 31
}
fn main() { use_frame(); assert SENTINEL == 31 }
""")
        wasm_frame = os.path.join(td, "shadow.wasm")
        result = build(compiler, shadow_pkg, wasm_frame, ["--target", "wasm32"])
        if result.returncode == 0:
            result = run_wasm_wasi(wasm_frame)
        check(result.returncode == 0, "Wasm reserves and aligns a 180 KB local frame above static data", result.stderr)

        recursive_pkg = make_pkg(td, "stack_budget", """module stack_budget.main
use std.rt (to_int)
var MARK: Int = 75
fn descend(n: Int) -> Int {
  let bytes = [7u8; 32768]
  if n == 0 { return to_int(bytes[0]) }
  let inner = descend(n - 1)
  inner + to_int(bytes[32767])
}
export "C" fn walk(n: Int) -> Int { descend(n) }
export "C" fn marker() -> Int { MARK }
""", kind="lib")
        output = os.path.join(td, "stack_budget.wasm")
        result = build(compiler, recursive_pkg, output, ["--target", "wasm32"])
        if result.returncode == 0:
            result = run_cmd([NODE, "-e", """
const fs = require('node:fs');
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const api = new WebAssembly.Instance(mod).exports;
if (api.walk(1n) !== 14n) process.exit(2);
if (api.walk(12n) !== 91n) process.exit(2);
try { api.walk(20n); process.exit(3); }
catch (error) { if (!(error instanceof WebAssembly.RuntimeError)) throw error; }
if (api.marker() !== 75n) process.exit(4);
""", output])
        check(result.returncode == 0, "Wasm recursion reports stack exhaustion and preserves static data", result.stderr)

        # The AArch64 immediate forms have different limits for bytes and pages.
        # Run the wide case with an explicit guest stack large enough for the array.
        wide_src = """module wide_frame.main
fn main() {
  let padding = [7u8; 16777216]
  assert padding[16777215] == 7u8
}
"""
        pkg = make_pkg(td, "wide_frame", wide_src)
        wide = os.path.join(td, "wide_frame.elf")
        built = build(compiler, pkg, wide, ["--target", "aarch64"])
        ran = run_cmd([QEMU, "-s", "67108864", wide]) if built.returncode == 0 else built
        check(ran.returncode == 0, "AArch64 allocates and accesses a full 16 MiB stack array", ran.stderr)
        # At exactly 16 MiB a shifted MOVZ is enough. One aligned slot
        # smaller needs both halfwords. Check the load *adjacent* to SUB
        # SP, SP, X17, not an unrelated MOVK in the array initialization.
        for size, load in ((16777216, (0xD2A02011,)),               # x17 = 0x100 << 16
                           (16777200, (0xD29FFE11, 0xF2A01FF1))):  # x17 = 0xff:fff0
            mac_src = f"module darwin_frame.main\nfn main() {{ let _padding = [7u8; {size}] }}\n"
            mac_pkg = make_pkg(td, "darwin_frame", mac_src)
            mac = Path(td) / f"wide_frame_{size}.macho"
            built = build(compiler, mac_pkg, mac, ["--target", "macos-aarch64"])
            adjust = struct.pack(f"<{len(load) + 1}I", *load, 0xCB3163FF)
            check(built.returncode == 0 and adjust in mac.read_bytes(),
                  f"Mach-O ARM64 adjusts SP by {size} bytes", built.stderr or f"missing {adjust.hex()}")

        frame_src = """module frame_limit.main
fn main() {
  let left = [[0u8; 65536]; 16384]
  let right = [[0u8; 65536]; 16384]
}
"""
        limit_pkg = make_pkg(td, "frame_limit", frame_src)
        for target in ("x86_64", "aarch64", "macos-aarch64", "windows-x64", "wasm32"):
            output = os.path.join(td, "frame_limit." + target)
            result = build(compiler, limit_pkg, output, ["--target", target])
            check(result.returncode != 0 and "E1401" in result.stderr and not os.path.exists(output),
                  f"{target} rejects an unrepresentable total frame before writing an executable", result.stderr)

        print("=== 1. Hello Binary Size & Zero-PT_INTERP Static PIE Invariants ===")
        hello_dir = os.path.join(ROOT, "examples", "hello")
        h_x64 = os.path.join(td, "hello_x64")
        h_a64 = os.path.join(td, "hello_a64")

        bx64 = build(compiler, hello_dir, h_x64, ["--strip"])
        ba64 = build(compiler, hello_dir, h_a64, ["--target", "aarch64", "--strip"])
        sz_x64 = os.path.getsize(h_x64) if bx64.returncode == 0 else -1
        sz_a64 = os.path.getsize(h_a64) if ba64.returncode == 0 else -1
        rx64 = run_cmd([h_x64]) if bx64.returncode == 0 else bx64
        ra64 = run_cmd([QEMU, h_a64]) if ba64.returncode == 0 else ba64
        ph_x64 = run_cmd([READELF, "-h", "-l", h_x64]) if bx64.returncode == 0 else bx64
        ph_a64 = run_cmd([READELF, "-h", "-l", h_a64]) if ba64.returncode == 0 else ba64

        check(
            bx64.returncode == 0 and sz_x64 == 840 and rx64.returncode == 0
            and rx64.stdout == "Hello, world!\n" and "INTERP" not in ph_x64.stdout
            and "DYN" in ph_x64.stdout,
            f"x86-64 examples/hello --strip == 840 B static PIE (got {sz_x64} B)",
            bx64.stderr or rx64.stderr or repr(rx64.stdout),
        )
        check(
            ba64.returncode == 0 and sz_a64 == 792 and ra64.returncode == 0
            and ra64.stdout == "Hello, world!\n" and "INTERP" not in ph_a64.stdout
            and "DYN" in ph_a64.stdout and "AArch64" in ph_a64.stdout,
            f"AArch64 examples/hello --strip == 792 B static PIE under QEMU (got {sz_a64} B)",
            ba64.stderr or ra64.stderr or repr(ra64.stdout),
        )

        print("\n=== 2. AArch64 Escaping Closures (QEMU, 0 leaks) ===")
        clos_pkg = make_pkg(td, "a64_clos", """use std.io (println)
use std.rt (heap_live_count, to_int)

struct Big {
  a: Int
  b: Int
  c: Int
  label: String
}

fn make_adder(base: Int) -> fn(Int) -> Int {
  fn(x: Int) -> Int { base + x }
}

fn make_greeter(ref prefix: String) -> fn(String) -> String {
  let tag = prefix + ":"
  fn(name: String) -> String { tag + name }
}

fn make_nested_big(tag: String) -> fn(Big) -> Big {
  let inner = fn(k: Int) -> String {
    tag + ":" + String.from_int(k)
  }
  fn(x: Big) -> Big {
    Big(a: x.a + 1, b: x.b + 2, c: x.c + 3, label: inner(x.a) + "/" + x.label)
  }
}

fn run_clos() io -> Int {
  let add10 = make_adder(10)
  assert add10(32) == 42
  assert add10(1) == 11

  let p = "hello-" + "a64"
  let greet = make_greeter(p)
  assert greet("world") == "hello-a64:world"
  assert greet("pie") == "hello-a64:pie"

  let big_f = make_nested_big("k")
  let b = big_f(Big(a: 10, b: 20, c: 30, label: "end"))
  assert b.label == "k:10/end"

  var fns: List[fn(Int) -> Int] = List.empty()
  fns.push(make_adder(1))
  fns.push(make_adder(100))
  fns.push(fn(v: Int) -> Int { add10(v) * 2 })
  let s = fns[0usize](41) + fns[1usize](23) + fns[2usize](5) + b.a + b.b + b.c + to_int(b.label.len())
  s
}

fn main() io -> Unit {
  let r = run_clos()
  let live = heap_live_count()
  println("a64-clos={r}:{live}")
  assert r == 269
  assert live == 0
}
""")
        clos_bin = os.path.join(td, "a64_clos.bin")
        bc = build(compiler, clos_pkg, clos_bin, ["--target", "aarch64"])
        rc = run_cmd([QEMU, clos_bin]) if bc.returncode == 0 else bc
        check(
            bc.returncode == 0 and rc.returncode == 0 and rc.stdout.strip() == "a64-clos=269:0",
            "AArch64 escaping closures (return fn, capture String/ref, nested Big sret, List[fn], 0 leaks)",
            bc.stderr or rc.stderr or repr(rc.stdout),
        )

        print("\n=== 3. AArch64 std.thread OS Threads + LL/SC Atomics (QEMU, 0 leaks) ===")
        mt_pkg = make_pkg(td, "a64_mt", """use std.io (println)
use std.thread (Thread, AtomicInt, cpu_count)
use std.rt (heap_live_count, to_int)

fn run_mt() io -> Int {
  let ncpu = cpu_count()
  assert ncpu >= 1usize

  let counter = AtomicInt.new(0)
  let cas_cnt = AtomicInt.new(0)
  assert counter.compare_exchange(0, 10)
  assert !counter.compare_exchange(0, 99)
  assert counter.load() == 10
  counter.store(0)

  var threads: List[Thread] = List.empty()
  for tid in 0..6 {
    let prefix = "t" + String.from_int(tid) + ":"
    let c1 = counter
    let c2 = cas_cnt
    let t = Thread.start(fn() -> Int {
      var local_list: List[String] = List.empty()
      var local_sum = 0
      for i in 0..500 {
        let _ = c1.fetch_add(1)
        loop {
          let cur = c2.load()
          if c2.compare_exchange(cur, cur + 1) { break }
        }
        if i % 50 == 0 {
          let s = prefix + String.from_int(i)
          local_sum += to_int(s.len())
          local_list.push(s)
        }
      }
      assert local_list.len() == 10usize
      local_sum + tid
    })
    threads.push(t)
  }

  var total_ret = 0
  for i in 0usize..threads.len() {
    total_ret += threads[i].join()
  }
  assert counter.load() == 3000
  assert cas_cnt.load() == 3000
  assert total_ret > 0
  counter.load() + cas_cnt.load()
}

fn main() io -> Unit {
  let v = run_mt()
  let live = heap_live_count()
  println("a64-mt={v}:{live}")
  assert v == 6000
  assert live == 0
}
""")
        mt_bin = os.path.join(td, "a64_mt.bin")
        bm = build(compiler, mt_pkg, mt_bin, ["--target", "aarch64"])
        rm = run_cmd([QEMU, mt_bin]) if bm.returncode == 0 else bm
        check(
            bm.returncode == 0 and rm.returncode == 0 and rm.stdout.strip() == "a64-mt=6000:0",
            "AArch64 std.thread (6 threads, clone+futex+exit+sched_getaffinity, AtomicInt CAS/fetch_add, atomic RC 0 leaks)",
            bm.stderr or rm.stderr or repr(rm.stdout),
        )

        print("\n=== 4. AArch64 Cooperative async / scope / spawn / Channel / Mutex / select (QEMU, 0 leaks) ===")
        async_pkg = make_pkg(td, "a64_async", """use std.io (println)
use std.rt (async_yield, heap_live_count, to_int)

fn prod_int(ch: Channel[Int], start: Int, count: Int) async -> Unit {
  var i = 0
  while i < count {
    let _ = ch.send(start + i)
    async_yield()
    i += 1
  }
}

fn prod_str(ch: Channel[String], tag: String, count: Int) async -> Unit {
  var i = 0
  while i < count {
    let _ = ch.send(tag + ":" + String.from_int(i))
    async_yield()
    i += 1
  }
}

fn make_tag(pfx: String, n: Int) async -> String {
  async_yield()
  pfx + "-" + String.from_int(n)
}

fn mtx_worker(m: Mutex[Int], sm: Mutex[String], iters: Int, tag: String) async -> Int {
  var i = 0
  while i < iters {
    m.lock()
    let cur = m.get()
    async_yield()
    m.set(cur + 1)
    m.unlock()
    i += 1
  }
  sm.lock()
  let prev = sm.get()
  sm.set(prev + "+" + tag)
  sm.unlock()
  iters
}

fn run_async() async io -> Int {
  var total = 0
  scope {
    let t1 = spawn make_tag("a64", 42)
    spawn make_tag("unjoined-dropped", 99)
    let s = t1.join()
    assert s == "a64-42"
    total += to_int(s.len())
  }

  let ch_i: Channel[Int] = Channel.new(2usize)
  var sum_i = 0
  scope {
    spawn prod_int(ch_i, 1, 10)
    spawn prod_int(ch_i, 101, 10)
    var got = 0
    while got < 20 {
      match ch_i.recv() {
        .some(v) {
          sum_i += v
          got += 1
        }
        .none { break }
      }
    }
  }
  assert sum_i == 1110
  ch_i.close()
  assert ch_i.is_closed()
  assert !ch_i.send(999)
  assert ch_i.recv().is_none()

  let ch_a: Channel[String] = Channel.new(1usize)
  let ch_b: Channel[String] = Channel.new(1usize)
  let def_hit = select {
    _ = ch_a.recv() { 1 }
    default { 77 }
  }
  assert def_hit == 77

  var a_cnt = 0
  var b_cnt = 0
  scope {
    spawn prod_str(ch_a, "A", 4)
    spawn prod_str(ch_b, "B", 4)
    var got = 0
    while got < 8 {
      select {
        va = ch_a.recv() {
          match va {
            .some(s) {
              assert s.starts_with("A:")
              a_cnt += 1
              got += 1
            }
            .none {}
          }
        }
        vb = ch_b.recv() {
          match vb {
            .some(s) {
              assert s.starts_with("B:")
              b_cnt += 1
              got += 1
            }
            .none {}
          }
        }
      }
    }
  }
  assert a_cnt == 4 && b_cnt == 4

  let ch_drop: Channel[String] = Channel.new(4usize)
  let _ = ch_drop.send("leftover-" + "a64")

  let mtx: Mutex[Int] = Mutex.new(0)
  let smtx: Mutex[String] = Mutex.new("go")
  scope {
    let w1 = spawn mtx_worker(mtx, smtx, 10, "x")
    let w2 = spawn mtx_worker(mtx, smtx, 10, "y")
    total += w1.join() + w2.join()
  }
  mtx.lock()
  let mval = mtx.get()
  mtx.unlock()
  assert mval == 20
  smtx.lock()
  let sval = smtx.get()
  smtx.unlock()
  assert sval.len() == 6usize

  total + sum_i + mval + a_cnt + b_cnt
}

fn main() async io -> Unit {
  let r = run_async()
  let live = heap_live_count()
  println("a64-async={r}:{live}")
  assert r == 1164
  assert live == 0
}
""")
        async_bin = os.path.join(td, "a64_async.bin")
        ba = build(compiler, async_pkg, async_bin, ["--target", "aarch64"])
        ra = run_cmd([QEMU, async_bin]) if ba.returncode == 0 else ba
        check(
            ba.returncode == 0 and ra.returncode == 0 and ra.stdout.strip() == "a64-async=1164:0",
            "AArch64 cooperative async (scope/spawn/join, Channel backpressure/close, Mutex, 2-ch select+default, 0 leaks)",
            ba.stderr or ra.stderr or repr(ra.stdout),
        )

        print("\n=== 5. AArch64 ABI Parity Stress (dyn Trait, sret, >8 stack args, fails/?, CoW, F32/F64, 0 leaks) ===")
        abi_pkg = make_pkg(td, "a64_abi", """use std.io (println)
use std.rt (heap_live_count, to_int)

trait Shape {
  fn area(ref self) -> Int
}

struct Rect {
  w: Int
  h: Int
}

struct Circle {
  r: Int
}

impl Shape for Rect {
  fn area(ref self) -> Int { self.w * self.h }
}

impl Shape for Circle {
  fn area(ref self) -> Int { self.r * self.r * 3 }
}

fn sum_10(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int, i: Int, j: Int) -> Int {
  a + b + c + d + e + f + g + h + i + j
}

fn checked_div(a: Int, b: Int) fails String -> Int {
  if b == 0 {
    fail "div0"
  }
  a / b
}

fn use_div(a: Int, b: Int) fails String -> Int {
  let q = checked_div(a, b)?
  q + 1
}

fn run_abi() io -> Int {
  let r1 = Rect(w: 3, h: 4)
  let c1 = Circle(r: 2)
  var shapes: List[dyn Shape] = List.empty()
  shapes.push(ref r1)
  shapes.push(ref c1)
  var total = 0
  for i in 0usize..shapes.len() {
    total += shapes[i].area()
  }
  /* 12 + 12 = 24 */

  total += sum_10(1, 2, 3, 4, 5, 6, 7, 8, 9, 10) /* + 55 = 79 */
  total += (use_div(20, 4) else -100) + (use_div(5, 0) else 7) /* + 6 + 7 = 92 */

  var xs: List[String] = List.empty()
  xs.push("alpha")
  xs.push("beta")
  var ys = xs
  ys.push("gamma")
  assert xs.len() == 2usize && ys.len() == 3usize
  for s in ys {
    total += to_int(s.len())
  }
  /* + 14 = 106 */

  let x32: F32 = 1.5f32 + 2.5f32
  let x64: F64 = 10.25 - 0.5
  assert x32 > 3.9f32 && x32 < 4.1f32
  assert String.from_f64(x64) == "9.750000"
  let bs = b"abcd"
  total += to_int(bs.len()) /* 110 */
  total
}

fn main() io -> Unit {
  let r = run_abi()
  let live = heap_live_count()
  println("a64-abi={r}:{live}")
  assert r == 110
  assert live == 0
}
""")
        abi_bin = os.path.join(td, "a64_abi.bin")
        babi = build(compiler, abi_pkg, abi_bin, ["--target", "aarch64"])
        rabi = run_cmd([QEMU, abi_bin]) if babi.returncode == 0 else babi
        check(
            babi.returncode == 0 and rabi.returncode == 0 and rabi.stdout.strip() == "a64-abi=110:0",
            "AArch64 ABI parity (dyn Trait vtables, 10 stack args, fails/?, CoW List[String], F32/F64, Bytes, 0 leaks)",
            babi.stderr or rabi.stderr or repr(rabi.stdout),
        )

        map_pkg = make_pkg(td, "a64_map_inout", """use std.io (println)
use std.rt (heap_live_count, to_int)

struct Counter {
  n: Int
  tag: String
}

impl Counter {
  fn add(inout self, d: Int) -> Unit {
    self.n += d
    self.tag = self.tag + "+"
  }
}

fn run_map_inout() io -> Int {
  var c = Counter(n: 10, tag: "x")
  c.add(5)
  c.add(7)
  assert c.n == 22 && c.tag == "x++"

  var m: Map[String, Int] = Map.empty()
  for i in 0..20 {
    m.set("k" + String.from_int(i), i * 10)
  }
  m.set("k5", 555)
  assert m.len() == 20usize
  let v5 = m.get("k5") else -1
  let v19 = m.get("k19") else -1
  let miss = m.get("nope") else 99
  assert v5 == 555 && v19 == 190 && miss == 99
  c.n + to_int(c.tag.len()) + v5 + v19 + miss
}

fn main() io -> Unit {
  let r = run_map_inout()
  let live = heap_live_count()
  println("a64-map={r}:{live}")
  assert r == 869
  assert live == 0
}
""")
        map_bin = os.path.join(td, "a64_map_inout.bin")
        bmap = build(compiler, map_pkg, map_bin, ["--target", "aarch64"])
        rmap = run_cmd([QEMU, map_bin]) if bmap.returncode == 0 else bmap
        check(
            bmap.returncode == 0 and rmap.returncode == 0 and rmap.stdout.strip() == "a64-map=869:0",
            "AArch64 auto-borrowed inout self methods & Map[String, Int] rehash/get/set under QEMU (0 leaks)",
            bmap.stderr or rmap.stderr or repr(rmap.stdout),
        )

        print("\n=== 6. AArch64 DWARF Debug Info (-g) & Relocatable ELF64 Object (--emit-obj) ===")
        dw_bin = os.path.join(td, "a64_dwarf.bin")
        bdw = build(compiler, abi_pkg, dw_bin, ["--target", "aarch64", "-g"])
        redw = run_cmd([READELF, "--debug-dump=info", "--debug-dump=decodedline", dw_bin]) if bdw.returncode == 0 else bdw
        rdw = run_cmd([QEMU, dw_bin]) if bdw.returncode == 0 else bdw
        check(
            bdw.returncode == 0 and redw.returncode == 0 and redw.stderr == ""
            and "DW_TAG_compile_unit" in redw.stdout and "DW_TAG_subprogram" in redw.stdout
            and "main.swt" in redw.stdout and rdw.returncode == 0 and rdw.stdout.strip() == "a64-abi=110:0",
            "AArch64 DWARF (-g) on static PIE: valid .debug_info/.debug_line (0 readelf warnings) + runs under QEMU",
            bdw.stderr or redw.stderr or rdw.stderr,
        )

        obj_pkg = make_pkg(td, "a64_obj", """use std.rt (to_int)

extern "C" {
  fn host_add(a: Int, b: Int) -> Int
}

export "C" fn sweat_compute(x: Int) -> Int {
  let msg = "a64-rodata-reloc"
  let y = unsafe { host_add(x, 7) }
  y + to_int(msg.len())
}
""", kind="lib")
        obj_plain = os.path.join(td, "a64_obj.o")
        obj_dbg = os.path.join(td, "a64_obj_g.o")
        bo1 = build(compiler, obj_pkg, obj_plain, ["--target", "aarch64", "--emit-obj"])
        bo2 = build(compiler, obj_pkg, obj_dbg, ["--target", "aarch64", "--emit-obj", "-g"])
        re_o = run_cmd([READELF, "-W", "-h", "-S", "-r", "-s", obj_dbg]) if bo2.returncode == 0 else bo2
        re_odw = run_cmd([READELF, "--debug-dump=info", "--debug-dump=decodedline", obj_dbg]) if bo2.returncode == 0 else bo2
        od_o = run_cmd([LLVM_OBJDUMP, "-d", "-r", obj_dbg]) if (bo2.returncode == 0 and os.path.exists(LLVM_OBJDUMP)) else None

        check(
            bo1.returncode == 0 and bo2.returncode == 0
            and re_o.returncode == 0 and re_o.stderr == ""
            and "ELF64" in re_o.stdout and "REL (Relocatable file)" in re_o.stdout
            and "AArch64" in re_o.stdout
            and "R_AARCH64_ADR_PREL_PG_HI21" in re_o.stdout
            and "R_AARCH64_ADD_ABS_LO12_NC" in re_o.stdout
            and "R_AARCH64_CALL26" in re_o.stdout
            and ".note.GNU-stack" in re_o.stdout
            and "sweat_compute" in re_o.stdout and "host_add" in re_o.stdout
            and ".debug_info" in re_o.stdout and ".debug_line" in re_o.stdout
            and re_odw.returncode == 0 and re_odw.stderr == ""
            and "DW_TAG_compile_unit" in re_odw.stdout
            and (od_o is None or (od_o.returncode == 0 and "sweat_compute" in od_o.stdout)),
            "AArch64 --emit-obj (-g): ELF64 ET_REL EM_AARCH64, ADRP/ADD/CALL26 relocs, .note.GNU-stack, DWARF, llvm-objdump clean",
            bo1.stderr or bo2.stderr or re_o.stderr or re_odw.stderr,
        )

        print("\n=== 7. Native --target wasm32: Binary Validation & Standalone WASI hello ===")
        test_wasm_reachability(compiler, td)
        test_wasi_clocks(compiler, td)
        test_wasi_random(compiler, td)
        test_pool_portability(compiler, td)
        test_array_iteration(compiler, td)
        test_float_store_order(compiler, td)
        test_buffer_wipe(compiler, td)
        test_print_lines(compiler, td)
        test_wasi_stdin(compiler, td)
        test_wasi_streams(compiler, td)
        w_hello = os.path.join(td, "hello.wasm")
        bwh = build(compiler, hello_dir, w_hello, ["--target", "wasm32"])
        sec_ok = False
        if bwh.returncode == 0:
            wbuf = open(w_hello, "rb").read()
            secs = parse_wasm_sections(wbuf)
            sids = {s for s, _ in secs}
            sec_ok = {1, 2, 3, 5, 7, 10, 11}.issubset(sids)
        rwh = run_wasm_wasi(w_hello) if bwh.returncode == 0 else bwh
        check(
            bwh.returncode == 0 and sec_ok and rwh.returncode == 0 and rwh.stdout == "Hello, world!\n",
            f"Wasm32 examples/hello valid Wasm 1.0 binary ({os.path.getsize(w_hello) if bwh.returncode == 0 else -1} B) + WASI Node run",
            bwh.stderr or rwh.stderr or repr(rwh.stdout),
        )

        tail_pkg = make_pkg(td, "tail_effects", """module tail_effects.main
use std.rt (heap_live_count)
effect Ask[T] { fn read() -> T }
struct Pair { first: Int, second: Int }
effect Transform { fn apply(p: Pair) -> Pair }
effect Calc {
  fn step(x: Int, delta: Int) -> Int
  fn done() -> Unit
}
fn read() Ask[Int] -> Int { perform Ask[Int].read() }
fn twice() Ask[Int] -> Int { read() + read() }
fn compute() Calc, Ask[Int] -> Int {
  let a = perform Calc.step(5,2)
  perform Calc.done()
  a + read()
}
fn main() {
  let before = heap_live_count()
  var hits = 0
  let offset = 11
  let count = handle {
    let first = twice()
    let middle = handle { twice() } with Ask[Int] { fn read(resume) { resume(read() + 3) } }
    let tail = handle { compute() } with Calc {
      fn step(x, delta, resume) { resume(x + delta + read()) }
      fn done(resume) { resume() }
    }
    first + middle + tail
  } with Ask[Int] { fn read(resume) {
    hits += 1
    let value = offset
    resume(value)
  } }
  assert count == 79
  assert hits == 6
  let text_len = handle {
    let s = perform Ask[String].read()
    s.len()
  } with Ask[String] { fn read(resume) { resume("some" + " text") } }
  assert text_len == 9usize
  let first = handle {
    let p = perform Transform.apply(Pair(first: 3, second: 8))
    p.first
  } with Transform { fn apply(p, resume) { resume(Pair(first: p.second, second: p.first)) } }
  assert first == 8
  assert heap_live_count() == before
}
""")
        for mode in ([], ["--release"]):
            dest = os.path.join(td, "tail_effects.wasm")
            r = build(compiler, tail_pkg, dest, ["--target", "wasm32", *mode])
            if r.returncode == 0:
                r = run_wasm_wasi(dest)
            check(r.returncode == 0,
                  f"Wasm one-shot tail resume, nested dispatch, capture mutation, generic effects and aggregate results {mode}",
                  r.stderr)

        abort_pkg = make_pkg(td, "abort_effects", """module abort_effects.main
use std.rt (heap_live_count)
effect Stop { fn stop(message: String) -> Int }
effect Read { fn read() -> Int }
struct Guard { depth: Int, log: Box[List[Int]] }
impl Drop for Guard {
  fn drop(inout self) {
    let n = handle { perform Read.read() } with Read { fn read() { self.depth } }
    var entries = self.log.get()
    entries.push(n)
    self.log.set(entries)
  }
}
fn pair(a: String, n: Int) -> Int {
  assert false
  n
}
fn descend(depth: Int, log: Box[List[Int]]) Stop -> Int {
  let guard = Guard(depth: depth, log: log)
  let owned = "allocated " + String.from_int(guard.depth)
  if depth == 0 { return pair(owned + " argument", perform Stop.stop(owned)) }
  let n = descend(depth - 1, log)
  assert false
  n + 1
}
fn exercise() {
  let log = Box.new(List.empty.[Int]())
  var visited = 0
  let result = handle {
    let n = handle { descend(4, log) } with Read { fn read(resume) { resume(1) } }
    assert false
    String.from_int(n)
  } with Stop {
    fn stop(message) {
      visited += 1
      message + " returned"
    }
  }
  assert visited == 1 && result == "allocated 0 returned"
  let entries = log.get()
  assert entries.len() == 5usize
  for i in 0..5 { assert entries[i] == i }
  let from_clause = handle {
    handle { perform Read.read() + 10 } with Read {
      fn read(resume) {
        let n = perform Stop.stop("outer")
        resume(n)
      }
    }
  } with Stop { fn stop(message) { if message == "outer" { 77 } else { 0 } } }
  assert from_clause == 77
}
fn main() {
  let before = heap_live_count()
  for _ in 0..10 { exercise() }
  assert before == heap_live_count()
}
""")
        for mode in ([], ["--release"]):
            dest = os.path.join(td, "abort_effects.wasm")
            r = build(compiler, abort_pkg, dest, ["--target", "wasm32", *mode])
            if r.returncode == 0:
                r = run_wasm_wasi(dest)
            check(r.returncode == 0,
                  f"Wasm handler abort through calls and nested handlers, managed results, argument cleanup and LIFO drops {mode}",
                  r.stderr)

        direct_pkg = make_pkg(td, "direct_resume", """module direct_resume.main
use std.rt (heap_live_count)
effect Pick { fn choose(n: Int) -> Int }
effect Text { fn text() -> String }
fn exercise() {
  var calls = 0
  let one = handle { perform Pick.choose(6) } with Pick {
    fn choose(n, resume) {
      let resumed = resume(n * 2)
      calls += 1
      resumed + 1
    }
  }
  assert one == 13 && calls == 1
  let many = handle { perform Pick.choose(4) * 10 + 1 } with Pick multishot {
    fn choose(n, resume) {
      let first = resume(n + 1)
      let second = resume(n + 2)
      calls += 2
      first * second
    }
  }
  assert many == 3111 && calls == 3
  let words = handle { perform Text.text() } with Text multishot {
    fn text(resume) {
      let first = resume("a" + "b")
      let second = resume("c" + "d")
      first + second
    }
  }
  assert words == "abcd"
}
fn main() {
  exercise()
  assert heap_live_count() == 0
}
""")
        for mode in ([], ["--release"]):
            dest = os.path.join(td, "direct_resume.wasm")
            r = build(compiler, direct_pkg, dest, ["--target", "wasm32", *mode])
            if r.returncode == 0:
                r = run_wasm_wasi(dest)
            check(r.returncode == 0, f"Wasm non-tail and multishot direct performs with owned resume results {mode}", r.stderr)

        chain_pkg = make_pkg(td, "chain_frames", """module chain_frames.main
use std.rt (heap_live_count, to_int)
effect Pick { fn choose(n: Int) -> Int }
struct Guard { state: Box[Int] }
impl Drop for Guard { fn drop(inout self) { self.state.set(self.state.get() + 1) } }
fn mark(log: Box[Int], digit: Int) { log.set(log.get() * 10 + digit) }
fn leaf(s: String, log: Box[Int]) Pick -> Int {
  mark(log, 2)
  let saved = s + "!"
  let n = perform Pick.choose(to_int(saved.len()))
  mark(log, 3)
  n + to_int(saved.len())
}
fn outer(s: String, log: Box[Int]) Pick -> String {
  mark(log, 1)
  let saved = s + "?"
  let n = leaf(saved, log)
  mark(log, 4)
  saved + String.from_int(n)
}
fn guarded(dropped: Box[Int]) Pick -> Int {
  let guard = Guard(state: dropped)
  let value = perform Pick.choose(5)
  value + 2
}
fn consume(g: Guard) {}
fn after_move(log: Box[Int]) Pick -> Int {
  let moved = Guard(state: log)
  consume(moved)
  let v = perform Pick.choose(0)
  v + 3
}
effect Text { fn word() -> String }
fn word_len() Text -> Int {
  let text = perform Text.word()
  to_int(text.len())
}
fn exercise() {
  let log = Box.new(0)
  let word = handle { outer("hi", log) } with Pick multishot {
    fn choose(n, resume) {
      mark(log, 5)
      let a = resume(n)
      let b = resume(n + 2)
      a + "|" + b
    }
  }
  assert word == "hi?8|hi?10" && log.get() == 1253434
  let dropped = Box.new(0)
  let one = handle { guarded(dropped) } with Pick {
    fn choose(n, resume) {
      assert dropped.get() == 0
      let val = resume(n)
      assert dropped.get() == 1
      val + 20
    }
  }
  assert one == 27 && dropped.get() == 1
  let moved = handle { after_move(dropped) } with Pick multishot {
    fn choose(n, resume) { resume(2) + resume(3) }
  }
  assert moved == 11 && dropped.get() == 2
  let lengths = handle { word_len() } with Text multishot {
    fn word(resume) { resume("a" + "b") * resume("abc" + "d") }
  }
  assert lengths == 8
}
fn main() {
  exercise()
  assert heap_live_count() == 0
}
""")
        branch_pkg = make_pkg(td, "resumed_branch", """module resumed_branch.main
use std.rt (heap_live_count)
effect Next { fn next() -> Int }
effect Flag { fn flag() -> Bool }
fn gate(log: Box[Int], take: Bool) -> Bool {
  log.set(log.get() + 1)
  take
}
fn inner() Next -> String {
  let prefix = "s" + "!"
  let n = perform Next.next()
  let ending = if n % 2 == 0 { "e" } else { "o" }
  prefix + String.from_int(n) + ending
}
fn conditional(log: Box[Int], take: Bool) Next -> String {
  if gate(log, false) { "wrong" } else {
    if gate(log, take) { inner() } else { "skipped" }
  }
}
fn from_guard(log: Box[Int]) Flag -> Int {
  let n = if perform Flag.flag() { 2 } else { 5 }
  if gate(log, n > 0) { n * 10 } else { 0 }
}
fn choose(log: Box[Int], take: Bool) -> String {
  handle { conditional(log, take) } with Next multishot {
    fn next(resume) { resume(2) + "|" + resume(3) }
  }
}
fn run() {
  let log = Box.new(0)
  assert choose(log, true) == "s!2e|s!3o"
  assert log.get() == 2
  assert choose(log, false) == "skipped"
  assert log.get() == 4
  let n = handle { from_guard(log) } with Flag multishot {
    fn flag(resume) { resume(true) + resume(false) }
  }
  assert n == 70 && log.get() == 6
}
fn main() {
  run()
  assert heap_live_count() == 0
}
""")
        borrow_pkg = make_pkg(td, "borrowed_frames", """module borrowed_frames.main
use std.rt (heap_live_count)
effect Next { fn next() -> Int }
struct Pair { first: Int, word: String }
fn leaf(inout number: Int, ref text: String) Next -> String {
  let n = perform Next.next()
  number += n
  text + String.from_int(number)
}
fn forward(inout number: Int, ref text: String) Next -> String {
  let answer = leaf(inout number, text)
  answer + String.from_int(number)
}
fn owned() Next -> String {
  var pair = Pair(first: 10, word: "x" + "y")
  let label = pair.word
  let answer = forward(inout pair.first, label)
  answer + "/" + String.from_int(pair.first)
}
fn update(inout word: String) Next -> String {
  let n = perform Next.next()
  word = word + String.from_int(n)
  word
}
fn field(inout pair: Pair) Next -> String {
  let value = update(inout pair.word)
  value + ":" + pair.word
}
fn own_words() Next -> String {
  var pair = Pair(first: 0, word: "a" + "b")
  let value = field(inout pair)
  value + "/" + pair.word
}
fn run() {
  let a = handle { owned() } with Next multishot {
    fn next(resume) { resume(2) + "|" + resume(3) }
  }
  assert a == "xy1212/12|xy1313/13"
  var outside = 10
  let label = "x" + "y"
  let b = handle { forward(inout outside, label) } with Next multishot {
    fn next(resume) { resume(2) + "|" + resume(3) }
  }
  assert b == "xy1212|xy1515" && outside == 15
  let words = handle { own_words() } with Next multishot {
    fn next(resume) { resume(4) + "|" + resume(5) }
  }
  assert words == "ab4:ab4/ab4|ab5:ab5/ab5"
  var original = Pair(first: 0, word: "m" + "n")
  let once = handle { field(inout original) } with Next {
    fn next(resume) { let r = resume(8)
      r + "!" }
  }
  assert once == "mn8:mn8!" && original.word == "mn8"
}
fn main() {
  run()
  assert heap_live_count() == 0
}
""")
        paths_source = """use std.rt (heap_live_count, exit)
effect Next { fn next() -> String
  fn other() -> Int }
struct Guard { count: Box[Int] }
impl Drop for Guard { fn drop(inout self) { self.count.set(self.count.get() + 1) } }
fn leaf() Next -> String { perform Next.next() + "!" }
fn wrap() Next -> String {
  let label = "wr" + "ap"
  let resumed = leaf()
  label + resumed
}
fn guard_wrap(count: Box[Int]) Next -> String {
  let local = Guard(count: count)
  leaf()
}
fn route(k: Int, count: Box[Int]) Next -> String {
  if k < 0 { guard_wrap(count) } else {
    if k == 0 { leaf() } else { wrap() }
  }
}
fn alternatives(k: Bool) Next -> String {
  let label = "ow" + "ned"
  if k { perform Next.next() + label } else { perform Next.next() + "?" }
}
fn alt_pair(k: Bool) -> String {
  handle { alternatives(k) } with Next multishot {
    fn next(resume) { resume("a" + "a") + "/" + resume("b" + "b") }
    fn other(resume) { "unused" }
  }
}
fn route_pair(k: Int, count: Box[Int]) -> String {
  handle { route(k, count) } with Next multishot {
    fn next(resume) { resume("a" + "a") + "/" + resume("b" + "b") }
    fn other(resume) { "unused" }
  }
}
fn mixed_word() Next -> Int {
  let word = perform Next.next()
  if word == "xy" { 12 } else { 2 }
}
fn varied(which: Bool) -> Int {
  handle { mixed(which) } with Next multishot {
    fn other(resume) { resume(1) + resume(4) }
    fn next(resume) { resume("x" + "y") * resume("ignored") }
  }
}
fn mixed(which: Bool) Next -> Int {
  if which { perform Next.other() + 11 } else { mixed_word() }
}
"""
        paths_pkg = make_pkg(td, "tagged_paths", paths_source + """fn run() {
  assert alt_pair(true) == "aaowned/bbowned" && alt_pair(false) == "aa?/bb?"
  assert varied(true) == 27 && varied(false) == 24
  let count = Box.new(0)
  assert route_pair(0, count) == "aa!/bb!"
  assert route_pair(1, count) == "wrapaa!/wrapbb!"
  let single = handle { route(-1, count) } with Next {
    fn next(resume) { let word = resume("on" + "ce")
      assert count.get() == 1
      word + "?" }
    fn other(resume) { "unused" }
  }
  assert single == "once!?" && count.get() == 1
}
fn main() { run()
  assert heap_live_count() == 0 }
""")
        active_pkg = make_pkg(td, "tagged_resource", paths_source + """fn main() io {
  let count = Box.new(0)
  let result = handle { route(-1, count) } with Next multishot {
    fn next() { exit(7)
      "" }
    fn other() { "" }
  }
  exit(9)
}
""")
        affine_pkg = make_pkg(td, "chain_affine", """module chain_affine.main
use std.rt (exit)
effect Next { fn get() -> Int }
struct Guard { state: Box[Int] }
impl Drop for Guard { fn drop(inout self) { self.state.set(7) } }
fn leaf(log: Box[Int]) Next -> Int {
  let saved = Guard(state: log)
  let v = perform Next.get()
  v + 3
}
fn main() io {
  let log = Box.new(0)
  let n = handle { leaf(log) } with Next multishot { fn get() { exit(4)
    0 } }
  exit(n)
}
""")
        twice_pkg = make_pkg(td, "chain_double", """module chain_double.main
use std.rt (exit)
effect Read { fn get() -> Int }
fn read() Read -> Int { perform Read.get() + 10 }
fn main() io {
  let n = handle { read() } with Read { fn get(resume) { let _ = resume(5)
    resume(7) } }
  exit(n)
}
""")
        for pkg, expected, label in [
            (chain_pkg, 0, "typed caller frames preserve side effects, owned values, and one-shot drops"),
            (borrow_pkg, 0, "resumes rebase borrowed locals and fields and preserve exterior references"),
            (branch_pkg, 0, "resumes preserve chosen branches and evaluate guards exactly once"),
            (paths_pkg, 0, "resumes choose the active site, operation type and stack depth"),
            (active_pkg, 101, "multishot capture diagnoses an affine owner on the active caller path"),
            (affine_pkg, 101, "live affine owner rejects multishot capture before clause entry"),
            (twice_pkg, 101, "cross-function one-shot traps on the second resume"),
        ]:
            for mode in ([], ["--release"]):
                dest = os.path.join(td, "chain.wasm")
                built = build(compiler, pkg, dest, ["--target", "wasm32", *mode])
                ran = run_wasm_wasi(dest) if built.returncode == 0 else built
                check(built.returncode == 0 and ran.returncode == expected, f"Wasm {label} {mode}", ran.stderr)

        double_pkg = make_pkg(td, "double_resume", """module double_resume.main
use std.rt (exit)
effect Next { fn get() -> Int }
fn main() io {
  let n = handle { perform Next.get() } with Next {
    fn get(resume) { let a = resume(1)
      resume(a + 1) }
  }
  exit(n)
}
""")
        dest = os.path.join(td, "double_resume.wasm")
        r = build(compiler, double_pkg, dest, ["--target", "wasm32"])
        ran = run_wasm_wasi(dest) if r.returncode == 0 else r
        check(r.returncode == 0 and ran.returncode == 101, "Wasm one-shot direct continuation traps on the second resume", ran.stderr)

        partial_pkg = make_pkg(td, "partial_init", """module partial_init.main
use std.rt (heap_live_count)
effect Next { fn number() -> Int
  fn word() -> String }
struct Part { a: String, n: Int }
fn run() {
  let n = handle {
    let pair = Part(a: "a" + "b", n: perform Next.number())
    pair.n
  } with Next { fn number() { 17 }
    fn word() { 18 } }
  assert n == 17
  let words = handle {
    let pair = ("first" + " tuple", ["first" + " array", "left " + perform Next.word()])
    "completed"
  } with Next { fn number() { "number" }
    fn word() { "returned" + " string" } }
  assert words == "returned string"
}
fn main() {
  run()
  assert heap_live_count() == 0
}
""")
        for mode in ([], ["--release"]):
            dest = os.path.join(td, "partial_init.wasm")
            r = build(compiler, partial_pkg, dest, ["--target", "wasm32", *mode])
            if r.returncode == 0:
                r = run_wasm_wasi(dest)
            check(r.returncode == 0, f"Wasm abort drops initialized fields in partial nested aggregates and strings {mode}", r.stderr)

        drop_pkg = make_pkg(td, "drop_effect", """module drop_effect.main
effect Stop { fn stop() -> Int }
struct Guard { x: Int }
impl Drop for Guard {
  fn drop(inout self) Stop {
    let v = perform Stop.stop()
    assert v == self.x
  }
}
fn inner() Stop { let _ = Guard(x: 1) }
fn main() {
  let n = handle { inner()
    1 } with Stop { fn stop() { 7 } }
  assert n == 7
}
""")
        dest = os.path.join(td, "drop_effect.wasm")
        r = build(compiler, drop_pkg, dest, ["--target", "wasm32"])
        check(r.returncode != 0 and "E0801" in r.stderr and not os.path.exists(dest),
              "Wasm build rejects a destructor with an escaping named effect before publishing", r.stderr)

        for label, clause, qualifier, expected, resumes in [
            ("non_tail", "resume(7) + 1", "", 18, True),
            ("double", "let _ = resume(5)\n resume(7)", "", 17, False),
            ("multishot", "resume(7)", "multishot", 17, True),
        ]:
            pkg = make_pkg(td, "recursive_" + label, f"""module recursive_{label}.main
effect Read {{ fn get() -> Int }}
fn read(n: Int) Read -> Int {{ if n > 0 {{ read(n - 1) }} else {{ perform Read.get() + 10 }} }}
fn main() {{
  let n = handle {{ read(2) }} with Read {qualifier} {{ fn get(resume) {{ {clause} }} }}
  assert n == {expected}
}}
""")
            for mode in ([], ["--release"]):
                dest = os.path.join(td, "recursive_" + label + ".wasm")
                r = build(compiler, pkg, dest, ["--target", "wasm32", *mode])
                built = r.returncode == 0
                if built:
                    r = run_wasm_wasi(dest)
                if resumes:
                    check(r.returncode == 0, f"Wasm {label} effect clause resumes a recursive caller chain {mode}", r.stderr)
                else:
                    check(built and r.returncode != 0 and "unreachable" in r.stderr,
                          f"Wasm {label} effect clause traps on a second one-shot resume of a recursive caller chain {mode}", r.stderr)

        sequence_pkg = make_pkg(td, "nested_sequence", """module nested_sequence.main
use std.rt (heap_live_count)
effect Ask { fn text(prefix: String) -> String
  fn number(prefix: String) -> Int }
effect Step { fn step(k: Int) -> Int }
fn mark(log: Box[Int], n: Int) { log.set(log.get() * 10 + n) }
fn program(prefix: String, log: Box[Int]) Ask -> String {
  mark(log, 1)
  let a = perform Ask.text(prefix)
  mark(log, 2)
  let middle = prefix + a
  let n = perform Ask.number(middle)
  mark(log, 3)
  middle + String.from_int(n)
}
struct Guard { log: Box[Int], k: Int }
impl Drop for Guard { fn drop(inout self) { mark(self.log, self.k) } }
fn guards(log: Box[Int]) Step -> Int {
  let first = Guard(log: log, k: 1)
  let a = perform Step.step(1)
  let second = Guard(log: log, k: 2)
  let b = perform Step.step(2)
  a + b
}
fn run() {
  let base = "p" + ":"
  let log = Box.new(0)
  let output = handle { program(base, log) } with Ask multishot {
    fn text(s, resume) {
      mark(log, 4)
      let a = resume("A" + "a")
      let b = resume("B" + "b")
      a + "/" + b
    }
    fn number(s, resume) {
      mark(log, 5)
      let x = resume(6)
      let y = resume(7)
      x + "-" + y
    }
  }
  assert output == "p:Aa6-p:Aa7/p:Bb6-p:Bb7"
  assert log.get() == 1425332533
  let nested = handle {
    let s = perform Ask.text(base)
    let a = base + s
    let n = perform Ask.number(a)
    a + String.from_int(n)
  } with Ask {
    fn text(s, resume) { let x = resume("X" + "y")
      x + "!" }
    fn number(s, resume) { let y = resume(9)
      y + "?" }
  }
  assert nested == "p:Xy9?!"
  let dropped = Box.new(0)
  let cut = handle { guards(dropped) } with Step {
    fn step(k, resume) {
      if k == 1 { let n = resume(18)
        assert dropped.get() == 21
        n + 6 } else { 40 }
    }
  }
  assert cut == 46 && dropped.get() == 21
}
fn main() { run()
  assert heap_live_count() == 0 }
""")
        sequence_affine_pkg = make_pkg(td, "later_affine", """module later_affine.main
use std.rt (exit)
effect Step { fn step(k: Int) -> Int }
struct Guard { k: Int }
impl Drop for Guard { fn drop(inout self) {} }
fn work() Step -> Int {
  let a = perform Step.step(1)
  let g = Guard(k: a)
  let b = perform Step.step(2)
  b + g.k
}
fn main() io {
  let n = handle { work() } with Step multishot {
    fn step(k, resume) { if k == 1 { resume(3) } else { exit(7)
      0 } }
  }
  exit(n)
}
""")
        sequence_kinds_pkg = make_pkg(td, "sequence_kinds", """module sequence_kinds.main
use std.rt (heap_live_count)
effect Sample { fn take() -> F64 }
effect Tick { fn tick() }
effect Flag { fn flag() -> Bool }
effect Halt { fn stop() -> Int }
effect Next { fn get(k: Int) -> Int }
fn float_pair(scale: F64) Sample -> F64 {
  let a = perform Sample.take() * scale
  let b = 3.0 + perform Sample.take()
  a + b
}
fn ticks(log: Box[Int]) Tick -> Int {
  perform Tick.tick()
  log.set(log.get() + 1)
  perform Tick.tick()
  log.set(log.get() + 1)
  log.get()
}
fn flags() Flag -> Int {
  let a = if perform Flag.flag() { 2 } else { 4 }
  let b = if perform Flag.flag() { 10 } else { 20 }
  a + b
}
fn child() Next -> Int {
  let a = perform Next.get(1)
  let b = perform Next.get(2)
  a + b
}
fn run() {
  let value = handle { float_pair(2.0) } with Sample multishot {
    fn take(resume) { resume(1.0) + resume(2.0) }
  }
  assert value == 30.0
  let log = Box.new(0)
  let count = handle { ticks(log) } with Tick {
    fn tick(resume) { let n = resume(())
      n + 1 }
  }
  assert count == 4 && log.get() == 2
  let selected = handle { flags() } with Flag multishot {
    fn flag(resume) { resume(true) + resume(false) }
  }
  assert selected == 72
  let cut = handle {
    let n = handle { child() } with Next {
      fn get(k, resume) {
        if k == 1 { let result = resume(7)
          result + 100 } else { perform Halt.stop() }
      }
    }
    n + 2
  } with Halt { fn stop() { 42 } }
  assert cut == 42
}
fn main() { run()
  assert heap_live_count() == 0 }
""")
        for pkg, expected, label in [
            (sequence_pkg, 0, "sequential nested resumes preserve owned values, effect order and Drop"),
            (sequence_affine_pkg, 101, "multishot rechecks affine owners at a later sequential suspension"),
            (sequence_kinds_pkg, 0, "restored scalar, float and unit results propagate an outer abort"),
        ]:
            for mode in ([], ["--release"]):
                dest = os.path.join(td, "sequence.wasm")
                built = build(compiler, pkg, dest, ["--target", "wasm32", *mode])
                ran = run_wasm_wasi(dest) if built.returncode == 0 else built
                check(built.returncode == 0 and ran.returncode == expected, f"Wasm {label} {mode}", ran.stderr)

        nested_call_src = """use std.rt (heap_live_count, exit)
effect Next { fn get(k: Int) -> Int }
fn mark(log: Box[String], part: String) { log.set(log.get() + part) }
fn leaf(log: Box[String]) Next -> Int {
  mark(log, "L")
  let a = perform Next.get(1)
  mark(log, "M")
  let b = perform Next.get(2)
  mark(log, "N")
  a + b
}
fn middle(prefix: String, log: Box[String]) Next -> String {
  mark(log, "B")
  let saved = prefix + "m"
  let n = leaf(log)
  mark(log, "C")
  saved + String.from_int(n)
}
fn parent(prefix: String, log: Box[String]) Next -> String {
  mark(log, "P")
  let saved = prefix + "p"
  let result = middle(prefix, log)
  mark(log, "Q")
  saved + result
}
struct Guard { log: Box[String], name: String }
impl Drop for Guard { fn drop(inout self) { mark(self.log, self.name) } }
fn caller_drop(log: Box[String]) Next -> Int {
  let guard = Guard(log: log, name: "D" + "!")
  let a = leaf(log)
  a + 1
}
"""
        nested_call_pkg = make_pkg(td, "nested_callers", nested_call_src + """fn run() {
  let log = Box.new("")
  let prefix = "*" + ":"
  let combined = handle {
    mark(log, "H")
    let state = "h" + "!"
    let answer = parent(prefix, log)
    mark(log, "Z")
    state + answer
  } with Next multishot {
    fn get(k, resume) {
      if k == 1 {
        mark(log, "A")
        resume(1) + "/" + resume(2)
      } else {
        mark(log, "D")
        resume(10) + "-" + resume(20)
      }
    }
  }
  assert combined == "h!*:p*:m11-h!*:p*:m21/h!*:p*:m12-h!*:p*:m22"
  assert log.get() == "HPBLAMDNCQZNCQZMDNCQZNCQZ"
  log.set("")
  let cut = handle { caller_drop(log) + 3 } with Next {
    fn get(k, resume) {
      if k == 2 { 41 } else {
        let a = resume(5)
        assert log.get() == "LMD!"
        a + 1
      }
    }
  }
  assert cut == 42 && log.get() == "LMD!"
}
fn main() { run()
  assert heap_live_count() == 0 }
""")
        caller_guard_pkg = make_pkg(td, "active_caller_guard", nested_call_src + """fn main() io {
  let log = Box.new("")
  let n = handle { caller_drop(log) + 3 } with Next multishot {
    fn get(k, resume) { exit(7)
      0 }
  }
  exit(n)
}
""")
        for pkg, expected, label in [
            (nested_call_pkg, 0, "sequential resumes reenter caller suffixes with the original live state"),
            (caller_guard_pkg, 101, "sequential multishot capture checks every suspended caller for affine owners"),
        ]:
            for mode in ([], ["--release"]):
                dest = os.path.join(td, "sequential_callers.wasm")
                built = build(compiler, pkg, dest, ["--target", "wasm32", *mode])
                ran = run_wasm_wasi(dest) if built.returncode == 0 else built
                check(built.returncode == 0 and ran.returncode == expected, f"Wasm {label} {mode}", ran.stderr)

        dynamic_capture = make_pkg(td, "dynamic_capture", """module dynamic_capture.main
use std.io (println)
use std.rt (heap_live_count, to_int)
effect Next { fn next() -> Int }
struct Guard { log: Box[String], name: String }
impl Drop for Guard { fn drop(inout self) { self.log.set(self.log.get() + self.name) } }
fn descend(n: Int) Next -> Int {
  if n == 0 { perform Next.next() } else { descend(n - 1) + 1 }
}
fn down(n: Int) Next -> Int {
  if n == 0 { perform Next.next() } else {
    let s = "e" + String.from_int(n)
    let r = down(n - 1)
    r + to_int(s.len())
  }
}
fn guarded(n: Int, log: Box[String]) Next -> Int {
  if n == 0 { perform Next.next() } else {
    let g = Guard(log: log, name: "g" + String.from_int(n))
    let r = guarded(n - 1, log)
    log.set(log.get() + "r")
    r + 1
  }
}
fn even(n: Int, log: Box[String]) Next -> Int {
  if n == 0 { perform Next.next() } else {
    let s = "e" + String.from_int(n)
    let r = odd(n - 1, log)
    r + to_int(s.len())
  }
}
fn odd(n: Int, log: Box[String]) Next -> Int {
  if n == 0 { perform Next.next() } else {
    let g = "o" + log.get()
    let r = even(n - 1, log)
    r * 2 - r + 1
  }
}
fn value() Next -> Int { perform Next.next() }
fn apply(f: fn(Int) Next -> Int, n: Int) Next -> Int {
  let s = "x" + String.from_int(n)
  let v = f(n)
  v + to_int(s.len())
}
fn run() io {
  let a = handle { descend(3) } with Next multishot {
    fn next(resume) { let x = resume(4)
      let y = resume(5)
      x + y }
  }
  println(String.from_int(a))
  let deep = handle { descend(1500) } with Next { fn next(resume) { resume(4) * 2 } }
  println(String.from_int(deep))
  let owned = handle { down(3) } with Next multishot {
    fn next(resume) { let x = resume(1)
      let y = resume(100)
      x * 1000 + y }
  }
  println(String.from_int(owned))
  let log = Box.new("")
  let g = handle { guarded(3, log) } with Next { fn next(resume) { resume(1) * 2 } }
  println(String.from_int(g) + log.get())
  log.set("")
  let m = handle { even(6, log) } with Next multishot {
    fn next(resume) { let x = resume(1)
      let y = resume(100)
      x * 1000 + y }
  }
  println(String.from_int(m))
  let mm = handle { odd(1201, log) } with Next { fn next(resume) { resume(7) + 1 } }
  println(String.from_int(mm))
  let callback: fn() Next -> Int = value
  let i = handle { callback() * 3 } with Next multishot { fn next(resume) { resume(4) + resume(5) } }
  println(String.from_int(i))
  let base = "abc" + "def"
  let c = handle {
    let k = 10
    let add = fn(x: Int) Next -> Int {
      let t = base + "!"
      let got = value()
      got + x + k + to_int(t.len())
    }
    apply(add, 5) * 2
  } with Next multishot { fn next(resume) { resume(1) + resume(2) } }
  println(String.from_int(c))
}
fn main() io { run()
  println(String.from_int(to_int(heap_live_count()))) }
""")
        expected_dynamic = "15\n3008\n7106\n8rg1rg2rg3\n10109\n3057\n27\n102\n0\n"
        for mode in ([], ["--release"]):
            native = os.path.join(td, "dynamic_capture_native")
            wasm = os.path.join(td, "dynamic_capture.wasm")
            nb = build(compiler, dynamic_capture, native, mode)
            nr = run_cmd([native]) if nb.returncode == 0 else nb
            wb = build(compiler, dynamic_capture, wasm, ["--target", "wasm32", *mode])
            wr = run_wasm_wasi(wasm) if wb.returncode == 0 else wb
            check(nr.returncode == 0 and wr.returncode == 0 and nr.stdout == wr.stdout == expected_dynamic,
                  f"Wasm recursive, mutually recursive and indirect continuation capture matches native {mode}",
                  f"native={nr.stdout!r} {nr.stderr[-400:]} wasm={wr.stdout!r} {wr.stderr[-400:]}")

        # Native handled bodies run on a fixed 256 KiB fiber stack (4 KiB PROT_NONE guard),
        # independent of RLIMIT_STACK. Frames are constant per level (odd 128 B + even 208 B),
        # so mutual depth 1500 fits; overflowing the fiber must hit the guard page (SIGSEGV),
        # never corrupt adjacent memory.
        fiber_depth = make_pkg(td, "fiber_depth", """module fiber_depth.main
use std.io (println)
use std.env (args)
use std.rt (to_int)
effect Next { fn next() -> Int }
fn even(n: Int, log: Box[String]) Next -> Int {
  if n == 0 { perform Next.next() } else {
    let s = "e" + String.from_int(n)
    let r = odd(n - 1, log)
    r + to_int(s.len())
  }
}
fn odd(n: Int, log: Box[String]) Next -> Int {
  if n == 0 { perform Next.next() } else {
    let g = "o" + log.get()
    let r = even(n - 1, log)
    r * 2 - r + 1
  }
}
fn main() io {
  let a = args()
  let n = a[1usize].parse_int() else 0
  let log = Box.new("")
  let r = handle { odd(n, log) } with Next { fn next(resume) { resume(7) + 1 } }
  println(String.from_int(r))
}
""")
        targets = [("x86-64", [], [])]
        if os.path.exists(QEMU):
            targets.append(("aarch64", ["--target", "aarch64-linux"], [QEMU]))
        for arch, targ, runner in targets:
            for mode in ([], ["--release"]):
                exe = os.path.join(td, f"fiber_depth_{arch}")
                fb = build(compiler, fiber_depth, exe, [*targ, *mode])
                ok_run = run_cmd([*runner, exe, "1500"]) if fb.returncode == 0 else fb
                deep = subprocess.run([*runner, exe, "1000000"], capture_output=True, text=True, timeout=60,
                                      preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_CORE, (0, 0))) if fb.returncode == 0 else fb
                check(ok_run.returncode == 0 and ok_run.stdout == "3953\n"
                      and deep.returncode == -11 and deep.stdout == "",
                      f"{arch} mutual recursion depth 1500 fits the effect fiber; fiber overflow traps on its guard page {mode}",
                      f"ok={ok_run.returncode} {ok_run.stdout!r} {ok_run.stderr[-300:]} deep={deep.returncode} {deep.stdout!r}")

        inout_capture = make_pkg(td, "inout_capture", """module inout_capture.main
use std.io (println)
use std.rt (heap_live_count, to_int)
effect Next { fn next() -> Int }
fn bump(inout x: Int, n: Int) Next -> Int {
  let tag = "b" + String.from_int(n)
  if n == 0 {
    x += perform Next.next()
    x + to_int(tag.len()) - 2
  } else {
    let r = bump(inout x, n - 1)
    r + 1 + to_int(tag.len()) - 2
  }
}
fn bump_str(inout s: String, n: Int) Next -> String {
  if n == 0 {
    let k = perform Next.next()
    s = s + String.from_int(k)
    s
  } else {
    bump_str(inout s, n - 1) + "."
  }
}
fn bump_multi(inout x: Int, n: Int) Next -> Int {
  let own = "m" + String.from_int(n)
  if n == 0 {
    x += perform Next.next()
    x + to_int(own.len()) - 2
  } else {
    let a = bump_multi(inout x, n - 1)
    let b = bump_multi(inout x, n - 1)
    a + b + to_int(own.len()) - 2
  }
}
fn run_inout_suite() io {
  var ext = 1
  let r_ext = handle { bump(inout ext, 3) } with Next multishot {
    fn next(resume) { resume(1) + resume(2) }
  }
  let r_int = handle {
    var inner = 1
    let res = bump(inout inner, 3)
    res + inner
  } with Next multishot {
    fn next(resume) { resume(1) + resume(2) }
  }
  let s_int = handle {
    var txt = "a" + "b"
    let out = bump_str(inout txt, 2)
    out + ":" + txt
  } with Next multishot {
    fn next(resume) { resume(1) + "|" + resume(2) }
  }
  let r_one = handle {
    var inner = 10
    bump(inout inner, 2) + inner
  } with Next {
    fn next(resume) { resume(5) + 100 }
  }
  var c_abort = 0
  let r_abort = handle {
    var inner = 2
    bump_multi(inout inner, 2)
  } with Next multishot {
    fn next(resume) {
      c_abort += 1
      if c_abort == 2 { 77 } else { resume(1) + resume(2) }
    }
  }
  let r_multi = handle {
    var inner = 1
    bump_multi(inout inner, 1) + inner
  } with Next multishot {
    fn next(resume) { resume(1) + resume(2) }
  }
  println(String.from_int(r_ext) + "," + String.from_int(ext) + "," + String.from_int(r_int) + "," + s_int + "," + String.from_int(r_one) + "," + String.from_int(r_abort) + "," + String.from_int(r_multi))
}
fn main() io {
  let h0 = heap_live_count()
  run_inout_suite()
  assert heap_live_count() == h0
}
""")
        for mode in ([], ["--release"]):
            nat = os.path.join(td, f"inout_capture_nat_{len(mode)}")
            wout = os.path.join(td, f"inout_capture_{len(mode)}.wasm")
            bn = build(compiler, inout_capture, nat, [*mode])
            bw = build(compiler, inout_capture, wout, ["--target", "wasm32", *mode])
            rn = run_cmd([nat]) if bn.returncode == 0 else bn
            rw = run_wasm_wasi(wout) if bw.returncode == 0 else bw
            check(
                bn.returncode == 0 and bw.returncode == 0 and rn.returncode == 0 and rw.returncode == 0
                and rn.stdout == rw.stdout and rn.stdout.strip() == "12,4,16,ab1..:ab1|ab2..:ab2,132,277,42",
                f"Wasm dynamic inout/ref borrow rebasing & multi-perform abort matches native with 0 leaks {mode}",
                f"bn={bn.returncode} {bn.stderr} bw={bw.returncode} {bw.stderr} rn={rn.stdout!r} rw={rw.stdout!r} {rw.stderr}",
            )

        general_eff = make_pkg(td, "general_eff", """module general_eff.main
use std.io (println)
use std.rt (heap_live_count, to_int)
effect Choose { fn pick() -> Int }
effect Log { fn emit(v: Int) -> Int }
effect Abort { fn stop(v: Int) -> Int }

fn wrap[T](n: Int, x: T) Choose -> Int {
  if n == 0 { return perform Choose.pick() }
  wrap(n - 1, x) + 1
}

struct Holder {
  step: fn(Int) Choose -> Int,
}

fn named_step(n: Int) Choose -> Int {
  if n == 0 { perform Choose.pick() } else { named_step(n - 1) + 10 }
}

fn make_cb(bias: Int) -> fn(Int) Choose -> Int {
  fn(n: Int) Choose -> Int {
    let s = "cb" + String.from_int(bias)
    if n == 0 { perform Choose.pick() + bias + to_int(s.len()) - 3 } else { perform Choose.pick() + n }
  }
}

trait Stepper {
  fn step(ref self, n: Int) Choose -> Int
}

struct Adder {
  k: Int,
  tag: String,
}

impl Stepper for Adder {
  fn step(ref self, n: Int) Choose -> Int {
    if n == 0 { perform Choose.pick() + self.k + to_int(self.tag.len()) - 1 } else { self.step(n - 1) + 1 }
  }
}

struct Doubler {
  k: Int,
}

impl Stepper for Doubler {
  fn step(ref self, n: Int) Choose -> Int {
    if n == 0 { perform Choose.pick() * self.k } else { self.step(n - 1) + 2 }
  }
}

fn run_dyn(d: dyn Stepper, n: Int) Choose -> Int {
  d.step(n) + 1
}

fn walk_tree(n: Int) Choose -> Int {
  let label = "n" + String.from_int(n)
  if n == 0 { return perform Choose.pick() + to_int(label.len()) - 2 }
  let a = walk_tree(n - 1)
  let b = walk_tree(n - 1)
  a + b + to_int(label.len()) - 2
}

fn nested_eff(n: Int) Choose, Log -> Int {
  if n == 0 {
    let x = perform Choose.pick()
    perform Log.emit(x)
  } else {
    let a = nested_eff(n - 1)
    let b = nested_eff(n - 1)
    a + b
  }
}

fn nested_abort(n: Int) Choose, Abort -> Int {
  let keep = "k" + String.from_int(n)
  if n == 0 {
    let x = perform Choose.pick()
    if x == 2 { perform Abort.stop(99 + to_int(keep.len()) - 2) } else { x }
  } else {
    nested_abort(n - 1) + 1 + to_int(keep.len()) - 2
  }
}

fn main() io {
  let h0 = heap_live_count()

  // 1. Multiple generic specializations sharing one AST suspension site
  let r_gen = handle {
    let a = wrap(2, 42)
    let b = wrap(1, "hi" + "!")
    a + b
  } with Choose multishot {
    fn pick(resume) { resume(1) + resume(2) }
  }

  // 2. Arbitrary closure callees: List index cbs[i](), struct field obj.cb(), returned fn make_cb(k)(), named fn ref
  let r_clos = handle {
    var cbs: List[fn(Int) Choose -> Int] = List.empty()
    let cap = "cap" + "!"
    cbs.push(fn(n: Int) Choose -> Int { perform Choose.pick() + n + to_int(cap.len()) })
    cbs.push(named_step)
    let h = Holder(step: fn(n: Int) Choose -> Int { named_step(n) + 1 })
    let x = cbs[0usize](2)
    let y = cbs[1usize](1)
    let hf = h.step
    let z = hf(1)
    let w = make_cb(3)(0)
    x + y + z + w
  } with Choose multishot {
    fn pick(resume) { resume(1) + resume(2) }
  }

  // 3. Concrete effectful method + dyn Trait dispatch (parameter & local dyn binding)
  let r_dyn = handle {
    let a = Adder(k: 5, tag: "x")
    let b = Doubler(k: 3)
    let m1 = a.step(2)
    let m2 = run_dyn(ref a, 1)
    let d: dyn Stepper = ref b
    let m3 = d.step(1)
    m1 + m2 + m3
  } with Choose multishot {
    fn pick(resume) { resume(1) + resume(2) }
  }

  // 4. Recursive multi-perform binary tree (2^4 = 16 branches, owned String per frame)
  let r_tree = handle {
    walk_tree(2)
  } with Choose multishot {
    fn pick(resume) { resume(1) + resume(2) }
  }

  // 5. One-shot non-tail multi-perform with capturing closures
  let r_one = handle {
    let f = make_cb(4)
    let x = f(0)
    let y = walk_tree(1)
    x + y
  } with Choose {
    fn pick(resume) { resume(3) + 10 }
  }

  // 6. Nested effects: outer Log + inner Choose multishot
  var log_sum = 0
  let r_nest = handle {
    handle {
      nested_eff(1)
    } with Choose multishot {
      fn pick(resume) { resume(1) + resume(2) }
    }
  } with Log {
    fn emit(v, resume) {
      log_sum += v
      resume(v * 2)
    }
  }

  // 7. Nested outer aborting effect unwinding through inner dynamic stage
  let r_ab = handle {
    handle {
      nested_abort(2)
    } with Choose multishot {
      fn pick(resume) { resume(1) + resume(2) }
    }
  } with Abort {
    fn stop(v, resume) { v }
  }

  println(String.from_int(r_gen) + "," + String.from_int(r_clos) + "," + String.from_int(r_dyn) + "," + String.from_int(r_tree) + "," + String.from_int(r_one) + "," + String.from_int(r_nest) + "," + String.from_int(log_sum) + "," + String.from_int(r_ab))
  assert heap_live_count() == h0
}
""")
        for mode in ([], ["--release"]):
            nat = os.path.join(td, f"general_eff_nat_{len(mode)}")
            wout = os.path.join(td, f"general_eff_{len(mode)}.wasm")
            bn = build(compiler, general_eff, nat, [*mode])
            bw = build(compiler, general_eff, wout, ["--target", "wasm32", *mode])
            rn = run_cmd([nat]) if bn.returncode == 0 else bn
            rw = run_wasm_wasi(wout) if bw.returncode == 0 else bw
            check(
                bn.returncode == 0 and bw.returncode == 0 and rn.returncode == 0 and rw.returncode == 0
                and rn.stdout == rw.stdout and len(rn.stdout.strip()) > 0,
                f"Wasm general algebraic continuations (generics, closures, methods, dyn Trait, tree multi-perform, nested effects, 0 leaks) matches native {mode}",
                f"bn={bn.returncode} {bn.stderr} bw={bw.returncode} {bw.stderr} rn={rn.stdout!r} rw={rw.stdout!r} {rw.stderr}",
            )

        loop_pkg = make_pkg(td, "looped_sites", """module looped_sites.main
use std.io (println)
use std.rt (heap_live_count, to_int)
effect Next { fn next() -> Int }
effect Flag { fn flag() -> Bool }
enum Tag {
  word(String)
  num(Int)
}
struct Counter {
  cur: Int
  lim: Int
  label: String
}
impl Iterator for Counter {
  type Item = Int
  fn next(inout self) -> Option[Int] {
    if self.cur >= self.lim { return Option.none }
    let v = self.cur
    self.cur += 1
    Option.some(v)
  }
}
fn looped() Next -> Int {
  var n = 0
  for _ in 0..2 { n += perform Next.next() }
  n
}
fn mark(inout x: Int, digit: Int, v: Int) -> Int { x = x*10 + digit; v }
fn saved_bounds() Next -> Int {
  var n,x
  for i in mark(inout x,1,0)..mark(inout x,2,5) by (perform Next.next()) { n+=i }
  n+100*x
}
fn all_bounds() Next -> Int {
  var n
  for i in (perform Next.next())..(perform Next.next())+3 by (perform Next.next()) { n+=i }
  n
}
fn owned_stride(hi: Int) Next -> Int {
  var n
  for i in 1..hi by if hi>2 {
    let text = "t"+"wo"
    let step = perform Next.next()
    step+to_int(text.len())-3
  } else {1} { n+=i }
  n
}
fn count_and_body() Next -> Int {
  var n
  for i in 5 by (perform Next.next()) { n+=i; n+=perform Next.next() }
  n
}
fn literal_stride() Next -> Int {
  var n
  for i in 0..5 by 2 { n+=i; n+=perform Next.next() }
  n
}
fn condition_jump() Next -> Int {
  var n
  for i in 2 {
    while if (perform Next.next())==1 {continue} else {false} { n+=20 }
    n++
  }
  n
}
fn stride_jump() Next -> Int {
  var n
  let v = loop {
    for i in 5 by if (perform Next.next())==1 {break 77} else {2} { n+=i }
    break 9
  }
  n+v
}
fn unit_break() Next -> Int {
  var n
  loop { break if (perform Next.next())==1 { break if true {n+=7} } else {n+=3} }
  n
}
fn owned_break() Next -> Int {
  let v = loop {
    break if (perform Next.next())==1 { break Result.ok("ok"+"!") } else { Result.err(7) }
  }
  if let x = v { to_int(x.len()) } else { 11 }
}
fn check_headers() {
  // Each replay must pick up after the completed operands, including
  // their side effects, retained values and constant stride slots.
  let once = handle { saved_bounds() } with Next { fn next(resume) { resume(2)+0 } }
  assert once == 1206
  let saved = handle { saved_bounds() } with Next multishot { fn next(resume) { resume(1)+resume(2) } }
  assert saved == 2416
  let bounds = handle { all_bounds() } with Next multishot { fn next(resume) { resume(1)+resume(2) } }
  assert bounds == 46
  let owned = handle { owned_stride(5) } with Next multishot { fn next(resume) { resume(1)+resume(2) } }
  assert owned == 14
  let count = handle { count_and_body() } with Next multishot { fn next(resume) { resume(1)+resume(2) } }
  assert count == 644
  let stride = handle { literal_stride() } with Next multishot { fn next(resume) { resume(1)+resume(2) } }
  assert stride == 84
  let cond = handle { condition_jump() } with Next multishot { fn next(resume) { resume(1)+resume(2) } }
  assert cond == 4
  let jump = handle { stride_jump() } with Next multishot { fn next(resume) { resume(1)+resume(2) } }
  assert jump == 92
  let unit = handle { unit_break() } with Next multishot { fn next(resume) { resume(1)+resume(2) } }
  assert unit == 10
  let result = handle { owned_break() } with Next multishot { fn next(resume) { resume(1)+resume(2) } }
  assert result == 14
}
fn looped_list() Next -> Int {
  var xs: List[String] = List.empty()
  xs.push("a" + "1")
  xs.push("bb" + "2")
  var acc = 0
  for s in xs {
    let v = perform Next.next()
    acc += to_int(s.len()) + v
  }
  acc
}
fn looped_iter() Next -> Int {
  var acc = 0
  for k in Counter(cur: 0, lim: 2, label: "i" + "t") { acc += perform Next.next() + k * 10 }
  acc
}
fn while_and_loop() Next -> Int {
  var i = 0
  var total = 0
  while i < 2 {
    total += perform Next.next()
    i += 1
  }
  let lv = loop {
    let v = perform Next.next()
    total += v
    if total >= 4 { break total * 10 }
  }
  lv
}
fn match_eff(t: Tag) Next -> String {
  match t {
    .word(s) {
      let v = perform Next.next()
      s + ":" + String.from_int(v)
    }
    .num(x) {
      let v = perform Next.next()
      String.from_int(x + v)
    }
  }
}
fn fails_step() Next fails String -> Int {
  let v = perform Next.next()
  if v < 0 { fail "neg:" + String.from_int(v) }
  v * 3
}
fn fails_try() Next fails String -> Int {
  let a = fails_step()?
  let b = fails_step() else 50
  a + b
}
fn run() io {
  check_headers()
  let r0 = handle { looped() + 5 } with Next multishot { fn next(resume) { resume(1) + resume(2) } }
  assert r0 == 32
  let r1 = handle { looped_list() } with Next multishot { fn next(resume) { resume(1) + resume(2) } }
  let r2 = handle { looped_iter() } with Next multishot { fn next(resume) { resume(1) + resume(2) } }
  let r3 = handle { while_and_loop() } with Next multishot { fn next(resume) { resume(1) + resume(2) } }
  let r4 = handle { match_eff(Tag.word("h" + "i")) } with Next multishot { fn next(resume) { resume(4) + "|" + resume(5) } }
  let r5 = handle {
    match fails_try() {
      .ok(v) { "ok=" + String.from_int(v) }
      .err(e) { "err=" + e }
    }
  } with Next multishot { fn next(resume) { resume(-1) + "/" + resume(4) } }
  println(String.from_int(r1) + "," + String.from_int(r2) + "," + String.from_int(r3) + "," + r4 + "," + r5)
}
fn main() io {
  let h0 = heap_live_count()
  run()
  assert heap_live_count() == h0
}
""")
        nat_loop = os.path.join(td, "looped_sites_nat")
        bn = build(compiler, loop_pkg, nat_loop, [])
        rn = run_cmd([nat_loop]) if bn.returncode == 0 else bn
        for mode in ([], ["--release"], ["--no-opt"]):
            dest = os.path.join(td, "looped_sites.wasm")
            r = build(compiler, loop_pkg, dest, ["--target", "wasm32", *mode])
            rw = run_wasm_wasi(dest) if r.returncode == 0 else r
            check(bn.returncode == 0 and r.returncode == 0 and rn.returncode == 0 and rw.returncode == 0 and rn.stdout == rw.stdout,
                  f"Wasm multishot continuations across for/while/loop/match/fails/?/else match native with 0 leaks {mode}",
                  f"bn={bn.stderr} bw={r.stderr} nat={rn.stdout!r} {rn.stderr} wasm={rw.stdout!r} {rw.stderr}")

        simd_pkg = make_pkg(td, "wasm_simd128", """module wasm_simd128.main
use std.io (println)
use std.rt (
  heap_live_count, heap_alloc, heap_free, store_u8, copy_bytes, zeroed_bytes,
  mem_find_byte, mem_find_byte2, mem_find_pair, mem_count_byte,
  mem_find_range, mem_find_run_range, mem_first_diff, str_ptr, to_f64
)
fn run() io {
  let zb = zeroed_bytes(65usize)
  assert zb.len() == 65usize && zb[0usize] == 0u8 && zb[64usize] == 0u8
  let hay = "0123456789abcdef_hello_world_XY_0123456789abcdef_AAAA1234_end!"
  let hlen = hay.len()
  unsafe {
    let p = str_ptr(hay)
    let buf = heap_alloc(hlen)
    copy_bytes(buf, p, hlen)
    assert mem_first_diff(buf, p, hlen) == hlen
    assert mem_find_byte(buf, hlen, 88u8) == 29usize
    assert mem_find_byte2(buf, hlen, 90u8, 89u8) == 30usize
    assert mem_find_pair(buf, hlen, 104u8, 111u8, 4usize) == 17usize
    var zero_digits = 0usize
    for i in 0usize..hlen {
      assert mem_count_byte(buf, i, 48u8) == zero_digits
      if hay.byte_at(i) == 48u8 { zero_digits += 1usize }
    }
    assert mem_count_byte(buf, hlen, 65u8) == 4usize
    assert mem_find_range(buf, hlen, 65u8, 90u8) == 29usize
    assert mem_find_run_range(buf, hlen, 65u8, 90u8, 4usize) == 49usize
    store_u8(buf, 41usize, 35u8)
    assert mem_first_diff(buf, p, hlen) == 41usize
    heap_free(buf)
  }
  var a: List[F64] = List.empty()
  var b: List[F64] = List.empty()
  var c: List[F64] = List.empty()
  for i in 0..35 { a.push(to_f64(i) * 1.5); b.push(to_f64(i) * 0.25 + 1.0); c.push(0.0) }
  let shared = c
  for i in 0..35 { c[i] = a[i] * 2.0 + b[i] }
  assert shared[0usize] == 0.0 && c[34usize] == to_f64(34) * 3.25 + 1.0
  var bs: List[U8] = List.empty()
  for i in 0..53 { if i % 3 == 0 { bs.push(0u8) } else { bs.push(7u8) } }
  var nz = 0
  for i in 0..53 { if bs[i] != 0u8 { nz += 1 } }
  assert nz == 35
  var zero = U64.max - 17u64
  for i in 1..53 { if bs[i] == 0u8 { zero += 1u64 } }
  assert zero == U64.max
  println("WASM_SIMD128_OK")
}
fn main() io {
  let h0 = heap_live_count()
  run()
  assert heap_live_count() == h0
}
""")
        w_s1 = os.path.join(td, "wasm_simd128.wasm")
        w_s0 = os.path.join(td, "wasm_nosimd.wasm")
        bs1 = build(compiler, simd_pkg, w_s1, ["--target", "wasm32"])
        bs0 = build(compiler, simd_pkg, w_s0, ["--target", "wasm32", "--no-simd"])
        rs1 = run_wasm_wasi(w_s1) if bs1.returncode == 0 else bs1
        rs0 = run_wasm_wasi(w_s0) if bs0.returncode == 0 else bs0
        simd_bytes = open(w_s1, "rb").read() if bs1.returncode == 0 else b""
        check(bs1.returncode == 0 and bs0.returncode == 0 and rs1.returncode == 0 and rs0.returncode == 0
              and "WASM_SIMD128_OK" in rs1.stdout and rs1.stdout == rs0.stdout and 0xfd in simd_bytes,
              "Wasm SIMD128 (0xfd v128 mem_*/copy_bytes/zeroed_bytes/f64x2/i8x16) and --no-simd parity (0 leaks)",
              f"bs1={bs1.stderr} bs0={bs0.stderr} rs1={rs1.stdout!r} {rs1.stderr} rs0={rs0.stdout!r} {rs0.stderr}")

        temporary = make_pkg(td, "borrow_temporary", """module borrow_temporary.main
effect Next { fn next() -> Int }
fn combine(ref s: String) Next -> String {
  let n = perform Next.next()
  s + String.from_int(n)
}
fn main() {
  let result = handle { combine("owned" + " argument") } with Next multishot {
    fn next(resume) { resume(1) + resume(2) }
  }
  assert result == "owned argument1owned argument2"
}
""")
        dest = os.path.join(td, "borrow_temporary.wasm")
        r = build(compiler, temporary, dest, ["--target", "wasm32"])
        check(r.returncode != 0 and "E1401" in r.stderr and not os.path.exists(dest),
              "Wasm diagnoses a temporary borrowed across multishot suspension", r.stderr)

        owner_pkg = make_pkg(td, "owned_effect", """module owned_effect.main
use std.rt (heap_live_count, to_int)
effect Size { fn size(s: String) -> Int }
fn main() {
  let initial = heap_live_count()
  let n = handle {
    let value = perform Size.size("Swe" + "at")
    assert heap_live_count() == initial
    value
  } with Size {
    fn size(s, resume) {
      let text = s + "!"
      resume(to_int(text.len()))
    }
  }
  assert n == 6 && heap_live_count() == initial
}
""")
        dest = os.path.join(td, "owned_effect.wasm")
        r = build(compiler, owner_pkg, dest, ["--target", "wasm32"])
        if r.returncode == 0:
            r = run_wasm_wasi(dest)
        check(r.returncode == 0, "Wasm tail resume releases owned parameters and clause locals before resuming", r.stderr)

        op_pkg = make_pkg(td, "wasm_operation", """module wasm_operation.main
effect Read { fn get() -> Int }
export "C" fn read_value() Read -> Int { perform Read.get() }
""", kind="lib")
        op_wasm = os.path.join(td, "operation.wasm")
        r = build(compiler, op_pkg, op_wasm, ["--target", "wasm32"])
        if r.returncode == 0:
            r = run_cmd([NODE, "-e", "new WebAssembly.Module(require('fs').readFileSync(process.argv[1]))", op_wasm])
            valid = r.returncode == 0
        else:
            valid = "E1401" in r.stderr and "effect" in r.stderr and not os.path.exists(op_wasm)
        check(valid, "Wasm exported effect operation emits a valid module or a target diagnostic", r.stderr)

        print("\n=== 8. Native --target wasm32: Zero-Import Exported Pure Compute Library ===")
        wlib_pkg = make_pkg(td, "wmath", """use std.time (monotonic_ns)
fn unused_clock() io -> U64 { monotonic_ns() }

export "C" fn add32(a: I32, b: I32) -> I32 {
  let s = a + b
  s
}

export "C" fn fib(n: Int) -> Int {
  if n <= 1 {
    return n
  }
  var a = 0
  var b = 1
  var i = 2
  while i <= n {
    let nxt = a + b
    a = b
    b = nxt
    i += 1
  }
  b
}

export "C" fn hypot_sq(x: F64, y: F64) -> F64 {
  x * x + y * y
}

export "C" fn scale32(x: F32, k: F32) -> F32 {
  x * k + 1.5f32
}

export "C" fn bitwise(x: Int) -> Int {
  ((x << 3) | 5) ^ (x >> 1)
}

export "C" fn is_even(n: I32) -> Bool {
  (n % 2i32) == 0i32
}
""", kind="lib")
        w_math = os.path.join(td, "wmath.wasm")
        bwm = build(compiler, wlib_pkg, w_math, ["--target", "wasm32"])
        if bwm.returncode == 0:
            mbuf = open(w_math, "rb").read()
            msecs = parse_wasm_sections(mbuf)
            msids = {s for s, _ in msecs}
            no_imp_sec = 2 not in msids and {1, 3, 5, 7, 10}.issubset(msids)
            rwm = run_cmd([NODE, "-e", f"""
const fs = require('fs');
const buf = fs.readFileSync({w_math!r});
if (!WebAssembly.validate(buf)) throw new Error('validate failed');
const mod = new WebAssembly.Module(buf);
if (WebAssembly.Module.imports(mod).length !== 0) throw new Error('unexpected imports');
const inst = new WebAssembly.Instance(mod, {{}});
const e = inst.exports;
if (e.add32(17, 25) !== 42) throw new Error('add32');
if (e.fib(10n) !== 55n) throw new Error('fib');
if (e.hypot_sq(3.0, 4.0) !== 25.0) throw new Error('hypot_sq');
if (Math.abs(e.scale32(2.0, 3.0) - 7.5) > 1e-6) throw new Error('scale32');
if (e.bitwise(12n) !== (((12n << 3n) | 5n) ^ (12n >> 1n))) throw new Error('bitwise');
if (e.is_even(42) !== 1 || e.is_even(7) !== 0) throw new Error('is_even');
console.log('wmath-ok');
"""])
        else:
            no_imp_sec = False
            rwm = bwm
        check(
            bwm.returncode == 0 and no_imp_sec and rwm.returncode == 0 and rwm.stdout.strip() == "wmath-ok",
            "Wasm32 pure zero-import library (I32/Int/F64/F32/Bool/bitwise/loops) validated & called from Node",
            bwm.stderr or rwm.stderr or repr(rwm.stdout),
        )

        print("\n=== 9. Native --target wasm32: Full Language + Slab/RC Allocator (Node WASI, 0 leaks) ===")
        wfull_pkg = make_pkg(td, "wfull", """use std.io (println)
use std.rt (heap_live_count, to_int)

struct Vec2 {
  x: Int
  y: Int
}

impl Vec2 {
  fn sum(self) -> Int { self.x + self.y }
  fn scale(inout self, k: Int) -> Unit {
    self.x *= k
    self.y *= k
  }
}

enum Shape {
  circle(Int)
  rect(Int, Int)
  empty
}

fn area(s: Shape) -> Int {
  match s {
    .circle(r) { r * r * 3 }
    .rect(w, h) { w * h }
    .empty { 0 }
  }
}

fn bump(inout x: Int, d: Int) -> Unit {
  x += d
}

fn opt_chain(x: Int) -> Option[Int] {
  let a: Option[Int] = if x > 0 { Option.some(x * 3) } else { Option.none }
  let v = a?
  Option.some(v + 2)
}

fn str_fail(ok: Bool) fails String -> String {
  if !ok {
    fail "bad:" + "err"
  }
  "good:" + "ok"
}

fn use_fail(v: Int) fails String -> Int {
  if v < 0 { fail "neg" }
  v * 2 + 1
}

fn make_str_clos(pfx: String) -> fn(String) -> String {
  fn(s: String) -> String {
    pfx + ":" + s
  }
}

fn match_all(s: String, n: Int, flag: Bool) -> Int {
  let a = match s {
    "hi" { 10 }
    "bye" { 20 }
    _ { 30 }
  }
  let b = match n {
    -1 { 77 }
    x if x > 10 { x * 2 }
    _ { 1 }
  }
  let c = match flag {
    true { 3 }
    false { 0 }
  }
  a + b + c
}

fn run_suite() io -> Int {
  var v = Vec2(x: 3, y: 4)
  v.scale(2)
  let (vx, vy) = (v.x, v.y)
  var acc = vx + vy + area(Shape.circle(2)) + area(Shape.rect(3, 5)) + area(Shape.empty)
  /* 14 + 12 + 15 = 41 */
  bump(inout acc, 9) /* 50 */

  for i in 0..5 {
    if i == 2 { continue }
    acc += i
  }
  /* + 8 = 58 */
  for j in 1..=3 { acc += j }
  /* + 6 = 64 */

  let o1 = opt_chain(5)
  let o2 = opt_chain(-1)
  assert o1.is_some() && o2.is_none()
  acc += o1.unwrap_or(0) + o2.unwrap_or(7) + (opt_chain(2) else 99) + (opt_chain(0) else 5)
  /* + 17 + 7 + 8 + 5 = 101 */

  let s_ok = str_fail(true) else "fallback"
  let s_err = str_fail(false) else "fallback"
  assert s_ok == "good:ok" && s_err == "fallback"
  acc += to_int(s_ok.len()) + to_int(s_err.len()) + (use_fail(4) else -100) + (use_fail(-1) else 3)
  /* + 7 + 8 + 9 + 3 = 128 */

  let f = make_str_clos("pre")
  assert f("val") == "pre:val"
  var fns: List[fn(Int) -> Int] = List.empty()
  fns.push(fn(x: Int) -> Int { x + 1 })
  fns.push(fn(x: Int) -> Int { x * 3 })
  for idx in 0usize..fns.len() {
    let g = fns[idx]
    acc += g(4)
  }
  /* + 5 + 12 = 145 */

  acc += match_all("hi", 12, true) + match_all("other", -1, false)
  /* + 37 + 107 = 289 */

  var k = 0
  let lv = loop {
    k += 1
    if k == 4 { break k * 10 }
  }
  acc += lv /* + 40 = 329 */

  var xs: List[String] = List.empty()
  xs.push("alpha")
  xs.push("beta")
  var ys = xs
  ys.push("gamma")
  ys[0usize] = "ALPHA" + "!"
  assert xs.len() == 2usize && xs[0usize] == "alpha"
  assert ys.len() == 3usize && ys[0usize] == "ALPHA!"
  assert ys.get(1usize).is_some() && ys.get(9usize).is_none()
  for s in ys {
    acc += to_int(s.len())
  }
  /* + (6 + 4 + 5) = 344 */
  if let .some(last) = ys.pop() {
    acc += to_int(last.len())
  }
  /* + 5 = 349 */

  /* Trigger memory.grow (>2048 B allocation) and verify clean free */
  var big: List[Int] = List.empty()
  for idx in 0..400 {
    big.push(idx)
  }
  assert big.len() == 400usize && big[399usize] == 399
  acc += big[50usize] /* + 50 = 399 */

  var narrow_count = 32u8
  assert (0x1234567800000000u64 >> narrow_count) == 0x12345678u64
  assert (0x12345678u64 << narrow_count) == 0x1234567800000000u64
  let x64: F64 = 1.5 + 2.25
  let x32: F32 = 2.0f32 * 3.5f32
  assert x64 > 3.7 && x64 < 3.8
  assert x32 > 6.9f32 && x32 < 7.1f32
  assert String.from_f64(3.25) == "3.250000"
  let pi = "42".parse_int() else 0
  let pneg = "-17".parse_int() else 0
  let bs = b"hello"
  acc += pi + pneg + to_int(bs.len()) /* + 42 - 17 + 5 = 429 */
  acc
}

fn main() io -> Unit {
  let r = run_suite()
  let live = heap_live_count()
  println("wfull={r}:{live}")
  assert r == 429
  assert live == 0
}
""")
        w_full = os.path.join(td, "wfull.wasm")
        bwf = build(compiler, wfull_pkg, w_full, ["--target", "wasm32"])
        rwf = run_wasm_wasi(w_full) if bwf.returncode == 0 else bwf
        check(
            bwf.returncode == 0 and rwf.returncode == 0 and rwf.stdout.strip() == "wfull=429:0",
            f"Wasm32 full suite (structs/enums/match/CoW/memory.grow/closures/fails/F64/F32/Bytes, 0 leaks, {os.path.getsize(w_full) if bwf.returncode == 0 else -1} B)",
            bwf.stderr or rwf.stderr or repr(rwf.stdout),
        )

        print("\n=== 10. Native --target wasm32: Runtime Safety Traps (OOB & Checked Arithmetic) ===")
        trap_cases = [
            ("oob_list", "fn main() -> Unit {\n  var xs: List[Int] = List.empty()\n  xs.push(1)\n  let _ = xs[5usize]\n}\n"),
            ("i64_add_ovf", "fn main() -> Unit {\n  var x = 9223372036854775807\n  let _ = x + 1\n}\n"),
            ("i32_add_ovf", "fn main() -> Unit {\n  var x: I32 = 2147483647i32\n  let _ = x + 1i32\n}\n"),
            ("u64_sub_udf", "fn main() -> Unit {\n  var x: U64 = 0u64\n  let _ = x - 1u64\n}\n"),
            ("u8_sub_udf", "fn main() -> Unit {\n  var x: U8 = 1u8\n  let _ = x - 2u8\n}\n"),
            ("i32_mul_ovf", "fn main() -> Unit {\n  var x: I32 = 100000i32\n  let _ = x * x\n}\n"),
            ("i64_mul_ovf", "fn main() -> Unit {\n  var x = 3037000500\n  let _ = x * x\n}\n"),
            ("shl_oob", "fn main() -> Unit {\n  var s = 64\n  let _ = 1 << s\n}\n"),
            ("wide_shift_count", "fn main() { var count = 256u64; let _ = 1u8 << count }\n"),
            ("shr_neg", "fn main() -> Unit {\n  var s = -1\n  let _ = 8 >> s\n}\n"),
            ("div_int_min", "fn main() -> Unit {\n  var a = Int.min\n  var b = -1\n  let _ = a / b\n}\n"),
            ("neg_int_min", "fn main() -> Unit {\n  var a = Int.min\n  let _ = -a\n}\n"),
            ("count_signed_ovf", """fn main() {
  let a = List.filled(16usize, 1u8)
  var hits = Int.max - 15
  for i in 0..16 { if a[i] != 0u8 { hits += 1 } }
}
"""),
            ("count_tail_ovf", """fn main() {
  let a = List.filled(17usize, 0u8)
  var hits = U64.max - 16u64
  for i in 0..17 { if a[i] == 0u8 { hits += 1u64 } }
}
"""),
            ("add_assign_ovf", "fn main() -> Unit {\n  var x: U8 = 250u8\n  x += 10u8\n}\n"),
        ]
        all_trapped = True
        trap_detail = []
        for tname, tsrc in trap_cases:
            tp = make_pkg(td, f"wtrap_{tname}", tsrc)
            tw = os.path.join(td, f"wtrap_{tname}.wasm")
            bt = build(compiler, tp, tw, ["--target", "wasm32"])
            rt = run_wasm_wasi(tw) if bt.returncode == 0 else bt
            if bt.returncode != 0 or rt.returncode == 0:
                all_trapped = False
                trap_detail.append(f"{tname}: build={bt.returncode} run={rt.returncode} {bt.stderr}")
        check(
            all_trapped,
            f"Wasm32 safety traps ({len(trap_cases)}/{len(trap_cases)}: OOB, I64/I32/U64/U8 +/-/*, shift >= width, INT_MIN/-1, -INT_MIN, +=)",
            "; ".join(trap_detail),
        )

        fallback_pkg = make_pkg(td, "crypto_fallback", """use std.rt (addr_of, aes256_ni_enc_block, ghash_clmul_block)
use std.pqc (aes128_gcm_encrypt, bytes_from_hex, ct_eq)

fn mark(inout digits: Int, digit: Int, p: RawPtr) -> RawPtr {
  digits = digits * 10 + digit
  p
}

fn main() {
  var digits = 0
  var key: [U8; 240] = [0u8; 240]
  var block: [U8; 16] = [0u8; 16]
  unsafe {
    let k = addr_of(key[0usize])
    let b = addr_of(block[0usize])
    let aes = aes256_ni_enc_block(mark(inout digits, 1, k), mark(inout digits, 2, b))
    let ghash = ghash_clmul_block(mark(inout digits, 3, b), mark(inout digits, 4, k))
    assert !aes && !ghash
  }
  assert digits == 1234
  let zero_key = bytes_from_hex("00000000000000000000000000000000")
  let zero_iv = bytes_from_hex("000000000000000000000000")
  let tag = aes128_gcm_encrypt(zero_key, zero_iv, Bytes.empty(), Bytes.empty())
  assert ct_eq(tag, bytes_from_hex("58e2fccefa7e3061367f1d57a4e7455a"))
}
""")
        for target in ("wasm32", "aarch64", "x86_64"):
            output = os.path.join(td, "crypto_fallback." + target)
            result = build(compiler, fallback_pkg, output, ["--target", target, "--no-simd"])
            if result.returncode == 0:
                result = run_wasm_wasi(output) if target == "wasm32" else run_cmd(
                    [QEMU, output] if target == "aarch64" else [output])
            check(result.returncode == 0, f"{target} evaluates hardware fallback arguments and computes AES-GCM tag",
                  result.stderr)

        # Verify explicit wrapping_add/sub/mul and pure std.pqc SHA-512 work under checked Wasm32
        wpqc_pkg = make_pkg(td, "wpqc", """use std.io (println)
use std.rt (heap_live_count, wrapping_add, wrapping_sub, wrapping_mul)
use std.pqc (sha512_hex)

fn run_pqc() io -> Bool {
  assert wrapping_add(255u8, 2u8) == 1u8
  assert wrapping_sub(0u64, 1u64) == 18446744073709551615u64
  assert wrapping_mul(100000i32, 100000i32) == 1410065408i32
  let h = sha512_hex("abc")
  println(h)
  h.starts_with("ddaf35a193617abacc417349ae204131")
}

fn main() io -> Unit {
  let ok = run_pqc()
  let live = heap_live_count()
  println("pqc-live={live}")
  assert ok
  assert live == 0
}
""")
        w_pqc = os.path.join(td, "wpqc.wasm")
        bwp = build(compiler, wpqc_pkg, w_pqc, ["--target", "wasm32"])
        rwp = run_wasm_wasi(w_pqc) if bwp.returncode == 0 else bwp
        check(
            bwp.returncode == 0 and rwp.returncode == 0
            and "ddaf35a193617abacc417349ae204131" in rwp.stdout
            and "pqc-live=0" in rwp.stdout,
            "Wasm32 wrapping_add/sub/mul + pure std.pqc SHA-512 NIST vector (0 leaks)",
            bwp.stderr or rwp.stderr or repr(rwp.stdout),
        )

    print(f"\n=== Backend Tests Summary: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
