#!/usr/bin/env python3
"""Check x86-64 Option call/consumer ABI, lazy branches, and fallback paths."""

import argparse
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VALUES = {
    "I8": ("-128i8", "7i8"), "U8": ("200u8", "9u8"),
    "I16": ("-32768i16", "7i16"), "U16": ("60000u16", "9u16"),
    "I32": ("-2147483648i32", "7i32"), "U32": ("4294967295u32", "9u32"),
    "Int": ("Int.min", "7"), "U64": ("18446744073709551615u64", "9u64"),
    "ISize": ("-10001isize", "7isize"), "USize": ("10001usize", "9usize"),
    "Bool": ("true", "false"), "Char": ("'λ'", "'a'"),
}

PRELUDE = '''module optreg
use std.env (arg_view)
use std.rt (to_int, async_yield)

// Reuse stack space with nonzero contents before reading a narrow
// Option from a named slot. Unspecified payload padding is not value bits.
@inline(never)
fn dirty(i: Int) -> Int {
  var slots = [-1; 32]
  for j in 32 { slots[j] -= j }
  slots[i]
}

var events: Int = 0
struct Stamp { id: Int }
impl Drop for Stamp {
  fn drop(inout self) { events = events * 10 + self.id }
}
@inline(never)
fn read(ref s: Stamp) -> Int { s.id + 100 }
@inline(never)
fn probe(x: Int) -> Option[Int] {
  events = events * 10 + 1
  if x < 0 { return Option.none }
  Option.some(x)
}
@inline(never)
fn borrowed(ref s: Stamp) -> Option[Int] { Option.some(s.id * 9) }
@inline(never)
fn pending() {
  match borrowed(Stamp(id: 6)) {
    .some(v) { assert events == 6 && v == 54 }
    .none { panic("missing") }
  }
  if let v = borrowed(Stamp(id: 8)) { assert events == 68 && v == 72 }
  else { panic("missing") }
}
@inline(never)
fn lazy() {
  events = 0
  assert probe(7).unwrap_or(read(Stamp(id: 4))) == 7
  assert events == 1
  assert probe(-1).unwrap_or(read(Stamp(id: 5))) == 105
  assert events == 115
  assert (probe(8) else read(Stamp(id: 6))) == 8
  assert events == 1151
  events = 0
  pending()
}

// A one-parameter wrapper over a fixed frame home can load all six
// argument registers directly. Repeat a field and mix in full-width
// literal bits. A late non-field operand must abandon the entire plan.
struct Record { a: Int, b: Int, c: Int }
@inline(never)
fn pick(x: Int, flag: U64, y: Int, z: Int, zero: Int, again: Int) -> Option[Int] {
  assert flag == U64.max && x == again && zero == 0
  if y < 0 { return Option.none }
  Option.some(100*x + 10*y + z)
}
@inline(always)
fn fields(ref r: Record) -> Option[Int] {
  pick(r.c, 18446744073709551615u64, r.a, r.b, 0, r.c)
}
@inline(never)
fn local_record(a: Int) -> Int {
  let r = Record(a: a, b: 2, c: 3)
  fields(r).unwrap_or(-7)
}
@inline(never)
fn forwarded_record(ref r: Record) -> Int { fields(r) else -9 }
@inline(never)
fn observe(x: Int) -> Int { events += 1; x }
@inline(always)
fn late(ref r: Record) -> Option[Int] {
  pick(r.c, 18446744073709551615u64, r.a, r.b, 0, observe(r.c))
}
@inline(never)
fn make_record() -> Record { events += 10; Record(a: 1, b: 2, c: 3) }
@inline(never)
fn wrappers() {
  assert local_record(1) == 312 && local_record(-1) == -7
  var r = Record(a: 4, b: 5, c: 6)
  assert forwarded_record(r) == 645
  r.a = -1
  assert forwarded_record(r) == -9
  events = 0
  assert fields(make_record()).unwrap_or(-2) == 312 && events == 10
  assert late(r).unwrap_or(-3) == -3 && events == 11
  r.a = 7
  if let n = fields(r) { assert n == 675 } else { panic("fields") }
  match fields(r) { .some(n) { assert n == 675 } .none { panic("match") } }
}

export "exported_opt" fn exported(x: Int) -> Option[Int] { Option.some(x) }
@inline(never) fn pair() -> Option[(Int, Int)] { Option.some((12, 34)) }
@inline(never) fn text() -> Option[String] { Option.some("word") }
@inline(never)
fn declined() {
  assert exported(42).unwrap_or(-1) == 42
  let (x, y) = pair() else { return }
  assert x == 12 && y == 34
  assert text().unwrap_or("") == "word"
  match probe(4) {
    .some(v) if v == 4 { assert true }
    .some(_) { panic("guard") }
    .none { panic("tag") }
  }
  match probe(5) {
    .some(v) {
      let f = fn() -> Int { v + 7 }
      assert f() == 12
    }
    _ { panic("capture") }
  }
}

@inline(never)
fn send(ch: Channel[Int]) async {
  async_yield()
  assert ch.send(84)
  ch.close()
}
@inline(never)
fn receive(ch: Channel[Int]) async -> Option[Int] { ch.recv() }
@inline(never)
fn suspend() async {
  let ch: Channel[Int] = Channel.new(1usize)
  scope {
    spawn send(ch)
    assert receive(ch).unwrap_or(-1) == 84
    assert (receive(ch) else 97) == 97
  }
}
@inline(never)
fn fail_on_miss(k: Int) -> Int {
  if k == 1 { return probe(-1).unwrap_or(100 / (k - 1)) }
  if k == 2 { return probe(-1) else Int.max + k }
  match probe(k) {
    .some(v) { Int.max + v }
    .none { 0 }
  }
}
'''


def source():
    parts = [PRELUDE]
    for ty, (value, default) in VALUES.items():
        # Probe all producer/consumer combinations on both sides of the tag.
        parts.append(f'''
@inline(never)
fn produce_{ty}(ok: Bool) -> Option[{ty}] {{
  if !ok {{ return Option.none }}
  Option.some({value})
}}
@inline(never)
fn slot_{ty}(ok: Bool) -> Option[{ty}] {{
  let opt: Option[{ty}] = if ok {{ Option.some({value}) }} else {{ Option.none }}
  opt
}}
@inline(never)
fn check_{ty}(ok: Bool) {{
  let expected = if ok {{ {value} }} else {{ {default} }}
  assert dirty(3) == -4
  assert slot_{ty}(ok).unwrap_or({default}) == expected
  assert (produce_{ty}(ok) else {default}) == expected
  let a = match produce_{ty}(ok) {{ .none {{ {default} }} .some(v) {{ v }} }}
  assert a == expected
  if let b = slot_{ty}(ok) {{ assert ok && b == expected }} else {{ assert !ok }}
  let c = produce_{ty}(ok) else {{ assert !ok; return }}
  assert ok && c == expected
}}
''')
    parts.append('''fn main() async io {
  if let arg = arg_view(1usize) {
    let k = arg.parse_int() else { return }
    let _ = fail_on_miss(k)
    return
  }
  lazy()
  wrappers()
  declined()
  suspend()
''')
    parts.extend(f"  check_{ty}(true)\n  check_{ty}(false)\n" for ty in VALUES)
    return "".join(parts) + "}\n"


def verify_abi(exe):
    dump = shutil.which("objdump") or shutil.which("llvm-objdump")
    asm = subprocess.check_output([dump, "-d", "-Mintel", "--no-show-raw-insn", exe], text=True)
    local = re.search(r"^[\da-f]+ <\S*12local_record_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)
    assert local, "local_record"
    body = local[1].split("call", 1)
    assert len(body) == 2 and "pick" in body[1].splitlines()[0], local[1]
    for reg in ("rdi", "rdx", "rcx", "r9"):
        assert re.search(rf"\bmov\s+{reg},\s*(?:QWORD PTR )?\[rbp\s*-", body[0], re.I), body[0]
    for ty in ("U8", "I16", "Int"):
        name = f"check_{ty}"
        fn = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)
        assert fn, name
        body = re.sub(r"^\s*[\da-f]+:\s*", "", fn[1], flags=re.M)
        # Compact 1-byte Option tag consumes only AL, even when higher bits hold payload.
        assert re.search(rf"call[^\n]*slot_{ty}[^\n]*\s+(?:mov[^\n]*\s+shr[^\n]*\s+)?cmp\s+al,\s*(?:0x)?1\b", body), body
        if ty == "U8":
            assert re.search(r"\bshr\s+r[ad]x,\s*(?:0x0?8|8)\b", body), body
        elif ty == "I16":
            assert re.search(r"\bshr\s+r[ad]x,\s*(?:0x10|16)\b", body), body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    cc = parser.parse_args().compiler.resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Register Option tests require x86-64 Linux")
        return
    modes = [("--no-opt",), ("-g",), ("--release", "--strip", "--hardened"), ("--release", "--strip")]
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if qemu:
        modes.append(("--release", "--strip", "--target", "aarch64-linux"))
    with tempfile.TemporaryDirectory(prefix="sweat-option-") as tmp:
        src, exe = Path(tmp) / "cases.swt", Path(tmp) / "cases"
        program = source()
        src.write_text(program)
        baseline = {}
        for flags in modes:
            p = subprocess.run([cc, "build", src, "--verify-codegen", "--opt-notes", "--json",
                                "--no-cache", *flags, "-o", exe], capture_output=True, text=True, timeout=60)
            assert p.returncode == 0, (p.stdout[:1800], p.stderr[:1800])
            notes = (json.loads(line) for line in p.stderr.splitlines() if line.startswith("{"))
            applied = {(n["fn"], n["reason"]) for n in notes if n.get("pass") == "opt-reg-option"}
            if flags == ("--release", "--strip"):
                for ty in VALUES:
                    for site in ("match", "if-let", "unwrap_or", "else"):
                        assert (f"check_{ty}", site) in applied, (ty, site, applied)
                assert not {"declined", "pending"}.intersection(fn for fn, _ in applied), applied
                verify_abi(exe)
            else:
                assert not applied, applied
            cmd = [qemu, exe] if "--target" in flags else [exe]
            result = subprocess.run(cmd, capture_output=True, timeout=15)
            assert (result.returncode, result.stdout, result.stderr) == (0, b"", b""), (flags, result)
            for k, marker in enumerate(("100 /", "Int.max + k", "Int.max + v"), 1):
                result = subprocess.run([*cmd, str(k)], capture_output=True, timeout=15)
                message = b"division by zero" if k == 1 else b"integer overflow"
                site = f"{src}:{program[:program.index(marker)].count(chr(10)) + 1}".encode()
                assert result.returncode == 101 and message in result.stderr and site in result.stderr, result
                assert result.stderr == baseline.setdefault(k, result.stderr), (flags, result)
            print(*flags, "passed 12 payload types, suspension, drops, declines and 3 exact traps")


if __name__ == "__main__":
    main()
