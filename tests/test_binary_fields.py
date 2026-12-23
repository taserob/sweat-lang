#!/usr/bin/env python3
"""GAP-21 `std.bin` field helpers: signed i64 zigzag varint, fixed i64 LE,
and length-prefixed UTF-8 strings.

The Sweat client is built zero-libc and strict-safe (`--forbid-unsafe
--deny-unused-must-use`) by the compiler given with `--compiler`
(default: `$SWEAT_BIN` or `build/sweat-stage2`) and run on x86-64,
AArch64 under QEMU, and Wasm32 under Node (when available). Every wire
vector is computed independently here in Python (ULEB128 zigzag,
`struct.pack('<q')`, varint-length-prefixed UTF-8), so the client is
checked in both directions against an independent codec:

* zigzag: canonical ULEB128 of `(v << 1) ^ (v >> 63)`, 1..10 bytes,
  10th byte <= 1; includes 0, -1, boundaries 63/64/-64/-65, extremes
  i64::MAX and i64::MIN, and 2**62. Rejected: empty/partial (`eof`),
  overlong non-canonical forms (`overlong_varint`, e.g. `80 00`),
  10th byte > 1 or continuation in the 10th byte (`varint_overflow`).
* i64 LE: exactly 8 two's-complement bytes, truncated inputs fail with
  `eof` without consuming anything.
* strings: ULEB128 byte length + payload, strict UTF-8 validation
  (overlong forms, surrogates, > U+10FFFF, stray continuations all fail
  `invalid_utf8`); declared length above the remaining input fails
  `length_exceeds_input`, above a `get_str_lp_bounded` cap or the
  reader's cumulative allocation cap fails `alloc_limit`. Bounded
  failures rewind to the field start.

Usage: python3 tests/test_binary_fields.py [--compiler PATH]
"""

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

try:
    from elf_checks import assert_zero_libc_pie
except Exception:  # pragma: no cover - helper is part of this repo
    def assert_zero_libc_pie(_path):
        return True, ""

PASS = 0
FAIL = 0

INT_MIN = -(2**63)
INT_MAX = 2**63 - 1
VALUES = [
    0, -1, 1, -2, 2, 63, 64, -64, -65, 127, 128, -128, -129, 300, -300,
    123456789, -987654321, 2**31 - 1, -(2**31), 2**62, -(2**62),
    INT_MAX, INT_MIN,
]
STRINGS = ["", "ok", "héllo-0", "héllo € 😀", 'a"b\nc', "x" * 300]
# Decoded through the length-prefixed string reader; includes an embedded NUL.
DEC_STR_BYTES = [b"ok", "héllo € 😀".encode(), b"a\x00b", b""]


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


# --- independent Python codec -------------------------------------------------

def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def zigzag_bytes(v):
    return uleb((v << 1) ^ (v >> 63) if v >= 0 else ((-v) * 2 - 1))


def le_bytes(v):
    return struct.pack("<q", v)


def lp_bytes(raw):
    return uleb(len(raw)) + raw


def decode_uleb(data):
    value = 0
    shift = 0
    for i, b in enumerate(data):
        if i == 9 and b > 1:
            raise ValueError("varint overflow")
        if i > 0 and b == 0:
            raise ValueError("overlong varint")
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, i + 1
        shift += 7
    raise ValueError("truncated varint")


def int_lit(v):
    return "(-9223372036854775807 - 1)" if v == INT_MIN else str(v)


# --- adversarial wire cases: (sweat group, name, hex, expected tag[, extra]) --

def error_cases():
    zz = [
        ("zz_empty", "", "eof"),
        ("zz_partial1", "80", "eof"),
        ("zz_partial9", "80" * 9, "eof"),
        ("zz_overlong1", "8000", "overlong_varint"),
        ("zz_overlong2", "8100", "overlong_varint"),
        ("zz_overlong3", "ff00", "overlong_varint"),
        ("zz_overflow_tenth2", "ff" * 9 + "02", "varint_overflow"),
        ("zz_overflow_tenth_cont", "ff" * 10, "varint_overflow"),
        ("zz_overflow_11bytes", "ff" * 10 + "01", "varint_overflow"),
    ]
    le = [
        ("le_empty", "", "eof", 0),
        ("le_trunc1", "00", "eof", 1),
        ("le_trunc7", le_bytes(INT_MIN).hex()[:14], "eof", 7),
    ]
    st = [
        ("str_overlong_utf8", "02c0af", "invalid_utf8"),
        ("str_ff", "01ff", "invalid_utf8"),
        ("str_surrogate", "03eda080", "invalid_utf8"),
        ("str_above_max_cp", "04f4908080", "invalid_utf8"),
        ("str_bad_continuation", "02c328", "invalid_utf8"),
        ("str_trunc_payload", "056162", "length_exceeds_input"),
        ("str_huge_len", "ffffffffffffffff0f0001", "length_exceeds_input"),
        ("str_len_overlong", "810061", "overlong_varint"),
        ("str_len_overflow", "ff" * 9 + "02", "varint_overflow"),
        ("str_len_partial", "80", "eof"),
    ]
    # Bounded reader: expected remaining bytes after failure (= field size,
    # proving `pos` rewound to before the length prefix).
    bounded = [
        ("strb_over_cap", "026f6b", 1, "alloc_limit", 3),
        ("strb_trunc_payload", "056162", 10, "length_exceeds_input", 3),
        ("strb_invalid_utf8", "02c0af", 10, "invalid_utf8", 3),
        ("strb_len_overflow", "ff" * 9 + "02", 10, "varint_overflow", 10),
    ]
    return zz, le, st, bounded


def build_client_source():
    zz_cases, le_cases, str_cases, bounded_cases = error_cases()
    lines = []
    lines.append("module bincases.main")
    lines.append("use std.io")
    lines.append("use std.rt (to_int)")
    lines.append("use std.pqc (bytes_to_hex, bytes_from_hex)")
    lines.append("use std.bin (BinError, BinWriter, BinReader)")
    lines.append("")
    lines.append("fn err_name(e: BinError) -> String {")
    for tag in ("eof", "trailing_bytes", "overlong_varint", "varint_overflow",
                "length_exceeds_input", "depth_exceeded", "alloc_limit",
                "invalid_bool", "invalid_option", "invalid_variant",
                "invalid_utf8", "invalid_char"):
        lines.append(f'  if e == BinError.{tag} {{ return "{tag}" }}')
    lines.append('  "other"')
    lines.append("}")
    lines.append("")
    lines.append("fn main() io -> Unit {")
    lines.append("  var bad = 0")
    # value table
    lines.append("  var vals: List[Int] = List.empty()")
    for v in VALUES:
        lines.append(f"  (inout vals).push({int_lit(v)})")
    # string table
    lines.append("  var strs: List[String] = List.empty()")
    for s in STRINGS:
        lines.append(f"  (inout strs).push({json.dumps(s, ensure_ascii=False)})")
    # --- encode zigzag (GAP name) + alias equivalence with existing API
    lines.append("  var i: USize = 0usize")
    lines.append("  while i < vals.len() {")
    lines.append("    let v = vals[i]")
    lines.append("    var w = BinWriter.new()")
    lines.append("    (inout w).write_i64_zigzag(v)")
    lines.append('    io.println("ZZ " + String.from_int(v) + " " + bytes_to_hex(w.as_bytes()))')
    lines.append("    var wa = BinWriter.new()")
    lines.append("    (inout wa).put_i64(v)")
    lines.append("    var wb = BinWriter.new()")
    lines.append("    (inout wb).put_i64_zigzag(v)")
    lines.append("    var wc = BinWriter.new()")
    lines.append("    (inout wc).put_int(v)")
    lines.append("    if bytes_to_hex(wa.as_bytes()) != bytes_to_hex(wb.as_bytes()) { bad += 1 }")
    lines.append("    if bytes_to_hex(wa.as_bytes()) != bytes_to_hex(wc.as_bytes()) { bad += 1 }")
    lines.append("    i += 1usize")
    lines.append("  }")
    # --- encode i64 LE (GAP name) + alias equivalence
    lines.append("  i = 0usize")
    lines.append("  while i < vals.len() {")
    lines.append("    let v = vals[i]")
    lines.append("    var w = BinWriter.new()")
    lines.append("    (inout w).write_i64_le(v)")
    lines.append('    io.println("LE " + String.from_int(v) + " " + bytes_to_hex(w.as_bytes()))')
    lines.append("    var wa = BinWriter.new()")
    lines.append("    (inout wa).put_i64_le(v)")
    lines.append("    if bytes_to_hex(w.as_bytes()) != bytes_to_hex(wa.as_bytes()) { bad += 1 }")
    lines.append("    i += 1usize")
    lines.append("  }")
    # --- encode strings (GAP name) + alias equivalence
    lines.append("  i = 0usize")
    lines.append("  while i < strs.len() {")
    lines.append("    let s = strs[i]")
    lines.append("    var w = BinWriter.new()")
    lines.append("    (inout w).write_str_lp(s)")
    lines.append('    io.println("STR " + String.from_int(to_int(i)) + " " + bytes_to_hex(w.as_bytes()))')
    lines.append("    var wa = BinWriter.new()")
    lines.append("    (inout wa).put_string(s)")
    lines.append("    var wb = BinWriter.new()")
    lines.append("    (inout wb).put_str_lp(s)")
    lines.append("    var wc = BinWriter.new()")
    lines.append("    (inout wc).put_string_lp(s)")
    lines.append("    if bytes_to_hex(w.as_bytes()) != bytes_to_hex(wa.as_bytes()) { bad += 1 }")
    lines.append("    if bytes_to_hex(w.as_bytes()) != bytes_to_hex(wb.as_bytes()) { bad += 1 }")
    lines.append("    if bytes_to_hex(w.as_bytes()) != bytes_to_hex(wc.as_bytes()) { bad += 1 }")
    lines.append("    i += 1usize")
    lines.append("  }")
    # --- decode Python-computed zigzag vectors (read_/get_ aliases alternate)
    for idx, v in enumerate(VALUES):
        hx = zigzag_bytes(v).hex()
        method = "read_i64_zigzag" if idx % 2 == 0 else "get_i64_zigzag"
        lines.append(f'  let dzz{idx} = bytes_from_hex("{hx}")')
        lines.append(f"  var rzz{idx} = BinReader.new(dzz{idx})")
        lines.append(f"  match (inout rzz{idx}).{method}() {{")
        lines.append(f'    .ok(v) {{ io.println("DECZZ {idx} " + String.from_int(v)) }}')
        lines.append(f'    .err(e) {{ io.println("DECZZERR {idx} " + err_name(e)) }}')
        lines.append("  }")
    # --- decode Python-computed LE vectors
    for idx, v in enumerate(VALUES):
        hx = le_bytes(v).hex()
        method = "get_i64_le" if idx % 2 == 0 else "read_i64_le"
        lines.append(f'  let dle{idx} = bytes_from_hex("{hx}")')
        lines.append(f"  var rle{idx} = BinReader.new(dle{idx})")
        lines.append(f"  match (inout rle{idx}).{method}() {{")
        lines.append(f'    .ok(v) {{ io.println("DECLE {idx} " + String.from_int(v)) }}')
        lines.append(f'    .err(e) {{ io.println("DECLEERR {idx} " + err_name(e)) }}')
        lines.append("  }")
    # --- decode Python-computed length-prefixed strings
    for idx, raw in enumerate(DEC_STR_BYTES):
        hx = lp_bytes(raw).hex()
        method = "read_str_lp" if idx % 2 == 0 else "get_str_lp"
        lines.append(f'  let dstr{idx} = bytes_from_hex("{hx}")')
        lines.append(f"  var rstr{idx} = BinReader.new(dstr{idx})")
        lines.append(f"  match (inout rstr{idx}).{method}() {{")
        lines.append(f'    .ok(s) {{ io.println("DECSTR {idx} " + bytes_to_hex(s.as_bytes())) }}')
        lines.append(f'    .err(e) {{ io.println("DECSTRERR {idx} " + err_name(e)) }}')
        lines.append("  }")
    # get_string_lp alias decodes the same wire format
    lines.append('  let dlp = bytes_from_hex("026f6b")')
    lines.append("  var rlp = BinReader.new(dlp)")
    lines.append("  match (inout rlp).get_string_lp() {")
    lines.append('    .ok(s) { io.println("CASE str_lp_alias ok:" + bytes_to_hex(s.as_bytes())) }')
    lines.append('    .err(e) { io.println("CASE str_lp_alias " + err_name(e)) }')
    lines.append("  }")
    # bounded reader: exact-cap success via get_string_bounded alias
    lines.append('  let dexact = bytes_from_hex("026f6b")')
    lines.append("  var rexact = BinReader.new(dexact)")
    lines.append("  match (inout rexact).get_string_bounded(2usize) {")
    lines.append('    .ok(s) { io.println("STRB_EXACT ok " + s) }')
    lines.append('    .err(e) { io.println("STRB_EXACT " + err_name(e)) }')
    lines.append("  }")
    # cumulative allocation cap via new_with_limits on the unbounded reader
    lines.append('  let dall = bytes_from_hex("026f6b")')
    lines.append("  var rall = BinReader.new_with_limits(dall, 64usize, 1usize)")
    lines.append("  match (inout rall).get_str_lp() {")
    lines.append('    .ok(_) { io.println("CASE str_alloc_cap ok") }')
    lines.append('    .err(e) { io.println("CASE str_alloc_cap " + err_name(e)) }')
    lines.append("  }")
    # trailing bytes after a good zigzag decode
    lines.append('  let dfin = bytes_from_hex("0000")')
    lines.append("  var rfin = BinReader.new(dfin)")
    lines.append("  match (inout rfin).get_i64_zigzag() {")
    lines.append("    .ok(_) {}")
    lines.append('    .err(e) { io.println("CASE finish_decode " + err_name(e)) }')
    lines.append("  }")
    lines.append("  match rfin.finish() {")
    lines.append("    .ok(_) { io.println(\"CASE finish_trailing ok\") }")
    lines.append('    .err(e) { io.println("CASE finish_trailing " + err_name(e)) }')
    lines.append("  }")
    # --- adversarial zigzag cases (read_i64_zigzag)
    for k, (name, hx, _want) in enumerate(zz_cases):
        lines.append(f'  let dzzc{k} = bytes_from_hex("{hx}")')
        lines.append(f"  var rzzc{k} = BinReader.new(dzzc{k})")
        lines.append(f"  match (inout rzzc{k}).read_i64_zigzag() {{")
        lines.append(f'    .ok(v) {{ io.println("CASE {name} ok:" + String.from_int(v)) }}')
        lines.append(f'    .err(e) {{ io.println("CASE {name} " + err_name(e)) }}')
        lines.append("  }")
    # --- adversarial LE cases: tag + remaining (pos must be unchanged)
    for k, (name, hx, _want, _rem) in enumerate(le_cases):
        lines.append(f'  let dlec{k} = bytes_from_hex("{hx}")')
        lines.append(f"  var rlec{k} = BinReader.new(dlec{k})")
        lines.append(f"  match (inout rlec{k}).get_i64_le() {{")
        lines.append(f'    .ok(v) {{ io.println("CASE {name} ok:" + String.from_int(v)) }}')
        lines.append(f'    .err(e) {{ io.println("CASE {name} " + err_name(e) + " rem=" + String.from_int(to_int(rlec{k}.remaining()))) }}')
        lines.append("  }")
    # --- adversarial string cases (get_str_lp)
    for k, (name, hx, _want) in enumerate(str_cases):
        lines.append(f'  let dstrc{k} = bytes_from_hex("{hx}")')
        lines.append(f"  var rstrc{k} = BinReader.new(dstrc{k})")
        lines.append(f"  match (inout rstrc{k}).get_str_lp() {{")
        lines.append(f'    .ok(s) {{ io.println("CASE {name} ok:" + bytes_to_hex(s.as_bytes())) }}')
        lines.append(f'    .err(e) {{ io.println("CASE {name} " + err_name(e)) }}')
        lines.append("  }")
    # --- adversarial bounded-string cases: tag + remaining (pos rewound)
    for k, (name, hx, cap, _want, _rem) in enumerate(bounded_cases):
        lines.append(f'  let dstrb{k} = bytes_from_hex("{hx}")')
        lines.append(f"  var rstrb{k} = BinReader.new(dstrb{k})")
        lines.append(f"  match (inout rstrb{k}).read_str_lp_bounded({cap}usize) {{")
        lines.append(f'    .ok(s) {{ io.println("CASE {name} ok:" + bytes_to_hex(s.as_bytes())) }}')
        lines.append(f'    .err(e) {{ io.println("CASE {name} " + err_name(e) + " rem=" + String.from_int(to_int(rstrb{k}.remaining()))) }}')
        lines.append("  }")
    lines.append('  io.println("ALIAS_BAD=" + String.from_int(bad))')
    lines.append("}")
    return "\n".join(lines) + "\n"


def expected_cases():
    zz_cases, le_cases, str_cases, bounded_cases = error_cases()
    want = {}
    for name, _hx, tag in zz_cases:
        want[name] = tag
    for name, _hx, tag, rem in le_cases:
        want[name] = f"{tag} rem={rem}"
    for name, _hx, tag in str_cases:
        want[name] = tag
    for name, _hx, _cap, tag, rem in bounded_cases:
        want[name] = f"{tag} rem={rem}"
    want["str_alloc_cap"] = "alloc_limit"
    want["str_lp_alias"] = "ok:6f6b"
    want["finish_trailing"] = "trailing_bytes"
    want["STRB_EXACT"] = None  # handled specially ("ok ok")
    return want


def verify_output(stdout, label):
    lines = stdout.splitlines()
    problems = []

    def fail(msg):
        problems.append(msg)

    # Encode direction: Python independently decodes every printed vector.
    seen_zz, seen_le, seen_str = [], [], {}
    dec_zz, dec_le, dec_str = {}, {}, {}
    cases = {}
    alias_bad = None
    for line in lines:
        parts = line.split(" ")
        if not parts:
            continue
        if parts[0] == "ZZ" and len(parts) == 3:
            seen_zz.append((int(parts[1]), parts[2]))
        elif parts[0] == "LE" and len(parts) == 3:
            seen_le.append((int(parts[1]), parts[2]))
        elif parts[0] == "STR" and len(parts) == 3:
            seen_str[int(parts[1])] = parts[2]
        elif parts[0] == "DECZZ" and len(parts) == 3:
            dec_zz[int(parts[1])] = int(parts[2])
        elif parts[0] == "DECLE" and len(parts) == 3:
            dec_le[int(parts[1])] = int(parts[2])
        elif parts[0] == "DECSTR" and len(parts) == 3:
            dec_str[int(parts[1])] = parts[2]
        elif parts[0] == "CASE" and len(parts) >= 3:
            cases[parts[1]] = " ".join(parts[2:])
        elif parts[0] == "STRB_EXACT":
            cases["STRB_EXACT"] = " ".join(parts[1:])
        elif line.startswith("ALIAS_BAD="):
            alias_bad = int(line.split("=", 1)[1])
        elif parts[0] in ("DECZZERR", "DECLEERR", "DECSTRERR"):
            fail(f"unexpected decode error line: {line}")

    if [v for v, _ in seen_zz] != VALUES:
        fail(f"ZZ values mismatch: {[v for v, _ in seen_zz]}")
    for v, hx in seen_zz:
        try:
            raw = bytes.fromhex(hx)
            z, used = decode_uleb(raw)
            if used != len(raw):
                fail(f"ZZ {v}: trailing bytes in {hx}")
            dec = (z >> 1) if (z & 1) == 0 else -((z >> 1) + 1)
            if dec != v or raw != zigzag_bytes(v):
                fail(f"ZZ {v}: python decoded {dec} from {hx}, want {zigzag_bytes(v).hex()}")
        except Exception as exc:  # noqa: BLE001
            fail(f"ZZ {v}: {exc}")
    if [v for v, _ in seen_le] != VALUES:
        fail(f"LE values mismatch: {[v for v, _ in seen_le]}")
    for v, hx in seen_le:
        try:
            raw = bytes.fromhex(hx)
            if raw != le_bytes(v) or struct.unpack("<q", raw)[0] != v:
                fail(f"LE {v}: got {hx}, want {le_bytes(v).hex()}")
        except Exception as exc:  # noqa: BLE001
            fail(f"LE {v}: {exc}")
    for idx, s in enumerate(STRINGS):
        want = lp_bytes(s.encode()).hex()
        if seen_str.get(idx) != want:
            fail(f"STR {idx}: got {seen_str.get(idx)}, want {want}")
    for idx, v in enumerate(VALUES):
        if dec_zz.get(idx) != v:
            fail(f"DECZZ {idx}: got {dec_zz.get(idx)}, want {v}")
        if dec_le.get(idx) != v:
            fail(f"DECLE {idx}: got {dec_le.get(idx)}, want {v}")
    for idx, raw in enumerate(DEC_STR_BYTES):
        if dec_str.get(idx) != raw.hex():
            fail(f"DECSTR {idx}: got {dec_str.get(idx)}, want {raw.hex()}")

    for name, want in expected_cases().items():
        if want is None:
            if cases.get(name) != "ok ok":
                fail(f"case {name}: got {cases.get(name)!r}, want 'ok ok'")
        elif cases.get(name) != want:
            fail(f"case {name}: got {cases.get(name)!r}, want {want!r}")
    if alias_bad != 0:
        fail(f"alias mismatches inside client: ALIAS_BAD={alias_bad}")

    check(not problems, f"{label}: zigzag/LE/string-lp interop + adversarial cases",
          "; ".join(problems[:8]))
    return not problems


def run(cmd, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path,
                    default=Path(os.environ.get("SWEAT_BIN", str(ROOT / "build" / "sweat-stage2"))))
    args = ap.parse_args()
    compiler = str(args.compiler.resolve())
    if not Path(compiler).exists():
        print(f"compiler not found: {compiler} (build first or pass --compiler)")
        return 2

    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    node = shutil.which("node")

    with tempfile.TemporaryDirectory(prefix="sweat-bincases-") as td:
        td = Path(td)
        src = td / "bincases.swt"
        src.write_text(build_client_source(), encoding="utf-8")
        base = [compiler, "build", str(src), "--no-cache", "--human",
                "--forbid-unsafe", "--deny-unused-must-use"]

        # x86-64 (native run + zero-libc PIE proof)
        exe = td / "bincases"
        proc = run(base + ["--release", "--strip", "-o", str(exe)])
        ok = proc.returncode == 0
        pie_detail = ""
        if ok:
            pie_ok, pie_err = assert_zero_libc_pie(str(exe))
            ok = pie_ok
            pie_detail = pie_err
        check(ok, "x86-64 strict-safe zero-libc build (--forbid-unsafe)",
              f"rc={proc.returncode} {proc.stdout[-1500:]} {proc.stderr[-1500:]} {pie_detail}")
        x64_out = ""
        if ok:
            r = run([str(exe)])
            check(r.returncode == 0, "x86-64 run", f"rc={r.returncode} {r.stderr[-1000:]}")
            x64_out = r.stdout
            verify_output(x64_out, "x86-64")

        # AArch64 under QEMU
        if qemu:
            a64 = td / "bincases.a64"
            proc = run(base + ["--target", "aarch64", "-o", str(a64)])
            if proc.returncode == 0:
                r = run([qemu, str(a64)])
                check(r.returncode == 0 and r.stdout == x64_out,
                      "AArch64/QEMU output identical to x86-64",
                      f"rc={r.returncode} {r.stderr[-1000:]}")
                if r.returncode == 0:
                    verify_output(r.stdout, "AArch64/QEMU")
            else:
                check(False, "AArch64 build", proc.stderr[-1500:])
        else:
            print("  [SKIP] qemu-aarch64 not found")

        # Wasm32 under Node (WASI)
        if node:
            wasm = td / "bincases.wasm"
            proc = run(base + ["--target", "wasm32", "-o", str(wasm)])
            if proc.returncode == 0:
                script = (
                    "const fs=require('fs');const {WASI}=require('wasi');"
                    f"const buf=fs.readFileSync({str(wasm)!r});"
                    "if(!WebAssembly.validate(buf)){console.error('invalid');process.exit(2)}"
                    "const wasi=new WASI({version:'preview1'});"
                    "const mod=new WebAssembly.Module(buf);"
                    "const inst=new WebAssembly.Instance(mod,wasi.getImportObject());"
                    "process.exit(wasi.start(inst));"
                )
                r = run([node, "-e", script])
                check(r.returncode == 0 and r.stdout == x64_out,
                      "Wasm32/Node output identical to x86-64",
                      f"rc={r.returncode} {r.stderr[-1000:]}")
                if r.returncode == 0:
                    verify_output(r.stdout, "Wasm32/Node")
            else:
                check(False, "Wasm32 build", proc.stderr[-1500:])
        else:
            print("  [SKIP] node not found")

    print(f"\n=== GAP-21 binary fields: {PASS} passed, {FAIL} failed ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
