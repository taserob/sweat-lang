#!/usr/bin/env python3
"""Comprehensive end-to-end tests for Sweat CAS-VCS:
- Pure zero-libc BLAKE3-256 (verified against official test vectors & reference impl)
- Genuine SQLite3 Format v3 storage (.sweat/codebase.db) with Python sqlite3 & CLI interop
- Canonical AST content-addressing, alpha-normalization, dependency-order Merkle hashing
- Direct compilation from .sweat/codebase.db (`sweat cas build`)
- Zero-cost virtual worktrees (`sweat wt`) and semantic AST-hash diff
- 3-way semantic merging (`sweat merge`) including adjacent-line edits, formatting/reordering,
  rename detection + caller rewriting, rename+edit auto-merge, and crisp conflict reporting.
"""

import argparse
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SWEAT = os.path.join(ROOT, "build", "sweat-stage2")
SWEAT = DEFAULT_SWEAT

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


def run_cmd(args, cwd=None):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True)


# =========================================================================
# Independent pure-Python BLAKE3-256 reference (official specification)
# =========================================================================

_B3_IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
_B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
_B3_CHUNK_START = 1
_B3_CHUNK_END = 2
_B3_PARENT = 4
_B3_ROOT = 8


def _rotr32(x, n):
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _b3_g(st, a, b, c, d, mx, my):
    st[a] = (st[a] + st[b] + mx) & 0xFFFFFFFF
    st[d] = _rotr32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF
    st[b] = _rotr32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b] + my) & 0xFFFFFFFF
    st[d] = _rotr32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF
    st[b] = _rotr32(st[b] ^ st[c], 7)


def _b3_compress(cv, block_words, counter, block_len, flags):
    st = list(cv) + _B3_IV[:4] + [
        counter & 0xFFFFFFFF,
        (counter >> 32) & 0xFFFFFFFF,
        block_len,
        flags,
    ]
    m = list(block_words)
    for r in range(7):
        _b3_g(st, 0, 4, 8, 12, m[0], m[1])
        _b3_g(st, 1, 5, 9, 13, m[2], m[3])
        _b3_g(st, 2, 6, 10, 14, m[4], m[5])
        _b3_g(st, 3, 7, 11, 15, m[6], m[7])
        _b3_g(st, 0, 5, 10, 15, m[8], m[9])
        _b3_g(st, 1, 6, 11, 12, m[10], m[11])
        _b3_g(st, 2, 7, 8, 13, m[12], m[13])
        _b3_g(st, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[p] for p in _B3_PERM]
    return [st[i] ^ st[i + 8] for i in range(8)]


def _b3_chunk(data, chunk_counter, is_root):
    cv = list(_B3_IV)
    if len(data) == 0:
        fl = _B3_CHUNK_START | _B3_CHUNK_END | (_B3_ROOT if is_root else 0)
        return _b3_compress(cv, [0] * 16, chunk_counter, 0, fl)
    pos = 0
    while pos < len(data):
        blk = data[pos : pos + 64]
        padded = blk + b"\x00" * (64 - len(blk))
        words = struct.unpack("<16I", padded)
        fl = 0
        if pos == 0:
            fl |= _B3_CHUNK_START
        if pos + len(blk) == len(data):
            fl |= _B3_CHUNK_END
            if is_root:
                fl |= _B3_ROOT
        cv = _b3_compress(cv, words, chunk_counter, len(blk), fl)
        pos += len(blk)
    return cv


def ref_blake3_hex(data: bytes) -> str:
    if len(data) <= 1024:
        out = _b3_chunk(data, 0, True)
    else:
        stack = []
        pos = 0
        idx = 0
        while pos + 1024 < len(data):
            cv = _b3_chunk(data[pos : pos + 1024], idx, False)
            idx += 1
            total = idx
            while (total & 1) == 0:
                left = stack.pop()
                cv = _b3_compress(_B3_IV, left + cv, 0, 64, _B3_PARENT)
                total >>= 1
            stack.append(cv)
            pos += 1024
        cv = _b3_chunk(data[pos:], idx, False)
        while len(stack) > 1:
            left = stack.pop()
            cv = _b3_compress(_B3_IV, left + cv, 0, 64, _B3_PARENT)
        left = stack.pop()
        out = _b3_compress(_B3_IV, left + cv, 0, 64, _B3_PARENT | _B3_ROOT)
    return struct.pack("<8I", *out).hex()


def write_file(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def check_sqlite_integrity(db_path, label):
    con = sqlite3.connect(db_path)
    try:
        ic = con.execute("PRAGMA integrity_check;").fetchall()
        check(ic == [("ok",)], f"{label}: Python sqlite3 PRAGMA integrity_check == ok", f"got {ic}")
    finally:
        con.close()
    if shutil.which("sqlite3"):
        r = run_cmd(["sqlite3", db_path, "PRAGMA integrity_check;"])
        check(r.returncode == 0 and "ok" in r.stdout.lower(), f"{label}: host sqlite3 CLI integrity_check == ok", r.stdout + r.stderr)


# =========================================================================
# 1. Pure Zero-Libc BLAKE3-256 Official Test Vectors & Static PIE Check
# =========================================================================

def test_blake3_and_static_pie(td):
    print("\n=== 1. Zero-Libc BLAKE3-256 & Static PIE Invariants ===")
    # Check Sweat compiler binary has ZERO PT_INTERP and ZERO libsqlite3
    r_elf = run_cmd(["readelf", "-l", SWEAT])
    check(r_elf.returncode == 0 and "INTERP" not in r_elf.stdout, "sweat-stage2 has ZERO PT_INTERP (100% static PIE)")
    r_dyn = run_cmd(["readelf", "-d", SWEAT])
    check("libsqlite" not in r_dyn.stdout and "libc.so" not in r_dyn.stdout, "sweat-stage2 has ZERO libsqlite3 / libc dynamic deps")

    # Official BLAKE3 test vectors (test_vectors.json: input[i] = i % 251)
    official_vectors = {
        0: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        1: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        2: "7b7015bb92cf0b3180377097532645a3d72c9798253437579a0c7f43a247e188",
        3: "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
        63: "ea49a5d1c0c40d24e2d317c09b3e401d97f5c5b7c8aa9c87c82c01f0b1f81d18",
        64: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        65: "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
        1023: "97028836b1c7c0d236b065f3c86117a5f32d18e3d90f6dc6a7180258df818e0e",
        1024: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        1025: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        2048: "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        2049: "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
        3072: "78f32746275647855664974489f6972742f59202e8875a3109034b6376731e75",
        4096: "e8c4936a4a3f03923e8f8e2e650773b21923632e101f2b5a8e72b9c3305e4f5f",
        102400: "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
    }
    # Cross-verify against independent Python reference implementation across ALL sizes!
    # Cover the eight-chunk SIMD batch and the compiler's 64 KiB streaming buffer.
    test_lens = [0, 1, 2, 3, 7, 63, 64, 65, 127, 128, 1023, 1024, 1025, 2047, 2048, 2049,
                 3072, 4096, 8191, 8192, 8193, 10240, 65535, 65536, 65537, 102400, 131073]
    all_match = True
    for n in test_lens:
        expected = ref_blake3_hex(bytes([i % 251 for i in range(n)]))
        r = run_cmd([SWEAT, "cas", "blake3", "--seq", str(n)])
        got = r.stdout.strip()
        if r.returncode != 0 or got != expected:
            all_match = False
            check(False, f"BLAKE3 seq({n})", f"expected={expected} got={got} err={r.stderr}")
            break
    check(all_match, f"BLAKE3-256 matches reference across all {len(test_lens)} chunk/tree lengths (0..{max(test_lens)})")

    # Explicit official spot-checks: "", "abc", 1024, 1025, 2048, 102400
    r_empty = run_cmd([SWEAT, "cas", "blake3", "--str", ""])
    check(r_empty.stdout.strip() == official_vectors[0], "BLAKE3('') official vector", r_empty.stdout)
    r_abc = run_cmd([SWEAT, "cas", "blake3", "--str", "abc"])
    check(
        r_abc.stdout.strip() == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        "BLAKE3('abc') official vector",
        r_abc.stdout,
    )
    r_102400 = run_cmd([SWEAT, "cas", "blake3", "--seq", "102400"])
    check(r_102400.stdout.strip() == official_vectors[102400], "BLAKE3(seq 102400) official multi-level Merkle vector", r_102400.stdout)

    # File hashing check
    fpath = os.path.join(td, "b3_test.bin")
    payload = b"Sweat zero-libc BLAKE3-256 content-addressable codebase!" * 77
    with open(fpath, "wb") as f:
        f.write(payload)
    r_file = run_cmd([SWEAT, "cas", "blake3", fpath])
    check(r_file.stdout.strip() == ref_blake3_hex(payload), "BLAKE3 file hashing matches reference")


# =========================================================================
# 2. SQLite3 Format v3 Interop, Multi-Page B-Trees & Overflow Chains
# =========================================================================

def test_sqlite_format_and_multipage(td):
    print("\n=== 2. SQLite3 Format v3 Storage, Interop & Multi-Page B-Trees ===")
    work = os.path.join(td, "sq_multi")
    src_dir = os.path.join(work, "src")
    os.makedirs(src_dir, exist_ok=True)

    # Init empty DB first
    r_init = run_cmd([SWEAT, "cas", "init", "--json"], cwd=work)
    db_path = os.path.join(work, ".sweat", "codebase.db")
    check(r_init.returncode == 0 and os.path.isfile(db_path), "sweat cas init creates .sweat/codebase.db", r_init.stderr)
    check_sqlite_integrity(db_path, "empty init DB")

    # Verify all 4 required tables exist with expected columns
    con = sqlite3.connect(db_path)
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_schema WHERE type='table'").fetchall()}
    check(
        tables == {"definitions", "branches", "tree_entries", "worktrees"},
        "exact 4 tables in sqlite_schema",
        f"got {tables}",
    )
    con.close()

    # Generate 90 definitions + 1 huge >10 KiB definition (forces multi-page Table/Index B-trees + overflow chain!)
    lines = ["module multi.big\n", "use std.io\n"]
    lines.append("const BASE_VAL: Int = 7\n")
    lines.append("struct Pair {\n  pub a: Int\n  pub b: Int\n}\n")
    lines.append("enum Choice {\n  One\n  Two(Int)\n}\n")
    lines.append("error BigErr {\n  pub code: Int\n}\n")
    lines.append("trait Scorer {\n  fn score(ref self) -> Int\n}\n")
    lines.append("impl Scorer for Pair {\n  fn score(ref self) -> Int {\n    self.a + self.b\n  }\n}\n")
    for idx in range(85):
        lines.append(f"fn helper_{idx:03d}(x: Int) -> Int {{\n  x + {idx} + BASE_VAL\n}}\n")
    # Giant >10 KiB function to guarantee SQLite3 multi-page payload overflow chain (>4061 bytes)
    giant_body = ["fn giant_overflow_fn(x: Int) -> Int {", "  var acc = x"]
    for j in range(360):
        giant_body.append(f"  acc = acc + helper_{j % 85:03d}({j})")
    giant_body.append("  acc")
    giant_body.append("}")
    lines.append("\n".join(giant_body) + "\n")
    lines.append('fn main() io -> Unit {\n  io.println("{giant_overflow_fn(1)}")\n}\n')
    write_file(os.path.join(src_dir, "big.swt"), "\n".join(lines))

    r_ing = run_cmd([SWEAT, "cas", "ingest", src_dir, "--json"], cwd=work)
    check(r_ing.returncode == 0, "multi-page ingest succeeds", r_ing.stderr)
    db_size = os.path.getsize(db_path)
    check(db_size > 16384, f"multi-page database > 16 KiB ({db_size} bytes, {db_size // 4096} pages)")
    check_sqlite_integrity(db_path, "multi-page + overflow DB")

    # Query with Python sqlite3
    con = sqlite3.connect(db_path)
    defs = con.execute("SELECT name, kind, substr(hash,1,12), length(source) FROM definitions").fetchall()
    brs = con.execute("SELECT name, root_hash, parent_hash, created_at FROM branches").fetchall()
    tes = con.execute("SELECT count(*) FROM tree_entries").fetchone()[0]
    wts = con.execute("SELECT name, branch, root_hash FROM worktrees").fetchall()
    giant_row = con.execute("SELECT source, deps FROM definitions WHERE name='giant_overflow_fn'").fetchone()
    # Force index lookup via PRIMARY KEY (exercises sqlite_autoindex_definitions_1 B-tree!)
    any_hash = con.execute("SELECT hash FROM definitions WHERE name='helper_042'").fetchone()[0]
    pk_lookup = con.execute("SELECT name FROM definitions WHERE hash=?", (any_hash,)).fetchone()
    con.close()

    check(len(defs) >= 90, f"definitions table has {len(defs)} rows (>= 90)")
    check(tes >= 90, f"tree_entries table has {tes} rows")
    check(len(brs) == 1 and brs[0][0] == "main" and brs[0][1].startswith("#b3:"), "branches table has main with #b3: hash")
    check(len(wts) >= 1 and wts[0][0] == "main", "worktrees table has main")
    check(giant_row is not None and len(giant_row[0]) > 10000, f"giant overflow definition intact ({len(giant_row[0]) if giant_row else 0} bytes)")
    check(giant_row is not None and "#b3:" in giant_row[1], "giant function records intra-repo #b3: deps")
    check(pk_lookup == ("helper_042",), "SQLite TEXT PRIMARY KEY autoindex lookup works")

    # Verify Sweat reloads multi-page + overflow DB cleanly AND survives official sqlite3 VACUUM!
    con = sqlite3.connect(db_path)
    con.execute("VACUUM;")
    con.close()
    r_show = run_cmd([SWEAT, "cas", "show", "giant_overflow_fn", "--json"], cwd=work)
    check(r_show.returncode == 0, "Sweat reads multi-page overflow record after sqlite3 VACUUM", r_show.stderr)
    if r_show.returncode == 0:
        obj = json.loads(r_show.stdout)
        check(len(obj["source"]) == len(giant_row[0]), "Sweat overflow read matches exact SQLite source byte length")


# =========================================================================
# 3. Canonical AST Invariance, Dependency Hashing & Rename struct_hash
# =========================================================================

def test_canonical_ast_invariance(td):
    print("\n=== 3. Canonical AST Content-Addressing, Invariance & Rename Tracking ===")
    w1 = os.path.join(td, "inv1")
    w2 = os.path.join(td, "inv2")
    os.makedirs(w1, exist_ok=True)
    os.makedirs(w2, exist_ok=True)

    # Version 1: clean formatting, order A then B
    src_v1 = """module demo.inv

fn leaf(a: Int, b: Int) -> Int {
  let sum = a + b
  sum * 2
}

fn caller(v: Int) -> Int {
  leaf(v, 3) + 1
}

fn is_even(n: Int) -> Bool {
  if n == 0 { return true }
  is_odd(n - 1)
}

fn is_odd(n: Int) -> Bool {
  if n == 0 { return false }
  is_even(n - 1)
}
"""
    # Version 2: wildly reformatted, comments/doc comments added, local params/vars alpha-renamed,
    # AND functions completely reordered!
    src_v2 = """module demo.inv

/// Doc comment added!
/* Multi-line
   block comment */
fn is_odd(k: Int) -> Bool {
    // inline comment
    if k == 0 {
        return false
    }
    is_even(k - 1)
}

fn caller(input_val: Int) -> Int {
    /* formatting change */
    leaf(input_val,   0x3) + 0x1
}

/// Completely reformatted & alpha-renamed parameters/locals!
fn   leaf(  x_param : Int ,  y_param : Int  ) -> Int {
    // different local var name!
    let   total_res = x_param + y_param
    total_res * 2
}

fn is_even(m: Int) -> Bool {
    if m == 0 {
        return true
    }
    is_odd(m - 1)
}
"""
    write_file(os.path.join(w1, "src", "main.swt"), src_v1)
    write_file(os.path.join(w2, "src", "main.swt"), src_v2)

    r1 = run_cmd([SWEAT, "cas", "ingest", os.path.join(w1, "src"), "--json"], cwd=w1)
    r2 = run_cmd([SWEAT, "cas", "ingest", os.path.join(w2, "src"), "--json"], cwd=w2)
    check(r1.returncode == 0 and r2.returncode == 0, "ingest v1 and v2 succeed", r1.stderr + r2.stderr)
    j1 = json.loads(r1.stdout)
    j2 = json.loads(r2.stdout)
    check(
        j1["root_hash"] == j2["root_hash"],
        "formatting + comments + alpha-renaming + function reordering produce IDENTICAL tree root_hash!",
        f"v1={j1['root_hash']} v2={j2['root_hash']}",
    )

    def get_hashes(work_dir):
        r = run_cmd([SWEAT, "cas", "ls", "main", "--json"], cwd=work_dir)
        data = json.loads(r.stdout)
        return {e["name"]: (e["hash"], e["struct_hash"]) for e in data["entries"]}

    h1 = get_hashes(w1)
    h2 = get_hashes(w2)
    for sym in ["leaf", "caller", "is_even", "is_odd"]:
        check(h1[sym][0] == h2[sym][0], f"`{sym}` has IDENTICAL BLAKE3 content hash across reformat/alpha/reorder", f"{h1[sym]} vs {h2[sym]}")

    # Dependency-order Merkle propagation: edit `leaf` body -> `caller`'s hash MUST change too!
    src_v3 = src_v1.replace("sum * 2", "sum * 3")
    w3 = os.path.join(td, "inv3")
    os.makedirs(w3, exist_ok=True)
    write_file(os.path.join(w3, "src", "main.swt"), src_v3)
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w3, "src")], cwd=w3)
    h3 = get_hashes(w3)
    check(h3["leaf"][0] != h1["leaf"][0], "editing `leaf` changes `leaf` hash")
    check(h3["caller"][0] != h1["caller"][0], "editing `leaf` transitively changes `caller` Merkle hash!")
    r_show_caller = json.loads(run_cmd([SWEAT, "cas", "show", "caller", "--json"], cwd=w3).stdout)
    check(h3["leaf"][0] in r_show_caller["deps"], "`caller.deps` records updated `leaf` BLAKE3 hash")
    check(h3["leaf"][0] in r_show_caller["canonical_ast"], "`caller.canonical_ast` embeds `leaf` BLAKE3 hash")

    # Rename invariance: `fn leaf` -> `fn leaf_renamed` has DIFFERENT `hash` but IDENTICAL `struct_hash`!
    src_ren = src_v1.replace("fn leaf(", "fn leaf_renamed(").replace("leaf(v, 3)", "leaf_renamed(v, 3)")
    w4 = os.path.join(td, "inv4")
    os.makedirs(w4, exist_ok=True)
    write_file(os.path.join(w4, "src", "main.swt"), src_ren)
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w4, "src")], cwd=w4)
    h4 = get_hashes(w4)
    check(h4["leaf_renamed"][0] != h1["leaf"][0], "renamed fn has distinct PK hash")
    check(h4["leaf_renamed"][1] == h1["leaf"][1], "renamed fn shares IDENTICAL struct_hash (enables rename tracking!)")
    check(h4["caller"][1] == h1["caller"][1], "caller following rename shares IDENTICAL struct_hash!")


# =========================================================================
# 4. Direct Compilation From .sweat/codebase.db (`sweat cas build`)
# =========================================================================

def test_cas_direct_build(td):
    print("\n=== 4. Direct Compilation From .sweat/codebase.db (`sweat cas build`) ===")
    work = os.path.join(td, "cas_build")
    src = os.path.join(work, "src")
    write_file(
        os.path.join(src, "math.swt"),
        """module app.math

pub struct Vec2 {
  pub x: Int
  pub y: Int
}

pub fn dot(a: Vec2, b: Vec2) -> Int {
  a.x * b.x + a.y * b.y
}
""",
    )
    write_file(
        os.path.join(src, "main.swt"),
        """module app.main

use std.io
use app.math (Vec2, dot)

fn main() io -> Unit {
  let u = Vec2(x: 3, y: 4)
  let v = Vec2(x: 10, y: 20)
  io.println("dot={dot(u, v)}")
}
""",
    )
    r_ing = run_cmd([SWEAT, "cas", "ingest", src], cwd=work)
    check(r_ing.returncode == 0, "multi-file project ingested", r_ing.stderr)

    # DELETE original source files to prove compilation comes 100% from .sweat/codebase.db!
    shutil.rmtree(src)
    check(not os.path.exists(src), "source directory deleted before `sweat cas build`")

    out_bin = os.path.join(work, "app_bin")
    r_bld = run_cmd([SWEAT, "cas", "build", "main", "--strip", "-o", out_bin], cwd=work)
    check(r_bld.returncode == 0 and os.path.isfile(out_bin), "sweat cas build compiled directly from .sweat/codebase.db", r_bld.stderr)

    r_run = run_cmd([out_bin])
    check(r_run.returncode == 0 and r_run.stdout.strip() == "dot=110", "binary built from DB runs and outputs 'dot=110'", r_run.stdout + r_run.stderr)

    r_elf = run_cmd(["readelf", "-l", out_bin])
    check("DYN" in r_elf.stdout and "INTERP" not in r_elf.stdout, "binary built from DB is static PIE with zero PT_INTERP")

    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    images = []
    for mode in ("--release", "--no-opt"):
        result = run_cmd([SWEAT, "cas", "build", "main", "--target", "aarch64-linux",
                          "--strip", mode, "-o", out_bin], cwd=work)
        check(result.returncode == 0, f"AArch64 CAS build {mode}", result.stderr)
        if result.returncode == 0:
            with open(out_bin, "rb") as image:
                images.append(image.read())
            if qemu:
                result = run_cmd([qemu, out_bin])
                check(result.returncode == 0 and result.stdout.strip() == "dot=110",
                      f"AArch64 CAS output {mode}", result.stdout + result.stderr)
    check(len(images) == 2 and images[0] != images[1], "AArch64 CAS respects --no-opt")


# =========================================================================
# 5. Zero-Cost Worktrees (`sweat wt`) & Semantic Diff
# =========================================================================

def test_zero_cost_worktrees(td):
    print("\n=== 5. Zero-Cost Worktrees (`sweat wt`) & Semantic Diff ===")
    work = os.path.join(td, "wt_test")
    src = os.path.join(work, "src")
    write_file(
        os.path.join(src, "app.swt"),
        """module wt.app

use std.io

fn keep_me(x: Int) -> Int {
  x + 1
}

fn old_name(x: Int) -> Int {
  x * 3
}

fn to_delete() -> Int {
  99
}

fn main() io -> Unit {
  io.println("{keep_me(old_name(2))}")
}
""",
    )
    run_cmd([SWEAT, "cas", "ingest", src], cwd=work)

    # O(1) zero-cost worktree creation: snapshot directory contents BEFORE and AFTER
    before_entries = set(os.listdir(work))
    r_wt = run_cmd([SWEAT, "wt", "create", "feat_x", "--from", "main", "--json"], cwd=work)
    after_entries = set(os.listdir(work))
    check(r_wt.returncode == 0, "sweat wt create succeeds", r_wt.stderr)
    check(before_entries == after_entries, "wt create creates ZERO file copies on disk (pure SQLite pointer!)")

    r_list = run_cmd([SWEAT, "wt", "list", "--json"], cwd=work)
    wts = {w["name"]: w for w in json.loads(r_list.stdout)["worktrees"]}
    check("main" in wts and "feat_x" in wts, "wt list shows both main and feat_x")
    check(wts["feat_x"]["root_hash"] == wts["main"]["root_hash"], "feat_x shares exact root_hash with main")

    # Checkout feat_x, apply ONLY formatting/comments -> wt diff must show ZERO changes!
    wt_dir = os.path.join(work, "checkout_x")
    r_co = run_cmd([SWEAT, "wt", "checkout", "feat_x", wt_dir], cwd=work)
    check(r_co.returncode == 0 and os.path.isfile(os.path.join(wt_dir, "app.swt")), "wt checkout materializes .swt files", r_co.stderr)

    # Reformat with comments & reorder
    write_file(
        os.path.join(wt_dir, "app.swt"),
        """module wt.app

use std.io

// reordered & commented!
fn to_delete() -> Int { 99 }

fn main() io -> Unit {
  // comment inside main
  io.println("{keep_me(old_name(2))}")
}

fn old_name(v: Int) -> Int {
  v * 3
}

fn keep_me(z: Int) -> Int {
  z + 1
}
""",
    )
    r_sync_fmt = run_cmd([SWEAT, "wt", "sync", "feat_x", wt_dir], cwd=work)
    check(r_sync_fmt.returncode == 0, "wt sync formatting-only succeeds", r_sync_fmt.stderr)
    r_diff_fmt = json.loads(run_cmd([SWEAT, "wt", "diff", "main", "feat_x", "--json"], cwd=work).stdout)
    check(len(r_diff_fmt["changes"]) == 0, "wt diff ignores formatting/comment/reordering-only changes!", str(r_diff_fmt))

    # Now make real semantic changes: modify keep_me, rename old_name -> triple_val, delete to_delete, add brand_new
    write_file(
        os.path.join(wt_dir, "app.swt"),
        """module wt.app

use std.io

fn keep_me(x: Int) -> Int {
  x + 10
}

fn triple_val(x: Int) -> Int {
  x * 3
}

fn brand_new(x: Int) -> Int {
  x + 500
}

fn main() io -> Unit {
  io.println("{keep_me(triple_val(2))}")
}
""",
    )
    run_cmd([SWEAT, "wt", "sync", "feat_x", wt_dir], cwd=work)
    r_diff = json.loads(run_cmd([SWEAT, "wt", "diff", "main", "feat_x", "--json"], cwd=work).stdout)
    by_status = {}
    for ch in r_diff["changes"]:
        by_status.setdefault(ch["status"], []).append(ch)
    check(any(c["symbol"] == "brand_new" for c in by_status.get("added", [])), "wt diff detects added `brand_new`", str(r_diff))
    check(any(c["symbol"] == "to_delete" for c in by_status.get("removed", [])), "wt diff detects removed `to_delete`", str(r_diff))
    check(any(c["symbol"] == "keep_me" for c in by_status.get("modified", [])), "wt diff detects modified `keep_me`", str(r_diff))
    check(
        any(c["symbol"] == "triple_val" and c.get("old_name") == "old_name" for c in by_status.get("renamed", [])),
        "wt diff detects semantic rename `old_name -> triple_val` via struct_hash!",
        str(r_diff),
    )

    # Remove worktree
    r_rm = run_cmd([SWEAT, "wt", "rm", "feat_x"], cwd=work)
    check(r_rm.returncode == 0, "wt rm removes feat_x", r_rm.stderr)
    wts_after = {w["name"] for w in json.loads(run_cmd([SWEAT, "wt", "list", "--json"], cwd=work).stdout)["worktrees"]}
    check("feat_x" not in wts_after, "feat_x removed from wt list")
    check_sqlite_integrity(os.path.join(work, ".sweat", "codebase.db"), "post-wt-ops DB")


# =========================================================================
# 6. 3-Way Semantic Merging (`sweat merge`)
# =========================================================================

def test_semantic_merging(td):
    print("\n=== 6. 3-Way Semantic Merging (`sweat merge`) ===")

    # --- M1: Adjacent-line edits in SAME file (where git text-merge conflicts!) + transitive Merkle non-conflict ---
    w1 = os.path.join(td, "merge_adj")
    write_file(
        os.path.join(w1, "src", "main.swt"),
        """module m1.main
use std.io
fn alpha() -> Int { 1 }
fn beta() -> Int { 2 }
fn main() io -> Unit { io.println("{alpha() + beta()}") }
""",
    )
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w1, "src")], cwd=w1)
    run_cmd([SWEAT, "wt", "create", "branch_a", "--from", "main"], cwd=w1)
    run_cmd([SWEAT, "wt", "create", "branch_b", "--from", "main"], cwd=w1)

    # branch_a edits line 3 (`alpha`), branch_b edits adjacent line 4 (`beta`)!
    # Both also transitively change `main`'s Merkle hash!
    da = os.path.join(w1, "dir_a")
    db = os.path.join(w1, "dir_b")
    write_file(
        os.path.join(da, "main.swt"),
        """module m1.main
use std.io
fn alpha() -> Int { 10 }
fn beta() -> Int { 2 }
fn main() io -> Unit { io.println("{alpha() + beta()}") }
""",
    )
    write_file(
        os.path.join(db, "main.swt"),
        """module m1.main
use std.io
fn alpha() -> Int { 1 }
fn beta() -> Int { 20 }
fn main() io -> Unit { io.println("{alpha() + beta()}") }
""",
    )
    run_cmd([SWEAT, "wt", "sync", "branch_a", da], cwd=w1)
    run_cmd([SWEAT, "wt", "sync", "branch_b", db], cwd=w1)

    merged_dir = os.path.join(w1, "merged_out")
    r_m1 = run_cmd([SWEAT, "merge", "branch_b", "--into", "branch_a", "--out", merged_dir, "--json"], cwd=w1)
    check(r_m1.returncode == 0, "M1: adjacent-line edits in SAME file auto-merge with ZERO conflicts!", r_m1.stdout + r_m1.stderr)
    m1_bin = os.path.join(w1, "m1_bin")
    r_m1_bld = run_cmd([SWEAT, "cas", "build", "branch_a", "-o", m1_bin], cwd=w1)
    check(r_m1_bld.returncode == 0, "M1: merged branch compiles cleanly via `sweat cas build`", r_m1_bld.stderr)
    r_m1_run = run_cmd([m1_bin])
    check(r_m1_run.stdout.strip() == "30", "M1: merged binary outputs 10 + 20 = 30", r_m1_run.stdout)
    check(os.path.isfile(os.path.join(merged_dir, "main.swt")), "M1: --out materialized merged main.swt")
    check_sqlite_integrity(os.path.join(w1, ".sweat", "codebase.db"), "M1 merged DB")

    # --- M2: Formatting + comment edits + function reordering vs logic edit ---
    w2 = os.path.join(td, "merge_fmt")
    write_file(
        os.path.join(w2, "src", "app.swt"),
        """module m2.app
use std.io

fn f1(x: Int) -> Int {
  x + 1
}

fn f2(x: Int) -> Int {
  x * 2
}

fn main() io -> Unit {
  io.println("{f1(f2(5))}")
}
""",
    )
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w2, "src")], cwd=w2)
    run_cmd([SWEAT, "wt", "create", "fmt_br", "--from", "main"], cwd=w2)
    run_cmd([SWEAT, "wt", "create", "logic_br", "--from", "main"], cwd=w2)

    dfmt = os.path.join(w2, "d_fmt")
    dlog = os.path.join(w2, "d_log")
    write_file(
        os.path.join(dfmt, "app.swt"),
        """module m2.app
use std.io

/// Reordered & heavily commented!
fn main() io -> Unit {
    /* comment */
    io.println("{f1(f2(5))}")
}

fn f2(n: Int) -> Int {
    // alpha-renamed param + whitespace
    n * 2
}

fn f1(m: Int) -> Int { m + 1 }
""",
    )
    write_file(
        os.path.join(dlog, "app.swt"),
        """module m2.app
use std.io

fn f1(x: Int) -> Int {
  x + 100
}

fn f2(x: Int) -> Int {
  x * 2
}

fn main() io -> Unit {
  io.println("{f1(f2(5))}")
}
""",
    )
    run_cmd([SWEAT, "wt", "sync", "fmt_br", dfmt], cwd=w2)
    run_cmd([SWEAT, "wt", "sync", "logic_br", dlog], cwd=w2)
    r_m2 = run_cmd([SWEAT, "merge", "logic_br", "--into", "fmt_br", "--json"], cwd=w2)
    check(r_m2.returncode == 0, "M2: formatting/comments/reordering vs logic edit auto-merges cleanly!", r_m2.stdout + r_m2.stderr)
    m2_bin = os.path.join(w2, "m2_bin")
    run_cmd([SWEAT, "cas", "build", "fmt_br", "-o", m2_bin], cwd=w2)
    check(run_cmd([m2_bin]).stdout.strip() == "110", "M2: merged binary outputs f1(f2(5)) = 110")

    # --- M3: Rename detection + concurrent new caller & different fn edit ---
    w3 = os.path.join(td, "merge_rename")
    write_file(
        os.path.join(w3, "src", "app.swt"),
        """module m3.app
use std.io

fn helper(x: Int) -> Int {
  x + 1
}

fn bonus() -> Int {
  5
}

fn main() io -> Unit {
  io.println("{helper(10) + bonus()}")
}
""",
    )
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w3, "src")], cwd=w3)
    run_cmd([SWEAT, "wt", "create", "ren_br", "--from", "main"], cwd=w3)
    run_cmd([SWEAT, "wt", "create", "feat_br", "--from", "main"], cwd=w3)

    dren = os.path.join(w3, "d_ren")
    dfeat = os.path.join(w3, "d_feat")
    # ren_br renames `helper` -> `inc_one` and updates `main`
    write_file(
        os.path.join(dren, "app.swt"),
        """module m3.app
use std.io

fn inc_one(x: Int) -> Int {
  x + 1
}

fn bonus() -> Int {
  5
}

fn main() io -> Unit {
  io.println("{inc_one(10) + bonus()}")
}
""",
    )
    # feat_br edits `bonus` AND adds a new caller `extra()` referencing old name `helper`!
    write_file(
        os.path.join(dfeat, "app.swt"),
        """module m3.app
use std.io

fn helper(x: Int) -> Int {
  x + 1
}

fn bonus() -> Int {
  helper(20)
}

fn main() io -> Unit {
  io.println("{helper(10) + bonus()}")
}
""",
    )
    run_cmd([SWEAT, "wt", "sync", "ren_br", dren], cwd=w3)
    run_cmd([SWEAT, "wt", "sync", "feat_br", dfeat], cwd=w3)
    r_m3 = run_cmd([SWEAT, "merge", "feat_br", "--into", "ren_br", "--json"], cwd=w3)
    check(r_m3.returncode == 0, "M3: rename + concurrent caller edit auto-merges cleanly!", r_m3.stdout + r_m3.stderr)
    ls_m3 = {e["name"] for e in json.loads(run_cmd([SWEAT, "cas", "ls", "ren_br", "--json"], cwd=w3).stdout)["entries"]}
    check("inc_one" in ls_m3 and "helper" not in ls_m3, "M3: renamed `inc_one` kept and old `helper` NOT resurrected", str(ls_m3))
    m3_bin = os.path.join(w3, "m3_bin")
    r_m3_bld = run_cmd([SWEAT, "cas", "build", "ren_br", "-o", m3_bin], cwd=w3)
    check(r_m3_bld.returncode == 0, "M3: merged binary with rewritten caller compiles cleanly!", r_m3_bld.stderr)
    check(run_cmd([m3_bin]).stdout.strip() == "32", "M3: merged binary outputs inc_one(10) + inc_one(20) = 32")

    # --- M4: Rename on branch A + body edit to the SAME function on branch B ---
    w4 = os.path.join(td, "merge_ren_edit")
    write_file(
        os.path.join(w4, "src", "app.swt"),
        """module m4.app
use std.io

fn calc(x: Int) -> Int {
  x + 1
}

fn main() io -> Unit {
  io.println("{calc(7)}")
}
""",
    )
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w4, "src")], cwd=w4)
    run_cmd([SWEAT, "wt", "create", "ren_only", "--from", "main"], cwd=w4)
    run_cmd([SWEAT, "wt", "create", "body_fix", "--from", "main"], cwd=w4)

    write_file(
        os.path.join(w4, "d_ren", "app.swt"),
        """module m4.app
use std.io

fn compute(x: Int) -> Int {
  x + 1
}

fn main() io -> Unit {
  io.println("{compute(7)}")
}
""",
    )
    write_file(
        os.path.join(w4, "d_fix", "app.swt"),
        """module m4.app
use std.io

fn calc(x: Int) -> Int {
  x + 100
}

fn main() io -> Unit {
  io.println("{calc(7)}")
}
""",
    )
    run_cmd([SWEAT, "wt", "sync", "ren_only", os.path.join(w4, "d_ren")], cwd=w4)
    run_cmd([SWEAT, "wt", "sync", "body_fix", os.path.join(w4, "d_fix")], cwd=w4)
    r_m4 = run_cmd([SWEAT, "merge", "body_fix", "--into", "ren_only", "--json"], cwd=w4)
    check(r_m4.returncode == 0, "M4: rename on ours + body edit on theirs auto-merges cleanly!", r_m4.stdout + r_m4.stderr)
    m4_bin = os.path.join(w4, "m4_bin")
    r_m4_bld = run_cmd([SWEAT, "cas", "build", "ren_only", "-o", m4_bin], cwd=w4)
    check(r_m4_bld.returncode == 0, "M4: rename+edit merged binary compiles cleanly", r_m4_bld.stderr)
    check(run_cmd([m4_bin]).stdout.strip() == "107", "M4: merged binary outputs compute(7) = 107")

    # --- M5: Genuine semantic conflict detection & JSON + Human report ---
    w5 = os.path.join(td, "merge_conflict")
    write_file(
        os.path.join(w5, "src", "app.swt"),
        """module m5.app

fn price(x: Int) -> Int {
  x * 1
}
""",
    )
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w5, "src")], cwd=w5)
    run_cmd([SWEAT, "wt", "create", "c1", "--from", "main"], cwd=w5)
    run_cmd([SWEAT, "wt", "create", "c2", "--from", "main"], cwd=w5)

    write_file(os.path.join(w5, "d1", "app.swt"), "module m5.app\n\nfn price(x: Int) -> Int {\n  x * 2\n}\n")
    write_file(os.path.join(w5, "d2", "app.swt"), "module m5.app\n\nfn price(x: Int) -> Int {\n  x * 3\n}\n")
    run_cmd([SWEAT, "wt", "sync", "c1", os.path.join(w5, "d1")], cwd=w5)
    run_cmd([SWEAT, "wt", "sync", "c2", os.path.join(w5, "d2")], cwd=w5)

    r_conf = run_cmd([SWEAT, "merge", "c2", "--into", "c1"], cwd=w5)
    check(r_conf.returncode != 0, "M5: genuine semantic conflict exits non-zero", f"rc={r_conf.returncode}")
    # Default mode outputs crisp JSON to stdout AND human conflict report to stderr!
    try:
        cj = json.loads(r_conf.stdout)
        c_list = cj.get("conflicts", [])
        check(
            cj.get("status") == "conflict" and len(c_list) == 1 and c_list[0]["symbol"] == "price",
            "M5: JSON conflict report names symbol `price`",
            r_conf.stdout,
        )
        c0 = c_list[0]
        check(
            c0["base_hash"].startswith("#b3:")
            and c0["ours_hash"].startswith("#b3:")
            and c0["theirs_hash"].startswith("#b3:")
            and len({c0["base_hash"], c0["ours_hash"], c0["theirs_hash"]}) == 3,
            "M5: JSON conflict report includes distinct base/ours/theirs BLAKE3 hashes",
            str(c0),
        )
    except Exception as ex:
        check(False, "M5: valid JSON conflict output", f"{ex}: {r_conf.stdout}")
    check(
        "CONFLICT" in r_conf.stderr and "price" in r_conf.stderr and "base:" in r_conf.stderr and "ours:" in r_conf.stderr and "theirs:" in r_conf.stderr,
        "M5: human conflict report on stderr names symbol & base/ours/theirs hashes",
        r_conf.stderr,
    )
    check_sqlite_integrity(os.path.join(w5, ".sweat", "codebase.db"), "M5 post-conflict DB untouched")


# =========================================================================
# 7. Adversarial Regression Tests (Multi-Hop LCA, Scoped Renames, Cycle Callers, Corrupt DB)
# =========================================================================

def test_adversarial_regressions(td):
    print("\n=== 7. Adversarial Regressions (Multi-Hop LCA, Scoped Renames, Cycle Callers, Corrupt DB) ===")

    # --- R1: Multi-hop 3-way merge LCA (no silent data loss when intermediate branch advances!) ---
    w1 = os.path.join(td, "reg_lca")
    write_file(
        os.path.join(w1, "src", "main.swt"),
        """module r1.main
use std.io
fn a() -> Int { 1 }
fn b() -> Int { 2 }
fn c() -> Int { 3 }
fn main() io -> Unit { io.println("{a() + b() + c()}") }
""",
    )
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w1, "src")], cwd=w1)
    run_cmd([SWEAT, "wt", "create", "fa", "--from", "main"], cwd=w1)
    dfa = os.path.join(w1, "d_fa")
    write_file(
        os.path.join(dfa, "main.swt"),
        """module r1.main
use std.io
fn a() -> Int { 10 }
fn b() -> Int { 2 }
fn c() -> Int { 3 }
fn main() io -> Unit { io.println("{a() + b() + c()}") }
""",
    )
    run_cmd([SWEAT, "wt", "sync", "fa", dfa], cwd=w1)

    # fa2 branches from fa@1 (a=10) and edits b=20
    run_cmd([SWEAT, "wt", "create", "fa2", "--from", "fa"], cwd=w1)
    dfa2 = os.path.join(w1, "d_fa2")
    write_file(
        os.path.join(dfa2, "main.swt"),
        """module r1.main
use std.io
fn a() -> Int { 10 }
fn b() -> Int { 20 }
fn c() -> Int { 3 }
fn main() io -> Unit { io.println("{a() + b() + c()}") }
""",
    )
    run_cmd([SWEAT, "wt", "sync", "fa2", dfa2], cwd=w1)

    # fa advances again (c=30), moving fa.parent_hash from main to fa@1
    write_file(
        os.path.join(dfa, "main.swt"),
        """module r1.main
use std.io
fn a() -> Int { 10 }
fn b() -> Int { 2 }
fn c() -> Int { 30 }
fn main() io -> Unit { io.println("{a() + b() + c()}") }
""",
    )
    run_cmd([SWEAT, "wt", "sync", "fa", dfa], cwd=w1)

    # fb branches from main and edits c=300
    run_cmd([SWEAT, "wt", "create", "fb", "--from", "main"], cwd=w1)
    dfb = os.path.join(w1, "d_fb")
    write_file(
        os.path.join(dfb, "main.swt"),
        """module r1.main
use std.io
fn a() -> Int { 1 }
fn b() -> Int { 2 }
fn c() -> Int { 300 }
fn main() io -> Unit { io.println("{a() + b() + c()}") }
""",
    )
    run_cmd([SWEAT, "wt", "sync", "fb", dfb], cwd=w1)

    # Merge fa2 into fb: LCA MUST be main (NOT fa@1!), yielding a=10, b=20, c=300 => 330!
    r_m = run_cmd([SWEAT, "merge", "fa2", "--into", "fb", "--json"], cwd=w1)
    check(r_m.returncode == 0, "R1: multi-hop merge fa2 into fb succeeds", r_m.stdout + r_m.stderr)
    b1 = os.path.join(w1, "r1_bin")
    r_b1 = run_cmd([SWEAT, "cas", "build", "fb", "-o", b1], cwd=w1)
    check(r_b1.returncode == 0, "R1: multi-hop merged fb builds cleanly", r_b1.stderr)
    out1 = run_cmd([b1]).stdout.strip()
    check(out1 == "330", f"R1: multi-hop merge preserves fa2's a=10 + b=20 + fb's c=300 == 330 (got {out1})")

    # Also merge fa into fa2: LCA MUST be fa@1 (a=10), yielding a=10, b=20, c=30 => 60!
    r_m_sib = run_cmd([SWEAT, "merge", "fa", "--into", "fa2", "--json"], cwd=w1)
    check(r_m_sib.returncode == 0, "R1b: sibling merge fa into fa2 succeeds", r_m_sib.stdout + r_m_sib.stderr)
    b1b = os.path.join(w1, "r1b_bin")
    run_cmd([SWEAT, "cas", "build", "fa2", "-o", b1b], cwd=w1)
    out1b = run_cmd([b1b]).stdout.strip()
    check(out1b == "60", f"R1b: sibling merge preserves a=10 + b=20 + c=30 == 60 (got {out1b})")

    db1 = os.path.join(w1, ".sweat", "codebase.db")
    check_sqlite_integrity(db1, "R1 multi-hop DAG DB")
    con = sqlite3.connect(db1)
    tbls = {r[0] for r in con.execute("SELECT name FROM sqlite_schema WHERE type='table'").fetchall()}
    con.close()
    check(tbls == {"definitions", "branches", "tree_entries", "worktrees"}, "R1: exact 4-table SQLite schema preserved", str(tbls))

    # --- R2a: Rename propagation preserves struct fields, named args, member access & shadowed params/locals ---
    w2a = os.path.join(td, "reg_ren_shadow")
    write_file(
        os.path.join(w2a, "src", "main.swt"),
        """module r2a.main
use std.io

struct Item {
  pub helper: Int
}

fn helper(x: Int) -> Int {
  x + 1
}

fn use_item(helper: Int) -> Int {
  let it = Item(helper: helper)
  it.helper
}

fn mix() -> Int {
  let a = helper(1)
  let helper = 50
  a + helper
}

fn main() io -> Unit {
  io.println("{use_item(7)}:{helper(5)}:{mix()}")
}
""",
    )
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w2a, "src")], cwd=w2a)
    run_cmd([SWEAT, "wt", "create", "b_ren", "--from", "main"], cwd=w2a)
    run_cmd([SWEAT, "wt", "create", "b_edit", "--from", "main"], cwd=w2a)

    # b_ren renames fn helper -> fn add_one
    write_file(
        os.path.join(w2a, "d_ren", "main.swt"),
        """module r2a.main
use std.io

struct Item {
  pub helper: Int
}

fn add_one(x: Int) -> Int {
  x + 1
}

fn use_item(helper: Int) -> Int {
  let it = Item(helper: helper)
  it.helper
}

fn mix() -> Int {
  let a = add_one(1)
  let helper = 50
  a + helper
}

fn main() io -> Unit {
  io.println("{use_item(7)}:{add_one(5)}:{mix()}")
}
""",
    )
    # b_edit edits use_item (shadowed param + struct literal + field access) and adds caller2
    write_file(
        os.path.join(w2a, "d_edit", "main.swt"),
        """module r2a.main
use std.io

struct Item {
  pub helper: Int
}

fn helper(x: Int) -> Int {
  x + 1
}

fn use_item(helper: Int) -> Int {
  let it = Item(helper: helper)
  it.helper + 100
}

fn mix() -> Int {
  let a = helper(1)
  let helper = 50
  a + helper
}

fn extra() -> Int {
  helper(9)
}

fn main() io -> Unit {
  io.println("{use_item(7)}:{helper(5)}:{mix()}")
}
""",
    )
    run_cmd([SWEAT, "wt", "sync", "b_ren", os.path.join(w2a, "d_ren")], cwd=w2a)
    run_cmd([SWEAT, "wt", "sync", "b_edit", os.path.join(w2a, "d_edit")], cwd=w2a)
    r_2a = run_cmd([SWEAT, "merge", "b_edit", "--into", "b_ren", "--json"], cwd=w2a)
    check(r_2a.returncode == 0, "R2a: rename merge with struct field + shadowed param succeeds", r_2a.stdout + r_2a.stderr)
    b2a = os.path.join(w2a, "r2a_bin")
    r_2a_bld = run_cmd([SWEAT, "cas", "build", "b_ren", "-o", b2a], cwd=w2a)
    check(r_2a_bld.returncode == 0, "R2a: merged branch builds with ZERO E0401 field errors", r_2a_bld.stderr)
    out2a = run_cmd([b2a]).stdout.strip()
    check(out2a == "107:6:52", f"R2a: merged binary outputs 107:6:52 (got {out2a})")

    # --- R2b: Multi-file same-named fn isolation + cross-file import rewrite ---
    w2b = os.path.join(td, "reg_ren_multifile")
    write_file(os.path.join(w2b, "src", "a.swt"), "module p.a\n\npub fn helper() -> Int {\n  10\n}\n")
    write_file(os.path.join(w2b, "src", "b.swt"), "module p.b\n\npub fn helper() -> Int {\n  20\n}\n\npub fn use_b() -> Int {\n  helper()\n}\n")
    write_file(os.path.join(w2b, "src", "c.swt"), "module p.c\n\nuse p.a (helper)\n\npub fn use_a() -> Int {\n  helper()\n}\n")
    write_file(os.path.join(w2b, "src", "main.swt"), 'module p.main\n\nuse std.io\nuse p.b (use_b)\nuse p.c (use_a)\n\nfn main() io -> Unit {\n  io.println("{use_b()}:{use_a()}")\n}\n')

    run_cmd([SWEAT, "cas", "ingest", os.path.join(w2b, "src")], cwd=w2b)
    run_cmd([SWEAT, "wt", "create", "b1", "--from", "main"], cwd=w2b)
    run_cmd([SWEAT, "wt", "create", "b2", "--from", "main"], cwd=w2b)

    # b1 renames a.swt:helper -> helper_a (and updates c.swt import/call)
    d_b1 = os.path.join(w2b, "d_b1")
    write_file(os.path.join(d_b1, "a.swt"), "module p.a\n\npub fn helper_a() -> Int {\n  10\n}\n")
    write_file(os.path.join(d_b1, "b.swt"), "module p.b\n\npub fn helper() -> Int {\n  20\n}\n\npub fn use_b() -> Int {\n  helper()\n}\n")
    write_file(os.path.join(d_b1, "c.swt"), "module p.c\n\nuse p.a (helper_a)\n\npub fn use_a() -> Int {\n  helper_a()\n}\n")
    write_file(os.path.join(d_b1, "main.swt"), 'module p.main\n\nuse std.io\nuse p.b (use_b)\nuse p.c (use_a)\n\nfn main() io -> Unit {\n  io.println("{use_b()}:{use_a()}")\n}\n')

    # b2 edits b.swt:use_b (`helper() + 5`) and c.swt:use_a (`helper() + 1`)
    d_b2 = os.path.join(w2b, "d_b2")
    write_file(os.path.join(d_b2, "a.swt"), "module p.a\n\npub fn helper() -> Int {\n  10\n}\n")
    write_file(os.path.join(d_b2, "b.swt"), "module p.b\n\npub fn helper() -> Int {\n  20\n}\n\npub fn use_b() -> Int {\n  helper() + 5\n}\n")
    write_file(os.path.join(d_b2, "c.swt"), "module p.c\n\nuse p.a (helper)\n\npub fn use_a() -> Int {\n  helper() + 1\n}\n")
    write_file(os.path.join(d_b2, "main.swt"), 'module p.main\n\nuse std.io\nuse p.b (use_b)\nuse p.c (use_a)\n\nfn main() io -> Unit {\n  io.println("{use_b()}:{use_a()}")\n}\n')

    run_cmd([SWEAT, "wt", "sync", "b1", d_b1], cwd=w2b)
    run_cmd([SWEAT, "wt", "sync", "b2", d_b2], cwd=w2b)
    r_2b = run_cmd([SWEAT, "merge", "b2", "--into", "b1", "--json"], cwd=w2b)
    check(r_2b.returncode == 0, "R2b: multi-file same-named fn merge succeeds", r_2b.stdout + r_2b.stderr)
    b2b = os.path.join(w2b, "r2b_bin")
    r_2b_bld = run_cmd([SWEAT, "cas", "build", "b1", "-o", b2b], cwd=w2b)
    check(r_2b_bld.returncode == 0, "R2b: multi-file merged branch builds cleanly (b.swt untouched, c.swt rewritten)", r_2b_bld.stderr)
    out2b = run_cmd([b2b]).stdout.strip()
    check(out2b == "25:11", f"R2b: merged binary outputs 25:11 (got {out2b})")

    # --- R3: Acyclic caller of mutual-recursion cycle updates Merkle hash when cycle member changes ---
    w3a = os.path.join(td, "reg_cyc_a")
    w3b = os.path.join(td, "reg_cyc_b")
    w3c = os.path.join(td, "reg_cyc_c")
    cyc_v1 = """module r3.cyc
fn is_even(n: Int) -> Bool {
  if n == 0 { return true }
  is_odd(n - 1)
}
fn is_odd(n: Int) -> Bool {
  if n == 0 { return false }
  is_even(n - 1)
}
fn entry() -> Bool {
  is_even(4)
}
"""
    cyc_v2 = cyc_v1.replace("return false", "return true")
    cyc_v1_reordered = """module r3.cyc
fn entry() -> Bool {
  is_even(4)
}
fn is_odd(n: Int) -> Bool {
  if n == 0 { return false }
  is_even(n - 1)
}
fn is_even(n: Int) -> Bool {
  if n == 0 { return true }
  is_odd(n - 1)
}
"""
    write_file(os.path.join(w3a, "src", "c.swt"), cyc_v1)
    write_file(os.path.join(w3b, "src", "c.swt"), cyc_v2)
    write_file(os.path.join(w3c, "src", "c.swt"), cyc_v1_reordered)
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w3a, "src")], cwd=w3a)
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w3b, "src")], cwd=w3b)
    run_cmd([SWEAT, "cas", "ingest", os.path.join(w3c, "src")], cwd=w3c)

    def ls_map(wd):
        d = json.loads(run_cmd([SWEAT, "cas", "ls", "main", "--json"], cwd=wd).stdout)
        return {e["name"]: e["hash"] for e in d["entries"]}

    m3a = ls_map(w3a)
    m3b = ls_map(w3b)
    m3c = ls_map(w3c)
    check(m3a["is_odd"] != m3b["is_odd"], "R3: changing is_odd changes is_odd.hash")
    check(m3a["is_even"] != m3b["is_even"], "R3: changing is_odd changes is_even.hash")
    check(m3a["entry"] != m3b["entry"], "R3: changing is_odd transitively changes external caller entry.hash!", f"a={m3a['entry']} b={m3b['entry']}")
    check(m3a["entry"] == m3c["entry"] and m3a["is_even"] == m3c["is_even"] and m3a["is_odd"] == m3c["is_odd"], "R3: reordered cycle + caller keep IDENTICAL hashes")

    # --- R4: Corrupt SQLite B-tree cycle and overflow cycle fail cleanly (exit 1, no SIGSEGV/hang) ---
    w4 = os.path.join(td, "reg_corrupt")
    os.makedirs(os.path.join(w4, ".sweat"), exist_ok=True)
    # 4a: Page 1 interior self-cycle (ptype=0x05, right_most=1)
    bad1 = bytearray(4096)
    bad1[0:16] = b"SQLite format 3\x00"
    bad1[16:18] = (4096).to_bytes(2, "big")
    bad1[100] = 0x05  # Table interior page
    bad1[103:105] = (0).to_bytes(2, "big")
    bad1[108:112] = (1).to_bytes(4, "big")  # right_most -> page 1 cycle!
    with open(os.path.join(w4, ".sweat", "codebase.db"), "wb") as f:
        f.write(bad1)
    r_c1 = subprocess.run([SWEAT, "cas", "ls"], cwd=w4, capture_output=True, text=True, timeout=5)
    check(r_c1.returncode == 1, f"R4a: corrupt B-tree page cycle exits cleanly with rc=1 (got rc={r_c1.returncode})", r_c1.stderr)

    # 4b: Overflow page self-cycle (page 1 leaf cell claims 5000B payload -> overflow page 2 -> next_ov=2)
    bad2 = bytearray(8192)
    bad2[0:16] = b"SQLite format 3\x00"
    bad2[16:18] = (4096).to_bytes(2, "big")
    bad2[100] = 0x0D  # Table leaf page
    bad2[103:105] = (1).to_bytes(2, "big")  # 1 cell
    cell_off = 3000
    bad2[105:107] = cell_off.to_bytes(2, "big")
    bad2[108:110] = cell_off.to_bytes(2, "big")
    # varint(5000) = 0xA7 0x08 (5000 = 39*128 + 8 => (39|0x80)=0xA7, 0x08), varint(rowid=1) = 0x01
    bad2[cell_off] = 0xA7
    bad2[cell_off + 1] = 0x08
    bad2[cell_off + 2] = 0x01
    # local size for P=5000, U=4096: M=489, K=489 + ((5000-489)%4092) = 489 + 419 = 908 <= 4061
    bad2[cell_off + 3 + 908 : cell_off + 3 + 912] = (2).to_bytes(4, "big")  # overflow -> page 2
    bad2[4096:4100] = (2).to_bytes(4, "big")  # page 2 next_ov -> page 2 self-cycle!
    with open(os.path.join(w4, ".sweat", "codebase.db"), "wb") as f:
        f.write(bad2)
    r_c2 = subprocess.run([SWEAT, "cas", "ls"], cwd=w4, capture_output=True, text=True, timeout=5)
    check(r_c2.returncode == 1, f"R4b: corrupt overflow page cycle exits cleanly with rc=1 (got rc={r_c2.returncode})", r_c2.stderr)


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_SWEAT)
    args = ap.parse_args()
    SWEAT = os.path.abspath(args.compiler)
    if not os.path.isfile(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_cas_vcs_") as td:
        test_blake3_and_static_pie(td)
        test_sqlite_format_and_multipage(td)
        test_canonical_ast_invariance(td)
        test_cas_direct_build(td)
        test_zero_cost_worktrees(td)
        test_semantic_merging(td)
        test_adversarial_regressions(td)

    print(f"\n=== CAS-VCS Test Summary: {passed} passed, {failed} failed ===")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
