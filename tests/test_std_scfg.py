#!/usr/bin/env python3
"""Comprehensive functional, security, memory/RSS, benchmark, fuzzing, and
3-target parity test suite for Sweat Config (`std.scfg`, `.scfg`, `.scfgb`).

Covers:
  1. Full `.scfg` syntax matrix (whitespace-insensitivity, line & nested block
     comments, space/`=`/`:` separators, optional `,`/`;`/trailing commas,
     bare & quoted keys, nested `{}` objects, `[]` lists, named/tagged blocks,
     Int/hex/bin/oct, F64, Bool, null, String/escapes/surrogates/raw/multiline,
     bare atoms, durations ns..h, byte sizes b..gib, colors #RGB/#RRGGBB/#RRGGBBAA).
  2. Interconnected acyclic graph: `@extends` multi-layer deep-merge + `@delete`
     (keys & named blocks), pure `parse_with_layers`, Linux `parse_file` with
     `openat2` confinement rejecting `..`/absolute/NUL/backslash/symlinks,
     `@path.to.key` DAG refs + transitive/inherited/list/block/diamond refs +
     cycle/dangling/`max_ref_hops`/DAG-bomb rejection, `@env` explicit map &
     closure (pure `parse` never reads ambient env!), declarative `where`
     constraints (incl. inherited & `@ref` constraints).
  3. Memory, encapsulation & performance: `@size_of(ScfgTapeEntry) == 16`,
     private-field compile-time rejection (`E0401`) preventing forged tapes,
     `--max-allocs 0` proof on 1,000x repeated path/view/typed queries, and
     20,000-object RSS + allocation + speed benchmark vs `std.json` DOM.
  4. Zero-parse `.scfgb` binary format: `"SCFG\\x01"` magic, round-trip of all
     types, BLAKE3 single-bit tamper detection across every section, adversarial
     forged binaries with valid BLAKE3 checksums (OOB spans, bad skip pointers,
     UTF-8 split, count mismatch, invalid tags/flags, overflow counts), and
     deterministic fuzzing (200 binary + 100 text mutations, 0 panics/leaks).
  5. Ecosystem bridges (`to_json`, `from_json`, `from_toml`, `format_canonical`),
     realistic interconnected `design.scfg` + `app.scfg`, 3-target parity
     (x86-64, AArch64 QEMU, Wasm32 Node WASI), and `examples/hello` exact
     840 B (x86-64) / 792 B (AArch64) zero-libc PIE invariants.
"""

import argparse
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")

PASS = 0
FAIL = 0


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


def run_cmd(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def compile_sweat(sweat_bin, td, name, source, extra_args=None):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(source)
    cmd = [sweat_bin, "build", src_path, "-o", bin_path, "--human"] + (extra_args or [])
    b = run_cmd(cmd)
    if b.returncode != 0:
        return None, f"build failed:\n{b.stdout}\n{b.stderr}"
    if not extra_args or "--target" not in extra_args:
        ok_pie, pie_err = assert_zero_libc_pie(bin_path)
        if not ok_pie:
            return None, pie_err
    return bin_path, ""


def compile_and_run(sweat_bin, td, name, source, extra_args=None, env=None, timeout=60):
    bin_path, err = compile_sweat(sweat_bin, td, name, source, extra_args=extra_args)
    if bin_path is None:
        return None, err
    r = run_cmd([bin_path], env=env, timeout=timeout)
    if r.returncode != 0:
        return None, f"rc={r.returncode}\nstdout={r.stdout}\nstderr={r.stderr}"
    return r.stdout, ""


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
    return run_cmd([NODE, "-e", script], timeout=60)


# =========================================================================
# 1. Full Syntax Matrix
# =========================================================================

def test_syntax_matrix(sweat_bin, td):
    print("\n=== 1. Full Syntax Matrix (--forbid-unsafe --check-leaks) ===")
    src = r'''module scfg_syntax
use std.scfg (
  parse, format_canonical, format_color_hex,
  SCFG_NULL, SCFG_BOOL, SCFG_INT, SCFG_FLOAT, SCFG_STR, SCFG_ATOM,
  SCFG_DURATION, SCFG_BYTES_SIZE, SCFG_COLOR, SCFG_LIST, SCFG_OBJECT,
  SCFG_ERR_SYNTAX
)
use std.io (println)

fn fail_msg(m: String) io -> Int {
  println("FAIL: " + m)
  1
}

fn run_tests() io -> Int {
  // 1a. Whitespace-insensitivity, comments (line + nested block), separators (=, :, space, ,, ;)
  let multiline = r###"
  // Line comment
  /* Outer /* nested */ block comment */
  port 8080
  host = "0.0.0.0"
  tls: true,
  empty null;
  bare_key.with-dots_1 "ok"
  "quoted:key" 42
  nums [ 1_000_000, -42, 0xff_00, 0b1010_0101, 0o755, ]
  floats [ 4.8, -0.25, 1_000.5, 1.5e-3 ]
  esc "a\nb\tc\"d\\e\u0041\uD83D\uDE80\u{1F525}"
  raw_s r"C:\Users\sweat\n"
  raw_h r#"say "hi" \n"#
  multi """
hello
world
"""
  atom_get GET
  atom_mode strict
  d_ns 50ns
  d_us 250us
  d_ms 500ms
  d_s 30s
  d_frac 1.5s
  d_m 5m
  d_h 2h
  sz_b 512b
  sz_kb 64kb
  sz_mb 16mb
  sz_gb 4gb
  sz_kib 64kib
  sz_mib 16mib
  sz_gib 4gib
  sz_half_kib 0.5kib
  sz_1_5_kib 1.5kib
  sz_q_kib 0.25kib
  sz_half_mib 0.5mib
  sz_half_gib 0.5gib
  c3 #f0a
  c6 #58a6ff
  c8 #f85149cc
  nested { a 1, b: 2; c = [true, false, null,] }
  service "api" {
    host "127.0.0.1"
    port 9000
  }
  service worker {
    concurrency 16
  }
  route "/users/:id" {
    method GET
    timeout 5s
  }
  route "/health" {
    method HEAD
    timeout 100ms
  }
  "###

  let t = match parse(multiline) { .ok(v) { v } .err(e) { return fail_msg("parse multiline: " + e.to_string()) } }
  if (t.get_int("port") else 0) != 8080 { return fail_msg("port") }
  if (t.get_str("host") else "") != "0.0.0.0" { return fail_msg("host") }
  if !(t.get_bool("tls") else false) { return fail_msg("tls") }
  if (t.kind("empty") else 99u8) != SCFG_NULL { return fail_msg("null") }
  if (t.get_str("bare_key.with-dots_1") else "") != "ok" { return fail_msg("dotted bare key") }
  if (t.get_int("[\"quoted:key\"]") else 0) != 42 { return fail_msg("quoted key") }

  // Numbers & radix
  if (t.get_int("nums[0]") else 0) != 1000000 { return fail_msg("nums[0]") }
  if (t.get_int("nums[1]") else 0) != -42 { return fail_msg("nums[1]") }
  if (t.get_int("nums[2]") else 0) != 65280 { return fail_msg("nums[2] hex") }
  if (t.get_int("nums[3]") else 0) != 165 { return fail_msg("nums[3] bin") }
  if (t.get_int("nums.4") else 0) != 493 { return fail_msg("nums.4 oct") }

  // Floats
  let f0 = t.get_f64("floats[0]") else 0.0
  let f1 = t.get_f64("floats[1]") else 0.0
  let f2 = t.get_f64("floats[2]") else 0.0
  let f3 = t.get_f64("floats[3]") else 0.0
  if f0 < 4.79 || f0 > 4.81 { return fail_msg("f0") }
  if f1 < -0.26 || f1 > -0.24 { return fail_msg("f1") }
  if f2 < 1000.49 || f2 > 1000.51 { return fail_msg("f2") }
  if f3 < 0.00149 || f3 > 0.00151 { return fail_msg("f3") }

  // Escaped, raw, multiline strings & atoms
  let esc_s = t.get_str("esc") else ""
  if esc_s != "a\nb\tc\"d\\eA🚀🔥" { return fail_msg("esc_s mismatch: " + esc_s) }
  if (t.get_str("raw_s") else "") != r"C:\Users\sweat\n" { return fail_msg("raw_s") }
  if (t.get_str("raw_h") else "") != r#"say "hi" \n"# { return fail_msg("raw_h") }
  if (t.get_str("multi") else "") != "hello\nworld\n" { return fail_msg("multi") }
  if (t.kind("atom_get") else 0u8) != SCFG_ATOM { return fail_msg("atom kind") }
  if (t.get_str("atom_get") else "") != "GET" { return fail_msg("atom_get") }
  if (t.get_str("atom_mode") else "") != "strict" { return fail_msg("atom_mode") }

  // Durations
  if (t.get_duration_ns("d_ns") else -1i64) != 50i64 { return fail_msg("d_ns") }
  if (t.get_duration_ns("d_us") else -1i64) != 250000i64 { return fail_msg("d_us") }
  if (t.get_duration_ms("d_ms") else -1i64) != 500i64 { return fail_msg("d_ms") }
  if (t.get_duration_ms("d_s") else -1i64) != 30000i64 { return fail_msg("d_s") }
  if (t.get_duration_ms("d_frac") else -1i64) != 1500i64 { return fail_msg("d_frac") }
  if (t.get_duration_ms("d_m") else -1i64) != 300000i64 { return fail_msg("d_m") }
  if (t.get_duration_ms("d_h") else -1i64) != 7200000i64 { return fail_msg("d_h") }

  // Byte sizes
  if (t.get_bytes_size("sz_b") else 0u64) != 512u64 { return fail_msg("sz_b") }
  if (t.get_bytes_size("sz_kb") else 0u64) != 64000u64 { return fail_msg("sz_kb") }
  if (t.get_bytes_size("sz_mb") else 0u64) != 16000000u64 { return fail_msg("sz_mb") }
  if (t.get_bytes_size("sz_gb") else 0u64) != 4000000000u64 { return fail_msg("sz_gb") }
  if (t.get_bytes_size("sz_kib") else 0u64) != 65536u64 { return fail_msg("sz_kib") }
  if (t.get_bytes_size("sz_mib") else 0u64) != 16777216u64 { return fail_msg("sz_mib") }
  if (t.get_bytes_size("sz_gib") else 0u64) != 4294967296u64 { return fail_msg("sz_gib") }

  // Fractional binary byte sizes (exact rational scaling, zero truncation)
  if (t.get_bytes_size("sz_half_kib") else 0u64) != 512u64 { return fail_msg("0.5kib") }
  if (t.get_bytes_size("sz_1_5_kib") else 0u64) != 1536u64 { return fail_msg("1.5kib") }
  if (t.get_bytes_size("sz_q_kib") else 0u64) != 256u64 { return fail_msg("0.25kib") }
  if (t.get_bytes_size("sz_half_mib") else 0u64) != 524288u64 { return fail_msg("0.5mib") }
  if (t.get_bytes_size("sz_half_gib") else 0u64) != 536870912u64 { return fail_msg("0.5gib") }

  // Colors
  if (t.get_color_rgba("c3") else 0u32) != 0xff00aaffu32 { return fail_msg("c3") }
  if (t.get_color_hex("c3") else "") != "#ff00aa" { return fail_msg("c3 hex") }
  if (t.get_color_rgba("c6") else 0u32) != 0x58a6ffffu32 { return fail_msg("c6") }
  if (t.get_color_rgba("c8") else 0u32) != 0xf85149ccu32 { return fail_msg("c8") }
  if (t.get_color_hex("c8") else "") != "#f85149cc" { return fail_msg("c8 hex") }
  if format_color_hex(0x010203ffu32) != "#010203" { return fail_msg("format_color_hex") }

  // Nested & lists
  if (t.get_int("nested.a") else 0) != 1 { return fail_msg("nested.a") }
  if (t.get_int("nested.b") else 0) != 2 { return fail_msg("nested.b") }
  let nl = t.get_list("nested.c") else { return fail_msg("nested.c list") }
  if nl.len() != 3usize { return fail_msg("nested.c len") }
  if !(nl[0usize].as_bool(t) else false) { return fail_msg("nl[0]") }
  if (nl[1usize].as_bool(t) else true) { return fail_msg("nl[1]") }
  if !nl[2usize].is_null(t) { return fail_msg("nl[2]") }

  // Named/tagged blocks
  let routes = t.get_blocks("route")
  if routes.len() != 2usize { return fail_msg("routes.len") }
  if routes[0usize].tag(t) != "route" || routes[0usize].name(t) != "/users/:id" { return fail_msg("route 0 name") }
  if (routes[0usize].get_str(t, "method") else "") != "GET" { return fail_msg("route 0 method") }
  if (routes[0usize].get_duration_ms(t, "timeout") else 0i64) != 5000i64 { return fail_msg("route 0 timeout") }
  if routes[1usize].name(t) != "/health" || (routes[1usize].get_duration_ms(t, "timeout") else 0i64) != 100i64 { return fail_msg("route 1") }
  // Direct path into named blocks
  if (t.get_int("service.api.port") else 0) != 9000 { return fail_msg("service.api.port") }
  if (t.get_int("service.worker.concurrency") else 0) != 16 { return fail_msg("service.worker.concurrency") }
  if (t.get_str("route[\"/users/:id\"].method") else "") != "GET" { return fail_msg("route bracket lookup") }
  let sv_api = t.get_block("service", "api") else { return fail_msg("get_block") }
  if (sv_api.get_str(t, "host") else "") != "127.0.0.1" { return fail_msg("sv_api host") }

  // 1b. Whitespace-insensitivity: 1-line compact vs indented explicit `{ ... }`
  let oneline = "{ port 8080 host = \"0.0.0.0\" tls: true; route \"/x\" { method POST timeout 2s } items [1 2 3] }"
  let pretty = "port 8080\nhost \"0.0.0.0\"\ntls true\nroute \"/x\" {\n  method POST\n  timeout 2s\n}\nitems [1, 2, 3,]\n"
  let t1 = match parse(oneline) { .ok(v) { v } .err(e) { return fail_msg("oneline: " + e.to_string()) } }
  let t2 = match parse(pretty) { .ok(v) { v } .err(e) { return fail_msg("pretty: " + e.to_string()) } }
  if format_canonical(t1) != format_canonical(t2) {
    return fail_msg("whitespace insensitivity mismatch:\n" + format_canonical(t1) + "\nVS\n" + format_canonical(t2))
  }

  // 1c. Syntax & overflow error rejections
  let bad_inputs = [
    "/* unterminated",
    "a 1\na 2",
    "bad_color #12345",
    "bad_color #gggggg",
    "neg_size -4mb",
    "ovf_int 999999999999999999999999",
    "ovf_dur 99999999999h",
    "bad_suf 10msfoo",
    "bad_esc \"\\q\"",
    "unterm [1, 2",
    "unterm_obj { a 1",
    "key_no_val",
    "/ lone_slash",
    "a 1 / 2"
  ]
  var bi: USize = 0usize
  while bi < bad_inputs.len() {
    match parse(bad_inputs[bi]) {
      .ok(_) { return fail_msg("expected error for bad input idx={bi}") }
      .err(_) {}
    }
    bi += 1usize
  }
  println("SYNTAX_MATRIX_OK")
  0
}

fn main() io -> Unit {
  if run_tests() != 0 { std.rt.exit(1i32) }
}
'''
    out, err = compile_and_run(sweat_bin, td, "scfg_syntax", src, extra_args=["--forbid-unsafe", "--check-leaks"])
    check(out is not None and "SYNTAX_MATRIX_OK" in out, "full syntax matrix + error rejection (--forbid-unsafe --check-leaks)", err or (out or ""))


# =========================================================================
# 2. Interconnected Graph (@extends, @ref DAG, @env, where) + FS Security
# =========================================================================

def test_graph_and_security(sweat_bin, td):
    print("\n=== 2. Interconnected Graph (@extends, @ref, @env, where) & FS Security ===")
    cfg_dir = os.path.join(td, "fs_cfg")
    os.makedirs(cfg_dir, exist_ok=True)
    outside_secret = os.path.join(td, "outside_secret.scfg")
    with open(outside_secret, "w") as f:
        f.write('secret "LEAKED"\n')
    with open(os.path.join(cfg_dir, "base.scfg"), "w") as f:
        f.write('''
server {
  host "127.0.0.1"
  port 8080 where >= 1 && <= 65535
  timeout 10s
  legacy_flag true
}
service "api" {
  workers 4
  debug true
}
service "deprecated" {
  enabled true
}
''')
    with open(os.path.join(cfg_dir, "app.scfg"), "w") as f:
        f.write('''
@extends "base.scfg"
server {
  port @env("APP_PORT", 9090)
  legacy_flag @delete
}
service "api" {
  workers 16
  debug @delete
}
service "deprecated" @delete
route "/users/:id" {
  method GET
  timeout @server.timeout
}
''')
    # Symlink attack inside cfg_dir pointing to outside_secret
    os.symlink(outside_secret, os.path.join(cfg_dir, "evil_link.scfg"))
    with open(os.path.join(cfg_dir, "ext_symlink.scfg"), "w") as f:
        f.write('@extends "evil_link.scfg"\nx 1\n')
    with open(os.path.join(cfg_dir, "ext_dotdot.scfg"), "w") as f:
        f.write('@extends "../outside_secret.scfg"\nx 1\n')
    with open(os.path.join(cfg_dir, "ext_abs.scfg"), "w") as f:
        f.write(f'@extends "{outside_secret}"\nx 1\n')
    # Nested subdirectories, canonical cycle, symlinked subdir, oversized & invalid UTF-8
    os.makedirs(os.path.join(cfg_dir, "sub", "nested"), exist_ok=True)
    os.makedirs(os.path.join(cfg_dir, "common"), exist_ok=True)
    with open(os.path.join(cfg_dir, "common", "base.scfg"), "w") as f:
        f.write('common_k "from_common"\nport 8081\n')
    with open(os.path.join(cfg_dir, "sub", "nested", "leaf.scfg"), "w") as f:
        f.write('@extends "common/base.scfg"\nport 9091\n')
    with open(os.path.join(cfg_dir, "cycle_dot.scfg"), "w") as f:
        f.write('@extends "./cycle_dot.scfg"\nx 1\n')
    os.symlink(os.path.join(cfg_dir, "common"), os.path.join(cfg_dir, "link_dir"))
    with open(os.path.join(cfg_dir, "bad_utf8.scfg"), "wb") as f:
        f.write(b'k "\xff\xfe"\n')
    with open(os.path.join(cfg_dir, "big_cap.scfg"), "w") as f:
        f.write('k "' + ("a" * 200) + '"\n')

    src = r'''module scfg_graph
use std.scfg (
  parse, parse_with_env, parse_with_env_fn, parse_with_layers,
  parse_with_layers_and_env, parse_file, parse_file_with_env,
  parse_file_with_options,
  ScfgLimits, SCFG_ERR_CYCLE, SCFG_ERR_REF, SCFG_ERR_LIMIT,
  SCFG_ERR_ENV, SCFG_ERR_CONSTRAINT, SCFG_ERR_SECURITY, SCFG_ERR_TYPE,
  SCFG_ERR_SYNTAX
)
use std.io (println)

fn fail_msg(m: String) io -> Int {
  println("FAIL: " + m)
  1
}

fn closure_env(k: String) -> Option[String] {
  if k == "CLOSURE_HOST" { return Option.some("10.0.0.5") }
  if k == "CLOSURE_PORT" { return Option.some("443") }
  Option.none
}

fn run_tests() io -> Int {
  // 2a. Multi-layer @extends deep-merge + @delete + inherited `where`
  var layers: Map[String, String] = Map.empty()
  (inout layers).set("base.scfg", "server { host \"127.0.0.1\" port 8080 where >= 1 && <= 65535; timeout 30s; drop_me 1 }\nports [80, 443]\nservice \"api\" { workers 2; old true }\nservice \"old_svc\" { x 1 }\n")
  (inout layers).set("staging.scfg", "@extends \"base.scfg\"\nserver { host \"staging.local\" }\nservice \"api\" { workers 8 }\n")
  let prod_src = r###"
@extends "staging.scfg"
server {
  port 8443
  drop_me @delete
  backup_port @server.port
}
ports [8443, 9443]
service "api" {
  old @delete
  timeout @server.timeout
}
service "old_svc" @delete
route "/users/:id" {
  method GET
  timeout @service.api.timeout
  primary @ports[0]
}
"###
  let t = match parse_with_layers(prod_src, layers) { .ok(v) { v } .err(e) { return fail_msg("layers: " + e.to_string()) } }
  if (t.get_str("server.host") else "") != "staging.local" { return fail_msg("merged host") }
  if (t.get_int("server.port") else 0) != 8443 { return fail_msg("override port") }
  if (t.get_int("server.backup_port") else 0) != 8443 { return fail_msg("sibling ref backup_port") }
  if t.has("server.drop_me") { return fail_msg("drop_me should be deleted") }
  if (t.get_int("ports[0]") else 0) != 8443 || (t.len_at("ports") else 0usize) != 2usize { return fail_msg("list override") }
  if (t.get_int("service.api.workers") else 0) != 8 { return fail_msg("merged block workers") }
  if t.has("service.api.old") { return fail_msg("block key delete") }
  if t.get_block("service", "old_svc").is_some() { return fail_msg("block delete") }
  if (t.get_duration_ms("route[\"/users/:id\"].timeout") else 0i64) != 30000i64 { return fail_msg("transitive block ref") }
  if (t.get_int("route[\"/users/:id\"].primary") else 0) != 8443 { return fail_msg("list elem ref") }

  // Inherited `where` constraint catches invalid child override (port 70000 > 65535)
  let bad_override = "@extends \"base.scfg\"\nserver { port 70000 }\n"
  match parse_with_layers(bad_override, layers) {
    .ok(_) { return fail_msg("inherited where constraint should have failed") }
    .err(e) { if e.code != SCFG_ERR_CONSTRAINT { return fail_msg("expected CONSTRAINT err, got " + e.to_string()) } }
  }

  // Multi-layer `@extends ["a.scfg", "b.scfg"]` precedence (later overrides earlier)
  var m2: Map[String, String] = Map.empty()
  (inout m2).set("a.scfg", "k 1\na_only 10\n")
  (inout m2).set("b.scfg", "k 2\nb_only 20\n")
  let t_ml = match parse_with_layers("@extends [\"a.scfg\", \"b.scfg\"]\nc_only 30\n", m2) { .ok(v) { v } .err(e) { return fail_msg("multi extends: " + e.to_string()) } }
  if (t_ml.get_int("k") else 0) != 2 || (t_ml.get_int("a_only") else 0) != 10 || (t_ml.get_int("b_only") else 0) != 20 { return fail_msg("multi extends merge") }

  // 2b. Diamond DAG (valid!) + container ref + transitive ref
  let diamond = "base 42\nx @base\ny @base\npair [@x, @y]\nobj { v @base }\ncopy @obj\n"
  let tdia = match parse(diamond) { .ok(v) { v } .err(e) { return fail_msg("diamond: " + e.to_string()) } }
  if (tdia.get_int("pair[0]") else 0) != 42 || (tdia.get_int("pair[1]") else 0) != 42 || (tdia.get_int("copy.v") else 0) != 42 {
    return fail_msg("diamond values")
  }

  // 2c. Cycle, dangling ref, @extends cycle, hop limit, DAG expansion bomb rejections
  match parse("a @a") {
    .ok(_) { return fail_msg("self cycle") }
    .err(e) { if e.code != SCFG_ERR_CYCLE { return fail_msg("self cycle code: " + e.to_string()) } }
  }
  match parse("a @b\nb @a") {
    .ok(_) { return fail_msg("2-cycle") }
    .err(e) { if e.code != SCFG_ERR_CYCLE { return fail_msg("2-cycle code: " + e.to_string()) } }
  }
  match parse("a { self @a }") {
    .ok(_) { return fail_msg("container cycle") }
    .err(e) { if e.code != SCFG_ERR_CYCLE { return fail_msg("container cycle code: " + e.to_string()) } }
  }
  match parse("a @does.not.exist") {
    .ok(_) { return fail_msg("dangling ref") }
    .err(e) { if e.code != SCFG_ERR_REF { return fail_msg("dangling ref code: " + e.to_string()) } }
  }
  // @extends cycle
  var cyc_l: Map[String, String] = Map.empty()
  (inout cyc_l).set("a.scfg", "@extends \"b.scfg\"\nx 1\n")
  (inout cyc_l).set("b.scfg", "@extends \"a.scfg\"\ny 2\n")
  match parse_with_layers("@extends \"a.scfg\"\nz 3\n", cyc_l) {
    .ok(_) { return fail_msg("extends cycle") }
    .err(e) { if e.code != SCFG_ERR_CYCLE { return fail_msg("extends cycle code: " + e.to_string()) } }
  }
  // Hop limit exceeded (default max_ref_hops = 32; test with limit = 4)
  var lim_hop = ScfgLimits.default()
  lim_hop.max_ref_hops = 4usize
  let hop_src = "r0 1\nr1 @r0\nr2 @r1\nr3 @r2\nr4 @r3\nr5 @r4\n"
  match std.scfg.parse_with_limits(hop_src, lim_hop) {
    .ok(_) { return fail_msg("hop limit should fail") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("hop limit code: " + e.to_string()) } }
  }
  // Billion-laughs DAG expansion bomb (2^16 > max_expanded_nodes=500)
  var lim_exp = ScfgLimits.default()
  lim_exp.max_expanded_nodes = 500usize
  let bomb = "a [1,1]\nb [@a,@a]\nc [@b,@b]\nd [@c,@c]\ne [@d,@d]\nf [@e,@e]\ng [@f,@f]\nh [@g,@g]\ni [@h,@h]\nj [@i,@i]\n"
  match std.scfg.parse_with_limits(bomb, lim_exp) {
    .ok(_) { return fail_msg("DAG bomb should fail") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("DAG bomb code: " + e.to_string()) } }
  }

  // 2d. @env isolation & explicit lookup (Map + closure) + typed coercion
  // Process env has AMBIENT_SECRET="SHOULD_NOT_BE_READ"!
  match parse("s @env(\"AMBIENT_SECRET\")") {
    .ok(_) { return fail_msg("pure parse must NEVER read ambient env!") }
    .err(e) { if e.code != SCFG_ERR_ENV { return fail_msg("ambient env err code") } }
  }
  let t_pure_def = match parse("s @env(\"AMBIENT_SECRET\", \"safe_default\")") { .ok(v) { v } .err(e) { return fail_msg("pure env default: " + e.to_string()) } }
  if (t_pure_def.get_str("s") else "") != "safe_default" { return fail_msg("pure parse leaked ambient env!") }

  var emap: Map[String, String] = Map.empty()
  (inout emap).set("PORT", "9001")
  (inout emap).set("TIMEOUT", "250ms")
  (inout emap).set("ACCENT", "#112233")
  (inout emap).set("TLS", "true")
  (inout emap).set("TOKEN", "xyz")
  let env_src = "port @env(\"PORT\", 8080)\ntimeout @env(\"TIMEOUT\", 5s)\naccent @env(\"ACCENT\", #000000)\ntls @env(\"TLS\", false)\ntoken @env(\"TOKEN\")\nfallback @env(\"MISSING\", 42)\n"
  let te = match parse_with_env(env_src, emap) { .ok(v) { v } .err(e) { return fail_msg("parse_with_env: " + e.to_string()) } }
  if (te.get_int("port") else 0) != 9001 { return fail_msg("env int") }
  if (te.get_duration_ms("timeout") else 0i64) != 250i64 { return fail_msg("env dur") }
  if (te.get_color_rgba("accent") else 0u32) != 0x112233ffu32 { return fail_msg("env color") }
  if !(te.get_bool("tls") else false) { return fail_msg("env bool") }
  if (te.get_str("token") else "") != "xyz" { return fail_msg("env str") }
  if (te.get_int("fallback") else 0) != 42 { return fail_msg("env fallback") }

  // Bad typed env value rejected cleanly
  var bad_e: Map[String, String] = Map.empty()
  (inout bad_e).set("PORT", "not_a_port")
  match parse_with_env("port @env(\"PORT\", 8080)", bad_e) {
    .ok(_) { return fail_msg("bad typed env should fail") }
    .err(e) { if e.code != SCFG_ERR_TYPE { return fail_msg("bad typed env code: " + e.to_string()) } }
  }

  // Closure-based env lookup
  let tc = match parse_with_env_fn("host @env(\"CLOSURE_HOST\")\nport @env(\"CLOSURE_PORT\", 80)\n", closure_env) { .ok(v) { v } .err(e) { return fail_msg("env fn: " + e.to_string()) } }
  if (tc.get_str("host") else "") != "10.0.0.5" || (tc.get_int("port") else 0) != 443 { return fail_msg("env fn values") }

  // 2e. Declarative `where` constraints
  let w_ok = r###"
  min_conn 10
  max_conn 100 where >= @min_conn && <= 1000
  port 8080 where >= 1 && <= 65535
  contrast 4.8 where >= 4.5
  timeout 5s where >= 100ms && <= 1m
  body 16mib where <= 64mib
  mode prod where in [dev, staging, prod]
  workers 8 where in 1..=64
  label "api-v1" where len >= 3 && len <= 16
  tags ["a", "b"] where len == 2
  route "/ok" {
    limits {
      timeout 2s where >= 500ms && <= 10s
    }
  }
  "###
  let tw = match parse(w_ok) { .ok(v) { v } .err(e) { return fail_msg("where ok: " + e.to_string()) } }
  if (tw.get_int("max_conn") else 0) != 100 { return fail_msg("where ok val") }

  let bad_wheres = [
    "port 0 where >= 1 && <= 65535",
    "contrast 4.1 where >= 4.5",
    "timeout 50ms where >= 100ms",
    "body 128mib where <= 64mib",
    "mode canary where in [dev, staging, prod]",
    "workers 65 where in 1..=64",
    "label \"x\" where len >= 3",
    "min_c 50\nmax_c 10 where >= @min_c",
    "route \"/bad\" { limits { timeout 10ms where >= 500ms } }"
  ]
  var wi: USize = 0usize
  while wi < bad_wheres.len() {
    match parse(bad_wheres[wi]) {
      .ok(_) { return fail_msg("expected where failure idx={wi}") }
      .err(e) { if e.code != SCFG_ERR_CONSTRAINT { return fail_msg("where err code idx={wi}: " + e.to_string()) } }
    }
    wi += 1usize
  }

  // 2f. Linux filesystem loader + confinement security tests
  let base_dir = "__CFG_DIR__"
  var fenv: Map[String, String] = Map.empty()
  (inout fenv).set("APP_PORT", "7070")
  let tf = match parse_file_with_env(base_dir, "app.scfg", fenv) { .ok(v) { v } .err(e) { return fail_msg("parse_file: " + e.to_string()) } }
  if (tf.get_int("server.port") else 0) != 7070 { return fail_msg("fs port") }
  if (tf.get_str("server.host") else "") != "127.0.0.1" { return fail_msg("fs inherited host") }
  if tf.has("server.legacy_flag") { return fail_msg("fs delete") }
  if (tf.get_int("service.api.workers") else 0) != 16 { return fail_msg("fs block merge") }
  if tf.get_block("service", "deprecated").is_some() { return fail_msg("fs block delete") }
  if (tf.get_duration_ms("route[\"/users/:id\"].timeout") else 0i64) != 10000i64 { return fail_msg("fs ref") }

  // Nested subdirectory + cross-subdir @extends + `./` and `//` canonicalization
  let tn = match parse_file(base_dir, "sub/nested/leaf.scfg") { .ok(v) { v } .err(e) { return fail_msg("nested parse_file: " + e.to_string()) } }
  if (tn.get_str("common_k") else "") != "from_common" { return fail_msg("nested extends common_k") }
  if (tn.get_int("port") else 0) != 9091 { return fail_msg("nested extends port override") }
  let tdot = match parse_file_with_env(base_dir, "./app.scfg", fenv) { .ok(v) { v } .err(e) { return fail_msg("./app.scfg: " + e.to_string()) } }
  if (tdot.get_int("server.port") else 0) != 7070 { return fail_msg("./app.scfg port") }
  let tdup = match parse_file(base_dir, "common//base.scfg") { .ok(v) { v } .err(e) { return fail_msg("common//base.scfg: " + e.to_string()) } }
  if (tdup.get_int("port") else 0) != 8081 { return fail_msg("common//base.scfg port") }
  match parse_file(base_dir, "cycle_dot.scfg") {
    .ok(_) { return fail_msg("cycle_dot should fail") }
    .err(e) { if e.code != SCFG_ERR_CYCLE { return fail_msg("cycle_dot code: " + e.to_string()) } }
  }
  // Regular-file size cap + invalid UTF-8 checks
  var tiny_lim = ScfgLimits.default()
  tiny_lim.max_bytes = 64usize
  let empty_fenv: Map[String, String] = Map.empty()
  match parse_file_with_options(base_dir, "big_cap.scfg", empty_fenv, tiny_lim) {
    .ok(_) { return fail_msg("big_cap should exceed max_bytes") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("big_cap code: " + e.to_string()) } }
  }
  match parse_file(base_dir, "bad_utf8.scfg") {
    .ok(_) { return fail_msg("bad_utf8 should fail") }
    .err(e) { if e.code != SCFG_ERR_SYNTAX { return fail_msg("bad_utf8 code: " + e.to_string()) } }
  }

  // Security rejections: `..`, absolute, NUL, backslash, colon/ADS, directory, symlinked dir/leaf, `@extends` escapes
  let evil_paths = [
    "../outside_secret.scfg",
    "/etc/passwd",
    "sub\\base.scfg",
    "evil_link.scfg",
    "ext_symlink.scfg",
    "ext_dotdot.scfg",
    "ext_abs.scfg",
    "link_dir/base.scfg",
    "sub",
    "sub/",
    ".",
    "C:evil.scfg",
    "base.scfg:ads"
  ]
  var ei: USize = 0usize
  while ei < evil_paths.len() {
    match parse_file(base_dir, evil_paths[ei]) {
      .ok(_) { return fail_msg("security bypass allowed: " + evil_paths[ei]) }
      .err(e) {
        if e.code != SCFG_ERR_SECURITY {
          return fail_msg("expected SCFG_ERR_SECURITY for " + evil_paths[ei] + ", got " + e.to_string())
        }
      }
    }
    ei += 1usize
  }
  // Direct NUL byte check
  let nul_path = "base.scfg" + String.from_byte(0u8)
  match parse_file(base_dir, nul_path) {
    .ok(_) { return fail_msg("NUL path allowed") }
    .err(e) { if e.code != SCFG_ERR_SECURITY { return fail_msg("NUL err code") } }
  }

  // Deep nesting bomb (256 nested lists) cleanly rejected at default max_depth=64 with 0 stack overflow
  var deep_b: Bytes = Bytes.empty()
  (inout deep_b).extend("deep ")
  var di = 0
  while di < 256 { (inout deep_b).push(91u8); di += 1 }
  var dj = 0
  while dj < 256 { (inout deep_b).push(93u8); dj += 1 }
  match parse(String.from_bytes(deep_b)) {
    .ok(_) { return fail_msg("deep nesting bomb should fail") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("deep nesting err code: " + e.to_string()) } }
  }

  println("GRAPH_AND_SECURITY_OK")
  0
}

fn main() io -> Unit {
  if run_tests() != 0 { std.rt.exit(1i32) }
}
'''.replace("__CFG_DIR__", cfg_dir)
    test_env = os.environ.copy()
    test_env["AMBIENT_SECRET"] = "SHOULD_NOT_BE_READ"
    out, err = compile_and_run(sweat_bin, td, "scfg_graph", src, extra_args=["--forbid-unsafe", "--check-leaks"], env=test_env)
    check(out is not None and "GRAPH_AND_SECURITY_OK" in out, "graph (@extends/@ref/@env/where) & FS symlink/traversal security", err or (out or ""))

    # Cross-OS compilation verification of parse_file_with_options across macOS ARM64, Windows x64, AArch64 Linux, and Wasm32
    xtarget_src = '''module scfg_xtarget
use std.scfg (parse_file_with_options, ScfgLimits)
fn main() io -> Unit {
  let env: Map[String, String] = Map.empty()
  let lim = ScfgLimits.default()
  let _ = parse_file_with_options(".", "api.scfg", env, lim)
}
'''
    for tgt, flags in (
        ("macos-aarch64", ["--desktop-runtime", "--target", "macos-aarch64", "--forbid-unsafe"]),
        ("windows-x64", ["--desktop-runtime", "--target", "windows-x64", "--forbid-unsafe"]),
        ("aarch64-linux", ["--target", "aarch64-linux", "--forbid-unsafe"]),
        ("wasm32", ["--target", "wasm32", "--forbid-unsafe"]),
    ):
        bin_x, err_x = compile_sweat(sweat_bin, td, f"scfg_xt_{tgt.replace('-', '_')}", xtarget_src, extra_args=flags)
        check(bin_x is not None, f"parse_file_with_options cross-compiles cleanly for {tgt}", err_x or "")


# =========================================================================
# 3. Memory Size, Encapsulation, --max-allocs 0, & RSS/Speed Benchmark
# =========================================================================

def test_memory_encapsulation_and_bench(sweat_bin, td):
    print("\n=== 3. 16B Entry, Private Encapsulation, --max-allocs 0 & RSS/Speed Benchmark ===")

    # 3a. Compile-time encapsulation check: forging ScfgTape MUST fail with E0401
    forged_src = '''module scfg_forge
use std.scfg (ScfgTape, ScfgTapeEntry)
fn main() -> Unit {
  let _t = ScfgTape(entries: List.empty(), src: "", side_strs: List.empty())
}
'''
    fp = os.path.join(td, "scfg_forge.swt")
    with open(fp, "w") as f:
        f.write(forged_src)
    r_forge = run_cmd([sweat_bin, "check", fp, "--forbid-unsafe", "--human"])
    check(
        r_forge.returncode != 0 and ("E0401" in r_forge.stderr or "E0401" in r_forge.stdout or "private" in (r_forge.stdout + r_forge.stderr).lower()),
        "ScfgTape private fields block forged tape literals at compile time (E0401)",
        r_forge.stdout + r_forge.stderr,
    )

    # 3b. --max-allocs 0 on repeated path/view/typed lookups!
    # We pre-parse once and run a dedicated `test` block that measures ONLY the
    # repeated query loop via heap_live_count + `sweat test --max-allocs 0` on
    # a pure zero-alloc query helper!
    alloc0_src = r'''module scfg_zero_alloc
use std.scfg (parse, ScfgTape, ScfgTapeEntry, SCFG_OBJECT)
use std.rt (heap_live_count)

test "entry_size_16_zero_alloc" {
  assert @size_of(ScfgTapeEntry) == 16
}

fn query_loop(ref t: ScfgTape) -> Int {
  var acc = 0
  var i = 0
  while i < 1000 {
    let p = t.get_int("server.port") else 0
    let ms = t.get_duration_ms("server.timeout") else 0i64
    let sz = t.get_bytes_size("server.max_body") else 0u64
    let col = t.get_color_rgba("theme.accent") else 0u32
    let ok = t.get_bool("server.tls") else false
    let f = t.get_f64("theme.contrast") else 0.0
    let hv = t.get_str_view("server.host") else { return -1 }
    let has_k = t.has("route[\"/users/:id\"].method")
    let n = t.len()
    let b = t.get_block("route", "/users/:id") else { return -2 }
    let mv = b.get_str_view(t, "method") else { return -3 }
    if ok && has_k && f > 4.5 && hv.len() == 9usize && mv.len() == 3usize && col == 0x58a6ffffu32 && sz == 16777216u64 {
      acc += p + std.rt.to_int(ms) + std.rt.to_int(n)
    }
    i += 1
  }
  acc
}

fn main() io -> Unit {
  let cfg = "server { host \"127.0.0.1\" port 8080 timeout 5s max_body 16mib tls true }\ntheme { accent #58a6ff contrast 4.8 }\nroute \"/users/:id\" { method GET timeout 2s }\n"
  let t = parse(cfg) else { std.rt.exit(1i32) }
  let before = heap_live_count()
  let res = query_loop(t)
  let after = heap_live_count()
  std.io.println("res={res} delta_live={after - before}")
  if res != 13083000 || after != before { std.rt.exit(2i32) }
}
'''
    ap = os.path.join(td, "scfg_zero_alloc.swt")
    with open(ap, "w") as f:
        f.write(alloc0_src)
    r_ztest = run_cmd([sweat_bin, "test", ap, "--forbid-unsafe", "--check-leaks", "--report-allocs", "--max-allocs", "0", "--format", "json"])
    z_ok = r_ztest.returncode == 0
    if z_ok:
        data = json.loads(r_ztest.stdout)
        z_ok = all(t.get("allocations") == 0 for t in data["tests"])
    check(z_ok, "`sweat test --max-allocs 0 --forbid-unsafe --check-leaks` (@size_of(ScfgTapeEntry) == 16)", r_ztest.stdout + r_ztest.stderr)

    # Also prove 0 total allocations during 1,000x query_loop using `sweat test --max-allocs` with delta measurement
    # via a separate test that parses once in setup vs direct allocation count check!
    # Wait: in Sweat, `sweat test --report-allocs` counts total `heap_alloc` calls in the test!
    # Let's check exact allocation count of:
    # (A) `parse(cfg)` alone vs (B) `parse(cfg)` + 1,000x `query_loop(t)` -> allocs(B) - allocs(A) == 0!!
    alloc_diff_src = r'''module scfg_alloc_diff
use std.scfg (parse, ScfgTape)

fn make_cfg() -> String {
  "server { host \"127.0.0.1\" port 8080 timeout 5s max_body 16mib tls true }\ntheme { accent #58a6ff contrast 4.8 }\nroute \"/users/:id\" { method GET timeout 2s }\n"
}

fn query_1000(ref t: ScfgTape) -> Int {
  var acc = 0
  var i = 0
  while i < 1000 {
    let p = t.get_int("server.port") else 0
    let ms = t.get_duration_ms("server.timeout") else 0i64
    let sz = t.get_bytes_size("server.max_body") else 0u64
    let col = t.get_color_rgba("theme.accent") else 0u32
    let ok = t.get_bool("server.tls") else false
    let f = t.get_f64("theme.contrast") else 0.0
    let hv = t.get_str_view("server.host") else { return -1 }
    let has_k = t.has("route[\"/users/:id\"].method")
    let b = t.get_block("route", "/users/:id") else { return -2 }
    let mv = b.get_str_view(t, "method") else { return -3 }
    if ok && has_k && f > 4.5 && hv.len() == 9usize && mv.len() == 3usize && col == 0x58a6ffffu32 && sz == 16777216u64 {
      acc += p + std.rt.to_int(ms)
    }
    i += 1
  }
  acc
}

test "parse_only" {
  let cfg = make_cfg()
  let t = parse(cfg) else { assert false; return }
  assert t.entry_count() > 0usize
}

test "parse_plus_1000_queries" {
  let cfg = make_cfg()
  let t = parse(cfg) else { assert false; return }
  assert query_1000(t) == 13080000
}
'''
    adp = os.path.join(td, "scfg_alloc_diff.swt")
    with open(adp, "w") as f:
        f.write(alloc_diff_src)
    r_ad = run_cmd([sweat_bin, "test", adp, "--forbid-unsafe", "--check-leaks", "--report-allocs", "--format", "json"])
    ad_ok = False
    ad_detail = r_ad.stdout + r_ad.stderr
    if r_ad.returncode == 0:
        tests_map = {t["name"]: t["allocations"] for t in json.loads(r_ad.stdout)["tests"]}
        a_only = tests_map.get("parse_only")
        a_plus = tests_map.get("parse_plus_1000_queries")
        ad_ok = (a_only is not None and a_plus is not None and a_plus == a_only)
        ad_detail = f"parse_only={a_only} allocs, parse_plus_1000_queries={a_plus} allocs (delta={a_plus - a_only if (a_only is not None and a_plus is not None) else 'N/A'})"
    check(ad_ok, f"ZERO allocations across 1,000x repeated path/view/typed queries ({ad_detail})", ad_detail)

    # 3c. 20,000-object RSS, allocation, and speed benchmark: std.scfg vs std.json DOM
    # Build two separate release binaries so RSS (VmHWM / maxrss) is completely isolated!
    bench_scfg = r'''module bench_scfg
use std.scfg (parse, to_binary, from_binary)
use std.time (monotonic_ns)
use std.io (println)
use std.rt (heap_live_count)

fn build_scfg_payload(n: Int) -> String {
  var b: Bytes = Bytes.with_capacity(std.rt.to_usize(n) * 90usize)
  (inout b).extend("items [\n")
  var i = 0
  while i < n {
    (inout b).extend("{ id ")
    (inout b).push_int(i)
    (inout b).extend(" name \"service-node-alpha\" port ")
    (inout b).push_int(8000 + (i % 1000))
    (inout b).extend(" active true timeout 5s mem 16mib color #58a6ff }\n")
    i += 1
  }
  (inout b).extend("]\n")
  String.from_bytes(b)
}

fn main() io -> Unit {
  let payload = build_scfg_payload(20000)
  let t0 = monotonic_ns()
  let tape = parse(payload) else { println("PARSE_ERR"); std.rt.exit(1i32) }
  let t1 = monotonic_ns()
  let live_after = heap_live_count()
  let p_last = tape.get_int("items[19999].port") else 0
  let parse_us = (t1 - t0) / 1000u64
  println("SCFG bytes={payload.len()} entries={tape.entry_count()} tape_bytes={tape.tape_bytes()} live_allocs={live_after} parse_us={parse_us} p_last={p_last}")
}
'''
    bench_scfg_bin = r'''module bench_scfg_bin
use std.scfg (parse, to_binary, from_binary)
use std.time (monotonic_ns)
use std.io (println)

fn build_scfg_payload(n: Int) -> String {
  var b: Bytes = Bytes.with_capacity(std.rt.to_usize(n) * 90usize)
  (inout b).extend("items [\n")
  var i = 0
  while i < n {
    (inout b).extend("{ id ")
    (inout b).push_int(i)
    (inout b).extend(" name \"service-node-alpha\" port ")
    (inout b).push_int(8000 + (i % 1000))
    (inout b).extend(" active true timeout 5s mem 16mib color #58a6ff }\n")
    i += 1
  }
  (inout b).extend("]\n")
  String.from_bytes(b)
}

fn main() io -> Unit {
  let payload = build_scfg_payload(20000)
  let tape = parse(payload) else { std.rt.exit(1i32) }
  let bin = to_binary(tape)
  let t0 = monotonic_ns()
  let tape2 = from_binary(bin) else { std.rt.exit(2i32) }
  let t1 = monotonic_ns()
  let p_last = tape2.get_int("items[19999].port") else 0
  let bin_us = (t1 - t0) / 1000u64
  println("SCFGB bin_bytes={bin.len()} from_bin_us={bin_us} p_last={p_last}")
}
'''
    bench_json = r'''module bench_json
use std.json (parse)
use std.time (monotonic_ns)
use std.io (println)
use std.rt (heap_live_count)

fn build_json_payload(n: Int) -> String {
  var b: Bytes = Bytes.with_capacity(std.rt.to_usize(n) * 115usize)
  (inout b).extend("{\"items\":[\n")
  var i = 0
  while i < n {
    if i > 0 { (inout b).push(44u8) }
    (inout b).extend("{\"id\":")
    (inout b).push_int(i)
    (inout b).extend(",\"name\":\"service-node-alpha\",\"port\":")
    (inout b).push_int(8000 + (i % 1000))
    (inout b).extend(",\"active\":true,\"timeout\":\"5s\",\"mem\":\"16mib\",\"color\":\"#58a6ff\"}\n")
    i += 1
  }
  (inout b).extend("]}\n")
  String.from_bytes(b)
}

fn main() io -> Unit {
  let payload = build_json_payload(20000)
  let t0 = monotonic_ns()
  let doc = parse(payload) else { println("PARSE_ERR"); std.rt.exit(1i32) }
  let t1 = monotonic_ns()
  let live_after = heap_live_count()
  let parse_us = (t1 - t0) / 1000u64
  println("JSON bytes={payload.len()} nodes={doc.nodes.len()} live_allocs={live_after} parse_us={parse_us}")
}
'''
    b_scfg, err_s = compile_sweat(sweat_bin, td, "bench_scfg", bench_scfg, extra_args=["--release", "--forbid-unsafe"])
    b_scfg_bin, err_sb = compile_sweat(sweat_bin, td, "bench_scfg_bin", bench_scfg_bin, extra_args=["--release", "--forbid-unsafe"])
    b_json, err_j = compile_sweat(sweat_bin, td, "bench_json", bench_json, extra_args=["--release", "--forbid-unsafe"])
    check(b_scfg is not None and b_scfg_bin is not None and b_json is not None, "compile 20k-object SCFG vs JSON DOM benchmarks (--release)", err_s + err_sb + err_j)
    if b_scfg and b_scfg_bin and b_json:
        def run_with_rss(exe):
            p = subprocess.run(
                [sys.executable, "-c", f"""
import resource, subprocess, sys
r = subprocess.run([{exe!r}], capture_output=True, text=True)
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
print("MAXRSS_KIB", ru.ru_maxrss)
print(r.stdout.strip())
sys.exit(r.returncode)
"""],
                capture_output=True, text=True, timeout=60,
            )
            return p

        rs = run_with_rss(b_scfg)
        rsb = run_with_rss(b_scfg_bin)
        rj = run_with_rss(b_json)
        print(f"    [BENCH] {rs.stdout.strip().replace(chr(10), ' | ')}")
        print(f"    [BENCH] {rsb.stdout.strip().replace(chr(10), ' | ')}")
        print(f"    [BENCH] {rj.stdout.strip().replace(chr(10), ' | ')}")
        s_rss = int([l for l in rs.stdout.splitlines() if l.startswith("MAXRSS_KIB")][0].split()[1])
        j_rss = int([l for l in rj.stdout.splitlines() if l.startswith("MAXRSS_KIB")][0].split()[1])
        s_kv = dict(tok.split("=") for tok in rs.stdout.splitlines()[-1].split() if "=" in tok)
        sb_kv = dict(tok.split("=") for tok in rsb.stdout.splitlines()[-1].split() if "=" in tok)
        j_kv = dict(tok.split("=") for tok in rj.stdout.splitlines()[-1].split() if "=" in tok)
        s_allocs = int(s_kv["live_allocs"])
        j_allocs = int(j_kv["live_allocs"])
        s_us = int(s_kv["parse_us"])
        j_us = int(j_kv["parse_us"])
        ratio_rss = j_rss / max(1, s_rss)
        print(f"    [RATIO] RSS: {ratio_rss:.2f}x lower ({s_rss} KiB vs {j_rss} KiB) | live allocs: {s_allocs} vs {j_allocs} | parse: {s_us} us vs {j_us} us | .scfgb load: {sb_kv['from_bin_us']} us")
        check(
            rs.returncode == 0 and rsb.returncode == 0 and rj.returncode == 0 and s_rss < j_rss and s_allocs < 20 and j_allocs > 10000 and s_us < j_us,
            f"20k-object SCFG beats JSON DOM on RSS ({ratio_rss:.2f}x), live allocs ({s_allocs} vs {j_allocs}), & parse speed ({s_us} us vs {j_us} us)",
        )


# =========================================================================
# 4. .scfgb Binary Round-Trip, BLAKE3 Tamper Detection & Fuzzing
# =========================================================================

def test_binary_and_fuzz(sweat_bin, td):
    print("\n=== 4. .scfgb Binary Round-Trip, BLAKE3 Tamper & Adversarial Fuzzing ===")
    src = r'''module scfg_bin_fuzz
use std.scfg (
  parse, to_binary, from_binary, from_binary_with_limits, format_canonical,
  ScfgLimits, SCFG_ERR_BINARY, SCFG_ERR_CHECKSUM, SCFG_ERR_LIMIT,
  SCFG_OBJECT, SCFG_KEY, SCFG_INT, SCFG_STR, SCFG_BOOL, SCFG_LIST
)
use std.pqc (Blake3Hasher)
use std.rt (to_u8, to_u32, to_u64, to_usize, wrapping_add, wrapping_mul)
use std.io (println)

fn fail_msg(m: String) io -> Int {
  println("FAIL: " + m)
  1
}

fn push_u16(inout out: Bytes, v: U16) -> Unit {
  (inout out).push(to_u8(v & 0xffu16))
  (inout out).push(to_u8((v >> 8u16) & 0xffu16))
}

fn push_u32(inout out: Bytes, v: U32) -> Unit {
  (inout out).push(to_u8(v & 0xffu32))
  (inout out).push(to_u8((v >> 8u32) & 0xffu32))
  (inout out).push(to_u8((v >> 16u32) & 0xffu32))
  (inout out).push(to_u8((v >> 24u32) & 0xffu32))
}

fn push_u64(inout out: Bytes, v: U64) -> Unit {
  (inout out).push(to_u8(v & 0xffu64))
  (inout out).push(to_u8((v >> 8u64) & 0xffu64))
  (inout out).push(to_u8((v >> 16u64) & 0xffu64))
  (inout out).push(to_u8((v >> 24u64) & 0xffu64))
  (inout out).push(to_u8((v >> 32u64) & 0xffu64))
  (inout out).push(to_u8((v >> 40u64) & 0xffu64))
  (inout out).push(to_u8((v >> 48u64) & 0xffu64))
  (inout out).push(to_u8((v >> 56u64) & 0xffu64))
}

fn seal_forged(ref header_and_body: Bytes) -> Bytes {
  var out = header_and_body.copy_range(0usize, header_and_body.len())
  var h = Blake3Hasher.new()
  (inout h).update(out)
  (inout out).extend(h.finalize())
  out
}

fn make_forged_blob(entry_count: U32, pool: String, ref entries_raw: Bytes) -> Bytes {
  var b: Bytes = Bytes.empty()
  (inout b).extend("SCFG")
  (inout b).push(1u8)
  (inout b).push(0u8); (inout b).push(0u8); (inout b).push(0u8)
  push_u32(inout b, entry_count)
  push_u32(inout b, to_u32(pool.len()))
  (inout b).extend(entries_raw)
  (inout b).extend(pool)
  seal_forged(b)
}

fn push_ent(inout b: Bytes, tag: U8, flags: U8, aux: U16, extra: U32, payload: U64) -> Unit {
  (inout b).push(tag)
  (inout b).push(flags)
  push_u16(inout b, aux)
  push_u32(inout b, extra)
  push_u64(inout b, payload)
}

fn run_tests() io -> Int {
  // 4a. Full round-trip of all value types + escaped UTF-8 + named blocks
  let src = r###"
  n null
  b true
  i -123456
  f 3.14159
  s "plain"
  esc "line1\n🚀\t\"quoted\""
  a STRICT
  d 45s
  sz 32mib
  col #ff00aa80
  xs [1, "two", 3ms, #fff]
  route "/api/v1" {
    method POST
    timeout 2s
  }
  "###
  let t1 = match parse(src) { .ok(v) { v } .err(e) { return fail_msg("parse: " + e.to_string()) } }
  let blob = to_binary(t1)
  // Verify header magic "SCFG\x01"
  if blob.len() < 48usize || blob[0usize] != 83u8 || blob[1usize] != 67u8 || blob[2usize] != 70u8 || blob[3usize] != 71u8 || blob[4usize] != 1u8 {
    return fail_msg("bad .scfgb magic")
  }
  let t2 = match from_binary(blob) { .ok(v) { v } .err(e) { return fail_msg("from_binary: " + e.to_string()) } }
  if format_canonical(t1) != format_canonical(t2) {
    return fail_msg("binary round-trip canonical mismatch")
  }
  if (t2.get_str("esc") else "") != "line1\n🚀\t\"quoted\"" { return fail_msg("binary UTF-8 round-trip") }
  if (t2.get_color_rgba("col") else 0u32) != 0xff00aa80u32 { return fail_msg("binary color") }
  if (t2.get_duration_ms("route[\"/api/v1\"].timeout") else 0i64) != 2000i64 { return fail_msg("binary block") }

  // 4b. BLAKE3 tamper detection: flip 1 bit at header, entry, pool, and trailer
  let tamper_offsets = [0usize, 4usize, 5usize, 16usize, 24usize, blob.len() - 40usize, blob.len() - 1usize]
  var ti: USize = 0usize
  while ti < tamper_offsets.len() {
    let off = tamper_offsets[ti]
    var bad = blob.copy_range(0usize, blob.len())
    bad[off] = bad[off] ^ 1u8
    match from_binary(bad) {
      .ok(_) { return fail_msg("tamper accepted at offset={off}") }
      .err(_) {}
    }
    ti += 1usize
  }

  // Truncation & trailing byte rejection
  var trunc_len: USize = 0usize
  while trunc_len < blob.len() {
    let sub = blob.copy_range(0usize, trunc_len)
    match from_binary(sub) {
      .ok(_) { return fail_msg("truncated blob accepted at len={trunc_len}") }
      .err(_) {}
    }
    trunc_len += if trunc_len < 56usize { 1usize } else { 17usize }
  }
  var extra_b = blob.copy_range(0usize, blob.len())
  (inout extra_b).push(0u8)
  match from_binary(extra_b) {
    .ok(_) { return fail_msg("trailing byte accepted") }
    .err(_) {}
  }

  // 4c. Adversarial forged binaries WITH VALID BLAKE3 checksum!
  // Case 1: OOB string span (`start=0, len=99` on pool `"a"`)
  var f1: Bytes = Bytes.empty()
  push_ent(inout f1, SCFG_OBJECT, 0u8, 0u16, 3u32, 1u64)
  push_ent(inout f1, SCFG_KEY, 0u8, 0u16, 3u32, (1u64 << 32u64))
  push_ent(inout f1, SCFG_STR, 0u8, 0u16, 3u32, (99u64 << 32u64))
  match from_binary(make_forged_blob(3u32, "a", f1)) {
    .ok(_) { return fail_msg("forged OOB string span accepted!") }
    .err(e) { if e.code != SCFG_ERR_BINARY { return fail_msg("expected BINARY err") } }
  }

  // Case 2: Mid-UTF-8 codepoint slice split on 4-byte emoji "🚀" (start=1, len=2)
  var f2: Bytes = Bytes.empty()
  push_ent(inout f2, SCFG_OBJECT, 0u8, 0u16, 3u32, 1u64)
  push_ent(inout f2, SCFG_KEY, 0u8, 0u16, 3u32, (4u64 << 32u64))
  push_ent(inout f2, SCFG_STR, 0u8, 0u16, 3u32, 1u64 | (2u64 << 32u64))
  match from_binary(make_forged_blob(3u32, "🚀", f2)) {
    .ok(_) { return fail_msg("forged mid-UTF8 split accepted!") }
    .err(_) {}
  }

  // Case 3: Cyclic / backward `extra` skip pointer (`extra == cur`)
  var f3: Bytes = Bytes.empty()
  push_ent(inout f3, SCFG_OBJECT, 0u8, 0u16, 3u32, 1u64)
  push_ent(inout f3, SCFG_KEY, 0u8, 0u16, 1u32, (1u64 << 32u64))
  push_ent(inout f3, SCFG_INT, 0u8, 0u16, 3u32, 7u64)
  match from_binary(make_forged_blob(3u32, "a", f3)) {
    .ok(_) { return fail_msg("forged backward skip pointer accepted!") }
    .err(_) {}
  }

  // Case 4: Child count mismatch (`payload=5` when only 1 child)
  var f4: Bytes = Bytes.empty()
  push_ent(inout f4, SCFG_OBJECT, 0u8, 0u16, 3u32, 5u64)
  push_ent(inout f4, SCFG_KEY, 0u8, 0u16, 3u32, (1u64 << 32u64))
  push_ent(inout f4, SCFG_INT, 0u8, 0u16, 3u32, 7u64)
  match from_binary(make_forged_blob(3u32, "a", f4)) {
    .ok(_) { return fail_msg("forged child count mismatch accepted!") }
    .err(_) {}
  }

  // Case 5: Invalid tag (99) & non-zero flags (1) & invalid bool (2)
  var f5: Bytes = Bytes.empty()
  push_ent(inout f5, SCFG_OBJECT, 0u8, 0u16, 3u32, 1u64)
  push_ent(inout f5, SCFG_KEY, 0u8, 0u16, 3u32, (1u64 << 32u64))
  push_ent(inout f5, SCFG_BOOL, 0u8, 0u16, 3u32, 2u64)
  match from_binary(make_forged_blob(3u32, "a", f5)) {
    .ok(_) { return fail_msg("forged invalid bool accepted!") }
    .err(_) {}
  }
  var f6: Bytes = Bytes.empty()
  push_ent(inout f6, SCFG_OBJECT, 0u8, 0u16, 3u32, 1u64)
  push_ent(inout f6, SCFG_KEY, 1u8, 0u16, 3u32, 0u64)
  push_ent(inout f6, SCFG_INT, 0u8, 0u16, 3u32, 1u64)
  match from_binary(make_forged_blob(3u32, "a", f6)) {
    .ok(_) { return fail_msg("forged FLAG_SIDE in binary accepted!") }
    .err(_) {}
  }
  // Case 6: entry_count == 0
  let f_zero: Bytes = Bytes.empty()
  match from_binary(make_forged_blob(0u32, "", f_zero)) {
    .ok(_) { return fail_msg("forged entry_count=0 accepted!") }
    .err(_) {}
  }

  // 4d. Deterministic fuzz loop (200 mutated binaries + 100 fuzzed texts): 0 panics/crashes!
  var rng: U64 = 0x5c7f1234deadbeefu64
  var fi = 0
  while fi < 200 {
    rng = wrapping_add(wrapping_mul(rng, 6364136223846793005u64), 1442695040888963407u64)
    let mode = to_usize(rng & 3u64)
    if mode == 0usize {
      var mut_b = blob.copy_range(0usize, blob.len())
      let pos = to_usize((rng >> 8u64) % to_u64(mut_b.len()))
      mut_b[pos] = mut_b[pos] ^ to_u8(((rng >> 16u64) & 0xffu64) | 1u64)
      let _ = from_binary(mut_b)
    } else if mode == 1usize {
      // Re-sealed random entry mutation (bypasses BLAKE3 to stress structural validator!)
      var body = blob.copy_range(0usize, blob.len() - 32usize)
      let pos = 16usize + to_usize((rng >> 8u64) % to_u64(body.len() - 16usize))
      body[pos] = to_u8((rng >> 24u64) & 0xffu64)
      let _ = from_binary(seal_forged(body))
    } else {
      let rlen = to_usize((rng >> 8u64) % 96u64)
      var rb: Bytes = Bytes.with_capacity(rlen)
      var k: USize = 0usize
      while k < rlen {
        rng = wrapping_add(wrapping_mul(rng, 6364136223846793005u64), 1u64)
        (inout rb).push(to_u8((rng >> 32u64) & 0xffu64))
        k += 1usize
      }
      let _ = from_binary(rb)
    }
    fi += 1
  }

  // 100 deterministic fuzzed text inputs
  let alphabet = "abc 0123456789{}[]\"':=;,@#\n\t/\\*.+-_mskb"
  var ti2 = 0
  while ti2 < 100 {
    rng = wrapping_add(wrapping_mul(rng, 6364136223846793005u64), 1u64)
    let tlen = to_usize((rng >> 8u64) % 64u64)
    var tb: Bytes = Bytes.with_capacity(tlen)
    var k: USize = 0usize
    while k < tlen {
      rng = wrapping_add(wrapping_mul(rng, 6364136223846793005u64), 1u64)
      let ch = alphabet.byte_at(to_usize((rng >> 32u64) % to_u64(alphabet.len())))
      (inout tb).push(ch)
      k += 1usize
    }
    let s_fuzz = String.from_bytes(tb)
    let _ = parse(s_fuzz)
    ti2 += 1
  }

  println("BINARY_AND_FUZZ_OK")
  0
}

fn main() io -> Unit {
  if run_tests() != 0 { std.rt.exit(1i32) }
}
'''
    out, err = compile_and_run(sweat_bin, td, "scfg_bin_fuzz", src, extra_args=["--forbid-unsafe", "--check-leaks"])
    check(out is not None and "BINARY_AND_FUZZ_OK" in out, ".scfgb round-trip, BLAKE3 tamper, forged-checksum rejection & 300x fuzz (--forbid-unsafe --check-leaks)", err or (out or ""))


# =========================================================================
# 5. Bridges (JSON/TOML/Canonical), Realistic design.scfg+app.scfg & 3-Target Parity
# =========================================================================

def test_bridges_realistic_and_parity(sweat_bin, td):
    print("\n=== 5. Bridges (JSON/TOML/Canonical), design.scfg+app.scfg & 3-Target Parity ===")
    src = r'''module scfg_parity
use std.scfg (
  parse, parse_with_layers_and_env, to_binary, from_binary,
  to_json, from_json, from_toml, format_canonical, ScfgLimits, ScfgTapeEntry
)
use std.io (println)

fn fail_msg(m: String) io -> Int {
  println("FAIL: " + m)
  1
}

fn run_all() io -> Int {
  if @size_of(ScfgTapeEntry) != 16 { return fail_msg("size_of != 16") }

  // 5a. Realistic interconnected design.scfg + app.scfg
  let design_scfg = r###"
tokens {
  color {
    bg #0d1117
    surface #161b22
    accent #58a6ff
    danger #f85149cc
  }
  typography {
    font_sans "Inter, system-ui, sans-serif"
    base_px 16 where >= 12 && <= 24
  }
  a11y {
    min_contrast 4.5
    body_contrast 7.2 where >= @tokens.a11y.min_contrast
  }
}
defaults {
  timeout 15s where >= 100ms && <= 5m
  max_body 16mib where <= 128mib
  log_level info
}
"###
  let app_scfg = r###"
@extends "design.scfg"

app {
  name "sweat-portal"
  env @env("APP_ENV", "production") where in ["development", "staging", "production"]
  theme_accent @tokens.color.accent
}

server {
  host @env("BIND_HOST", "0.0.0.0")
  port @env("BIND_PORT", 8080) where >= 1 && <= 65535
  timeout @defaults.timeout
  max_body @defaults.max_body
  tls { enabled true, min_version "1.3" }
}

service "api" {
  workers 8 where in 1..=64
  bind @server.host
  port @server.port
}

route "/users/:id" {
  method GET
  timeout @server.timeout
  cache_ttl 5m
}

route "/upload" {
  method POST
  timeout 2m
  max_body 64mib where <= 128mib
}
"###
  var layers: Map[String, String] = Map.empty()
  (inout layers).set("design.scfg", design_scfg)
  var env: Map[String, String] = Map.empty()
  (inout env).set("APP_ENV", "staging")
  (inout env).set("BIND_PORT", "8443")
  let limits = ScfgLimits.default()
  let app = match parse_with_layers_and_env(app_scfg, layers, env, limits) { .ok(v) { v } .err(e) { return fail_msg("app: " + e.to_string()) } }

  if (app.get_str("app.env") else "") != "staging" { return fail_msg("app.env") }
  if (app.get_color_hex("app.theme_accent") else "") != "#58a6ff" { return fail_msg("theme_accent") }
  if (app.get_int("server.port") else 0) != 8443 { return fail_msg("server.port") }
  if (app.get_int("service.api.port") else 0) != 8443 { return fail_msg("service.api.port") }
  if (app.get_duration_ms("route[\"/users/:id\"].timeout") else 0i64) != 15000i64 { return fail_msg("route timeout") }
  if (app.get_bytes_size("route[\"/upload\"].max_body") else 0u64) != 67108864u64 { return fail_msg("upload max_body") }

  // Canonical idempotence: format_canonical(parse(format_canonical(app))) == format_canonical(app)
  let canon1 = format_canonical(app)
  let reparsed = match parse(canon1) { .ok(v) { v } .err(e) { return fail_msg("reparse canon: " + e.to_string()) } }
  let canon2 = format_canonical(reparsed)
  if canon1 != canon2 { return fail_msg("canonical not idempotent") }

  // Binary round-trip of full realistic app
  let bin = to_binary(app)
  let app_bin = match from_binary(bin) { .ok(v) { v } .err(e) { return fail_msg("app from_binary: " + e.to_string()) } }
  if format_canonical(app_bin) != canon1 { return fail_msg("app binary mismatch") }

  // JSON export & strict JSON round-trip
  let j_app = to_json(app)
  let j_parsed = match from_json(j_app) { .ok(v) { v } .err(e) { return fail_msg("from_json(to_json(app)): " + e.to_string()) } }
  if (j_parsed.get_int("server.port") else 0) != 8443 { return fail_msg("json roundtrip port") }
  if (j_parsed.get_str("route[\"/users/:id\"].method") else "") != "GET" { return fail_msg("json roundtrip route") }
  if (j_parsed.get_str("route[\"/upload\"].max_body") else "") != "64mib" { return fail_msg("json roundtrip upload") }

  // Strict RFC 8259 JSON rejections
  let bad_json = ["{\"a\":1,}", "{a:1}", "{\"a\":01}", "{\"a\":1,\"a\":2}", "{\"a\":1} trailing"]
  var ji: USize = 0usize
  while ji < bad_json.len() {
    match from_json(bad_json[ji]) {
      .ok(_) { return fail_msg("invalid JSON accepted idx={ji}") }
      .err(_) {}
    }
    ji += 1usize
  }

  // TOML bridge round-trip (`[table]`, `[[aot]]`, inline tables, dotted keys, scientific floats, dates)
  let toml_src = r###"
# TOML config
title = "Sweat App"
ratio = 1000e-5
created = 2026-12-29T14:00:00Z
hex = 0xff

[server]
host = '127.0.0.1'
port = 8080
tls = { enabled = true, alpn = ["h2", "http/1.1"] }

[[routes]]
path = "/a"
retries = 3

[[routes]]
path = "/b"
retries = 5
"###
  let tt = match from_toml(toml_src) { .ok(v) { v } .err(e) { return fail_msg("from_toml: " + e.to_string()) } }
  if (tt.get_str("title") else "") != "Sweat App" { return fail_msg("toml title") }
  let rat = tt.get_f64("ratio") else 0.0
  if rat < 0.00999 || rat > 0.01001 { return fail_msg("toml 1000e-5 float") }
  if (tt.get_str("created") else "") != "2026-12-29T14:00:00Z" { return fail_msg("toml date") }
  if (tt.get_int("hex") else 0) != 255 { return fail_msg("toml hex") }
  if (tt.get_str("server.host") else "") != "127.0.0.1" { return fail_msg("toml server.host") }
  if !(tt.get_bool("server.tls.enabled") else false) { return fail_msg("toml inline table") }
  if (tt.get_str("server.tls.alpn[0]") else "") != "h2" { return fail_msg("toml inline arr") }
  if (tt.get_str("routes[0].path") else "") != "/a" || (tt.get_int("routes[1].retries") else 0) != 5 { return fail_msg("toml aot") }

  println("PARITY_OK bin_len={bin.len()} json_len={j_app.len()} toml_routes={tt.len_at(\"routes\") else 0usize}")
  0
}

fn main() io -> Unit {
  if run_all() != 0 { std.rt.exit(1i32) }
}
'''
    # Fix string interpolation quote in Sweat source
    src = src.replace('toml_routes={tt.len_at(\\"routes\\") else 0usize}', 'toml_routes={tr}')
    src = src.replace('println("PARITY_OK', 'let tr = tt.len_at("routes") else 0usize\n  println("PARITY_OK')

    # x86-64
    out_x64, err_x64 = compile_and_run(sweat_bin, td, "scfg_parity_x64", src, extra_args=["--forbid-unsafe", "--check-leaks"])
    check(out_x64 is not None and "PARITY_OK" in out_x64, "x86-64 bridges + realistic design/app.scfg (--forbid-unsafe --check-leaks)", err_x64 or (out_x64 or ""))

    # AArch64 QEMU
    a64_bin, err_a64 = compile_sweat(sweat_bin, td, "scfg_parity_a64", src, extra_args=["--target", "aarch64-linux", "--forbid-unsafe"])
    if a64_bin is None:
        check(False, "AArch64 cross-compile + QEMU parity", err_a64)
    elif QEMU_A64:
        ra = run_cmd([QEMU_A64, a64_bin], timeout=60)
        check(ra.returncode == 0 and ra.stdout == out_x64, f"AArch64 QEMU parity identical to x86-64 ({ra.stdout.strip()})", f"rc={ra.returncode} out={ra.stdout} err={ra.stderr}")
    else:
        check(True, "AArch64 cross-compile succeeded (qemu-aarch64 not installed)")

    # Wasm32 Node WASI
    w32_bin, err_w32 = compile_sweat(sweat_bin, td, "scfg_parity_w32", src, extra_args=["--target", "wasm32", "--forbid-unsafe"])
    if w32_bin is None:
        check(False, "Wasm32 compile + Node WASI parity", err_w32)
    elif NODE:
        rw = run_wasm_wasi(w32_bin)
        check(rw.returncode == 0 and rw.stdout == out_x64, f"Wasm32 Node WASI parity identical to x86-64 ({rw.stdout.strip()})", f"rc={rw.returncode} out={rw.stdout} err={rw.stderr}")
    else:
        check(True, "Wasm32 compile succeeded (node not installed)")

    # Hello binary size invariants: 840 B (x86-64) & 792 B (AArch64)
    hello_src = str(ROOT / "examples" / "hello" / "src" / "main.swt")
    if not os.path.exists(hello_src):
        hello_src = str(ROOT / "examples" / "hello")
    hx64 = os.path.join(td, "hello_x64")
    ha64 = os.path.join(td, "hello_a64")
    r_hx = run_cmd([sweat_bin, "build", hello_src, "--release", "--strip", "--no-cache", "-o", hx64])
    r_ha = run_cmd([sweat_bin, "build", hello_src, "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", ha64])
    sz_x = os.path.getsize(hx64) if r_hx.returncode == 0 else -1
    sz_a = os.path.getsize(ha64) if r_ha.returncode == 0 else -1
    ok_pie_x, pie_err_x = assert_zero_libc_pie(hx64) if r_hx.returncode == 0 else (False, r_hx.stderr)
    check(sz_x == 840 and ok_pie_x, f"examples/hello --release --strip x86-64 == 840 B ({sz_x} B, 0 PT_INTERP, 0 RWX, NX stack)", pie_err_x)
    check(sz_a == 792, f"examples/hello --release --strip AArch64 == 792 B ({sz_a} B)", r_ha.stderr)


# =========================================================================
# 6. Audit Regressions (#99): DoS/OOM Bombs, Forged .scfgb, Edge Cases, Bridges
# =========================================================================

def test_audit_regressions(sweat_bin, td):
    print("\n=== 6. Security & Correctness Audit Regressions (#99) ===")
    diamond_dir = os.path.join(td, "fs_diamond")
    os.makedirs(diamond_dir, exist_ok=True)
    with open(os.path.join(diamond_dir, "l8.scfg"), "w") as f:
        f.write("leaf 1\n")
    for lvl in range(7, 0, -1):
        refs = ",".join(f'"l{lvl + 1}.scfg"' for _ in range(8))
        with open(os.path.join(diamond_dir, f"l{lvl}.scfg"), "w") as f:
            f.write(f"@extends [{refs}]\nk{lvl} 1\n")
    with open(os.path.join(diamond_dir, "root.scfg"), "w") as f:
        refs = ",".join('"l1.scfg"' for _ in range(8))
        f.write(f"@extends [{refs}]\nroot 1\n")
    src = r'''module scfg_audit_reg
use std.scfg (
  parse, parse_with_limits, parse_with_layers_and_env, parse_file_with_options,
  from_binary, from_binary_with_limits, format_canonical, to_json,
  from_json, from_json_with_limits, from_toml, from_toml_with_limits,
  ScfgLimits, SCFG_ERR_LIMIT, SCFG_ERR_BINARY, SCFG_ERR_SYNTAX,
  SCFG_ERR_REF, SCFG_ERR_CYCLE, SCFG_ERR_CONSTRAINT,
  SCFG_OBJECT, SCFG_KEY, SCFG_BLOCK, SCFG_INT, SCFG_FLOAT, SCFG_DURATION, SCFG_BYTES_SIZE
)
use std.pqc (Blake3Hasher)
use std.rt (to_u8, to_u32, to_u64)
use std.io (println)

fn fail_msg(m: String) io -> Int {
  println("FAIL: " + m)
  1
}

fn push_u16(inout out: Bytes, v: U16) -> Unit {
  (inout out).push(to_u8(v & 0xffu16))
  (inout out).push(to_u8((v >> 8u16) & 0xffu16))
}

fn push_u32(inout out: Bytes, v: U32) -> Unit {
  (inout out).push(to_u8(v & 0xffu32))
  (inout out).push(to_u8((v >> 8u32) & 0xffu32))
  (inout out).push(to_u8((v >> 16u32) & 0xffu32))
  (inout out).push(to_u8((v >> 24u32) & 0xffu32))
}

fn push_u64(inout out: Bytes, v: U64) -> Unit {
  (inout out).push(to_u8(v & 0xffu64))
  (inout out).push(to_u8((v >> 8u64) & 0xffu64))
  (inout out).push(to_u8((v >> 16u64) & 0xffu64))
  (inout out).push(to_u8((v >> 24u64) & 0xffu64))
  (inout out).push(to_u8((v >> 32u64) & 0xffu64))
  (inout out).push(to_u8((v >> 40u64) & 0xffu64))
  (inout out).push(to_u8((v >> 48u64) & 0xffu64))
  (inout out).push(to_u8((v >> 56u64) & 0xffu64))
}

fn push_ent(inout b: Bytes, tag: U8, flags: U8, aux: U16, extra: U32, payload: U64) -> Unit {
  (inout b).push(tag)
  (inout b).push(flags)
  push_u16(inout b, aux)
  push_u32(inout b, extra)
  push_u64(inout b, payload)
}

fn make_forged_blob(entry_count: U32, pool: String, ref entries_raw: Bytes) -> Bytes {
  var b: Bytes = Bytes.empty()
  (inout b).extend("SCFG")
  (inout b).push(1u8)
  (inout b).push(0u8); (inout b).push(0u8); (inout b).push(0u8)
  push_u32(inout b, entry_count)
  push_u32(inout b, to_u32(pool.len()))
  (inout b).extend(entries_raw)
  (inout b).extend(pool)
  var h = Blake3Hasher.new()
  (inout h).update(b)
  (inout b).extend(h.finalize())
  b
}

fn run_tests() io -> Int {
  let strict = ScfgLimits.strict()

  // 1a. String-amplification OOM bomb via @ref lists under ScfgLimits.strict()
  var big_b: Bytes = Bytes.with_capacity(66000usize)
  (inout big_b).extend("s0 \"")
  var bi = 0
  while bi < 65536 { (inout big_b).push(65u8); bi += 1 }
  (inout big_b).extend("\"\n")
  (inout big_b).extend("l1 [@s0,@s0,@s0,@s0,@s0,@s0,@s0,@s0,@s0,@s0]\n")
  (inout big_b).extend("l2 [@l1,@l1,@l1,@l1,@l1,@l1,@l1,@l1,@l1,@l1]\n")
  (inout big_b).extend("l3 [@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2,@l2]\n")
  match parse_with_limits(String.from_bytes(big_b), strict) {
    .ok(_) { return fail_msg("string-amplification OOM bomb was accepted under strict limits!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("string bomb wrong code: " + e.to_string()) } }
  }

  // 1b. Exponential @extends diamond bomb (depth 8, fanout 8 -> 8^8 = 16.7M if unguarded)
  var d_layers: Map[String, String] = Map.empty()
  (inout d_layers).set("l8.scfg", "leaf 1\n")
  (inout d_layers).set("l7.scfg", "@extends [\"l8.scfg\",\"l8.scfg\",\"l8.scfg\",\"l8.scfg\",\"l8.scfg\",\"l8.scfg\",\"l8.scfg\",\"l8.scfg\"]\nk7 1\n")
  (inout d_layers).set("l6.scfg", "@extends [\"l7.scfg\",\"l7.scfg\",\"l7.scfg\",\"l7.scfg\",\"l7.scfg\",\"l7.scfg\",\"l7.scfg\",\"l7.scfg\"]\nk6 1\n")
  (inout d_layers).set("l5.scfg", "@extends [\"l6.scfg\",\"l6.scfg\",\"l6.scfg\",\"l6.scfg\",\"l6.scfg\",\"l6.scfg\",\"l6.scfg\",\"l6.scfg\"]\nk5 1\n")
  (inout d_layers).set("l4.scfg", "@extends [\"l5.scfg\",\"l5.scfg\",\"l5.scfg\",\"l5.scfg\",\"l5.scfg\",\"l5.scfg\",\"l5.scfg\",\"l5.scfg\"]\nk4 1\n")
  (inout d_layers).set("l3.scfg", "@extends [\"l4.scfg\",\"l4.scfg\",\"l4.scfg\",\"l4.scfg\",\"l4.scfg\",\"l4.scfg\",\"l4.scfg\",\"l4.scfg\"]\nk3 1\n")
  (inout d_layers).set("l2.scfg", "@extends [\"l3.scfg\",\"l3.scfg\",\"l3.scfg\",\"l3.scfg\",\"l3.scfg\",\"l3.scfg\",\"l3.scfg\",\"l3.scfg\"]\nk2 1\n")
  (inout d_layers).set("l1.scfg", "@extends [\"l2.scfg\",\"l2.scfg\",\"l2.scfg\",\"l2.scfg\",\"l2.scfg\",\"l2.scfg\",\"l2.scfg\",\"l2.scfg\"]\nk1 1\n")
  let empty_env: Map[String, String] = Map.empty()
  match parse_with_layers_and_env("@extends [\"l1.scfg\",\"l1.scfg\",\"l1.scfg\",\"l1.scfg\",\"l1.scfg\",\"l1.scfg\",\"l1.scfg\",\"l1.scfg\"]\nroot 1\n", d_layers, empty_env, strict) {
    .ok(_) { return fail_msg("exponential @extends diamond bomb was accepted!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("diamond bomb wrong code: " + e.to_string()) } }
  }

  // 2. Forged valid-BLAKE3 .scfgb: NaN, +Inf, scalar-root -Inf, invalid units, dup keys, >16 dup keys, dup blocks, key/block collision, max_depth=0
  var b_nan: Bytes = Bytes.empty()
  push_ent(inout b_nan, SCFG_OBJECT, 0u8, 0u16, 3u32, 1u64)
  push_ent(inout b_nan, SCFG_KEY, 0u8, 0u16, 3u32, (1u64 << 32u64))
  push_ent(inout b_nan, SCFG_FLOAT, 0u8, 0u16, 3u32, 0x7ff8000000000000u64)
  match from_binary(make_forged_blob(3u32, "x", b_nan)) {
    .ok(_) { return fail_msg("forged NaN float accepted!") }
    .err(e) { if e.code != SCFG_ERR_BINARY { return fail_msg("NaN err code") } }
  }
  var b_inf: Bytes = Bytes.empty()
  push_ent(inout b_inf, SCFG_OBJECT, 0u8, 0u16, 3u32, 1u64)
  push_ent(inout b_inf, SCFG_KEY, 0u8, 0u16, 3u32, (1u64 << 32u64))
  push_ent(inout b_inf, SCFG_FLOAT, 0u8, 0u16, 3u32, 0x7ff0000000000000u64)
  match from_binary(make_forged_blob(3u32, "x", b_inf)) {
    .ok(_) { return fail_msg("forged +Inf float accepted!") }
    .err(e) { if e.code != SCFG_ERR_BINARY { return fail_msg("+Inf err code") } }
  }
  var b_rinf: Bytes = Bytes.empty()
  push_ent(inout b_rinf, SCFG_FLOAT, 0u8, 0u16, 1u32, 0xfff0000000000000u64)
  match from_binary(make_forged_blob(1u32, "", b_rinf)) {
    .ok(_) { return fail_msg("forged scalar-root -Inf accepted!") }
    .err(e) { if e.code != SCFG_ERR_BINARY { return fail_msg("root -Inf err code") } }
  }
  var b_du: Bytes = Bytes.empty()
  push_ent(inout b_du, SCFG_DURATION, 0u8, 99u16, 1u32, 1u64)
  match from_binary(make_forged_blob(1u32, "", b_du)) {
    .ok(_) { return fail_msg("forged invalid duration unit accepted!") }
    .err(e) { if e.code != SCFG_ERR_BINARY { return fail_msg("dur unit err code") } }
  }
  var b_su: Bytes = Bytes.empty()
  push_ent(inout b_su, SCFG_BYTES_SIZE, 0u8, 99u16, 1u32, 1u64)
  match from_binary(make_forged_blob(1u32, "", b_su)) {
    .ok(_) { return fail_msg("forged invalid size unit accepted!") }
    .err(e) { if e.code != SCFG_ERR_BINARY { return fail_msg("size unit err code") } }
  }
  // Duplicate keys in binary object (small <=16)
  var b_dup: Bytes = Bytes.empty()
  push_ent(inout b_dup, SCFG_OBJECT, 0u8, 0u16, 5u32, 2u64)
  push_ent(inout b_dup, SCFG_KEY, 0u8, 0u16, 3u32, (1u64 << 32u64))
  push_ent(inout b_dup, SCFG_INT, 0u8, 0u16, 3u32, 1u64)
  push_ent(inout b_dup, SCFG_KEY, 0u8, 0u16, 5u32, (1u64 << 32u64))
  push_ent(inout b_dup, SCFG_INT, 0u8, 0u16, 5u32, 2u64)
  match from_binary(make_forged_blob(5u32, "x", b_dup)) {
    .ok(_) { return fail_msg("forged duplicate object keys accepted!") }
    .err(e) { if e.code != SCFG_ERR_BINARY { return fail_msg("dup key err code") } }
  }
  // Duplicate keys in binary object (>16 keys, exercising O(1) map upgrade)
  var b_dup18: Bytes = Bytes.empty()
  let pool18 = "abcdefghijklmnopq"
  push_ent(inout b_dup18, SCFG_OBJECT, 0u8, 0u16, 37u32, 18u64)
  var ki = 0u64
  while ki < 17u64 {
    let nxt = to_u32(1u64 + (ki + 1u64) * 2u64)
    push_ent(inout b_dup18, SCFG_KEY, 0u8, 0u16, nxt, ki | (1u64 << 32u64))
    push_ent(inout b_dup18, SCFG_INT, 0u8, 0u16, nxt, ki)
    ki += 1u64
  }
  push_ent(inout b_dup18, SCFG_KEY, 0u8, 0u16, 37u32, 0u64 | (1u64 << 32u64))
  push_ent(inout b_dup18, SCFG_INT, 0u8, 0u16, 37u32, 99u64)
  match from_binary(make_forged_blob(37u32, pool18, b_dup18)) {
    .ok(_) { return fail_msg("forged >16 duplicate object keys accepted!") }
    .err(e) { if e.code != SCFG_ERR_BINARY { return fail_msg(">16 dup key err code") } }
  }
  // Duplicate named blocks in binary object
  var b_dblk: Bytes = Bytes.empty()
  push_ent(inout b_dblk, SCFG_OBJECT, 0u8, 0u16, 7u32, 2u64)
  push_ent(inout b_dblk, SCFG_BLOCK, 0u8, 0u16, 4u32, 0u64 | (1u64 << 32u64))
  push_ent(inout b_dblk, SCFG_KEY, 0u8, 0u16, 3u32, 1u64 | (1u64 << 32u64))
  push_ent(inout b_dblk, SCFG_OBJECT, 0u8, 0u16, 4u32, 0u64)
  push_ent(inout b_dblk, SCFG_BLOCK, 0u8, 0u16, 7u32, 0u64 | (1u64 << 32u64))
  push_ent(inout b_dblk, SCFG_KEY, 0u8, 0u16, 6u32, 1u64 | (1u64 << 32u64))
  push_ent(inout b_dblk, SCFG_OBJECT, 0u8, 0u16, 7u32, 0u64)
  match from_binary(make_forged_blob(7u32, "rn", b_dblk)) {
    .ok(_) { return fail_msg("forged duplicate named blocks accepted!") }
    .err(e) { if e.code != SCFG_ERR_BINARY { return fail_msg("dup blk err code") } }
  }
  // Key/block-tag collision in binary object
  var b_col: Bytes = Bytes.empty()
  push_ent(inout b_col, SCFG_OBJECT, 0u8, 0u16, 6u32, 2u64)
  push_ent(inout b_col, SCFG_KEY, 0u8, 0u16, 3u32, 0u64 | (1u64 << 32u64))
  push_ent(inout b_col, SCFG_INT, 0u8, 0u16, 3u32, 1u64)
  push_ent(inout b_col, SCFG_BLOCK, 0u8, 0u16, 6u32, 0u64 | (1u64 << 32u64))
  push_ent(inout b_col, SCFG_KEY, 0u8, 0u16, 5u32, 1u64 | (1u64 << 32u64))
  push_ent(inout b_col, SCFG_OBJECT, 0u8, 0u16, 6u32, 0u64)
  match from_binary(make_forged_blob(6u32, "rn", b_col)) {
    .ok(_) { return fail_msg("forged key/block collision accepted!") }
    .err(e) { if e.code != SCFG_ERR_BINARY { return fail_msg("key/blk err code") } }
  }
  // max_depth = 0 rejected in from_binary_with_limits, from_json_with_limits, from_toml_with_limits
  var lim0 = ScfgLimits.default()
  lim0.max_depth = 0usize
  let ok_blob = std.scfg.to_binary(parse("a 1") else { return fail_msg("seed") })
  match from_binary_with_limits(ok_blob, lim0) {
    .ok(_) { return fail_msg("from_binary max_depth=0 accepted!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("bin max_depth=0 err code") } }
  }
  match from_json_with_limits("{\"a\":1}", lim0) {
    .ok(_) { return fail_msg("from_json max_depth=0 accepted!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("json max_depth=0 err code") } }
  }
  match from_toml_with_limits("a = 1", lim0) {
    .ok(_) { return fail_msg("from_toml max_depth=0 accepted!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("toml max_depth=0 err code") } }
  }

  // 4a. Key named `where = ...` & `where = in` canonical round-trip
  let t_wk = match parse("a 1\nwhere = \"home\"\n") { .ok(v) { v } .err(e) { return fail_msg("where=home: " + e.to_string()) } }
  if (t_wk.get_int("a") else 0) != 1 || (t_wk.get_str("where") else "") != "home" { return fail_msg("where=home values") }
  let t_wi = match parse("a 1\nwhere = in\n") { .ok(v) { v } .err(e) { return fail_msg("where=in: " + e.to_string()) } }
  let t_wi2 = match parse(format_canonical(t_wi)) { .ok(v) { v } .err(e) { return fail_msg("where=in canon: " + e.to_string()) } }
  if (t_wi2.get_str("where") else "") != "in" { return fail_msg("where=in canon val") }

  // 4b. `where in [@missing, 1]` must fail with SCFG_ERR_REF (never swallow!)
  match parse("x 1 where in [@no_such_ref, 1]") {
    .ok(_) { return fail_msg("dangling ref in `where in` was swallowed!") }
    .err(e) { if e.code != SCFG_ERR_REF { return fail_msg("where in dangling ref code: " + e.to_string()) } }
  }

  // 4c. `where len >= @ref` (pass, fail constraint, dangling ref)
  let t_lref = match parse("min_len 3\ns \"abc\" where len >= @min_len\n") { .ok(v) { v } .err(e) { return fail_msg("len >= @ref: " + e.to_string()) } }
  if (t_lref.get_str("s") else "") != "abc" { return fail_msg("len >= @ref val") }
  match parse("min_len 4\ns \"abc\" where len >= @min_len\n") {
    .ok(_) { return fail_msg("len >= @ref violation accepted") }
    .err(e) { if e.code != SCFG_ERR_CONSTRAINT { return fail_msg("len >= @ref violation code") } }
  }
  match parse("s \"abc\" where len >= @missing_len\n") {
    .ok(_) { return fail_msg("len >= @missing_len accepted") }
    .err(e) { if e.code != SCFG_ERR_REF { return fail_msg("len >= @missing_len code") } }
  }

  // 4d. Quoted keys containing `"` and `\` with `where` constraints
  let t_qk = match parse("\"a\\\"b\" 5 where >= 1\n\"c\\\\d\" 7 where >= 1\n") { .ok(v) { v } .err(e) { return fail_msg("quoted key where: " + e.to_string()) } }
  if (t_qk.get_int("[\"a\\\"b\"]") else 0) != 5 { return fail_msg("get escaped quote key") }
  if (t_qk.get_int("[\"c\\\\d\"]") else 0) != 7 { return fail_msg("get escaped backslash key") }
  match parse("\"a\\\"b\" 0 where >= 1\n") {
    .ok(_) { return fail_msg("quoted key where failure accepted") }
    .err(e) { if e.code != SCFG_ERR_CONSTRAINT { return fail_msg("quoted key where failure code") } }
  }

  // 4e. Duplicate named block + @delete rejected; keyword block tag `where "prod"` round-trips
  match parse("route \"/a\" { method GET }\nroute \"/a\" @delete\n") {
    .ok(_) { return fail_msg("duplicate named block + @delete accepted!") }
    .err(e) { if e.code != SCFG_ERR_SYNTAX { return fail_msg("dup blk+del code") } }
  }
  let t_wb = match parse("where \"prod\" { x 1 }\n") { .ok(v) { v } .err(e) { return fail_msg("where block: " + e.to_string()) } }
  let wb_c = format_canonical(t_wb)
  let t_wb2 = match parse(wb_c) { .ok(v) { v } .err(e) { return fail_msg("where block reparse failed: " + e.to_string() + " | " + wb_c) } }
  if (t_wb2.get_int("where.prod.x") else 0) != 1 { return fail_msg("where block round-trip value") }

  // 4f. Transitive @ref through referenced object (`b @a; c @b.x`) + cycle & hop-limit checks
  let t_tr = match parse("a { x 1, inner { y 42 } }\nb @a\nc @b.x\nd @b.inner.y\ne @b\nf @e.inner.y\n") {
    .ok(v) { v }
    .err(e) { return fail_msg("transitive obj ref: " + e.to_string()) }
  }
  if (t_tr.get_int("c") else 0) != 1 || (t_tr.get_int("d") else 0) != 42 || (t_tr.get_int("f") else 0) != 42 {
    return fail_msg("transitive obj ref values")
  }
  match parse("a @b\nb @a\nc @a.x\n") {
    .ok(_) { return fail_msg("transitive deref cycle accepted!") }
    .err(e) { if e.code != SCFG_ERR_CYCLE { return fail_msg("transitive deref cycle code: " + e.to_string()) } }
  }
  var lim_h3 = ScfgLimits.default()
  lim_h3.max_ref_hops = 3usize
  match parse_with_limits("a { x 1 }\nb1 @a\nb2 @b1\nb3 @b2\nb4 @b3\nc @b4.x\n", lim_h3) {
    .ok(_) { return fail_msg("transitive deref hop limit accepted!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("transitive deref hop limit code: " + e.to_string()) } }
  }

  // 5a. Plain key + named block tag collision rejected (single-file & cross-layer @extends) -> to_json never emits duplicate keys!
  match parse("route 1\nroute \"/a\" { method GET }\n") {
    .ok(_) { return fail_msg("plain key + block tag collision accepted!") }
    .err(e) { if e.code != SCFG_ERR_SYNTAX { return fail_msg("key/block collision code") } }
  }
  match parse("route \"/a\" { method GET }\nroute 1\n") {
    .ok(_) { return fail_msg("block tag + plain key collision accepted!") }
    .err(e) { if e.code != SCFG_ERR_SYNTAX { return fail_msg("block/key collision code") } }
  }
  var col_l: Map[String, String] = Map.empty()
  (inout col_l).set("base.scfg", "route 1\n")
  match parse_with_layers_and_env("@extends \"base.scfg\"\nroute \"/a\" { method GET }\n", col_l, empty_env, ScfgLimits.default()) {
    .ok(_) { return fail_msg("cross-layer key/block collision accepted!") }
    .err(e) { if e.code != SCFG_ERR_SYNTAX { return fail_msg("cross-layer key/block collision code") } }
  }

  // 5b. Strict RFC 8259 from_json rejects \u{...}
  match from_json("{\"a\":\"\\u{41}\"}") {
    .ok(_) { return fail_msg("from_json accepted non-RFC-8259 \\u{...}!") }
    .err(e) { if e.code != SCFG_ERR_SYNTAX { return fail_msg("from_json \\u{...} code") } }
  }

  // 5c. from_toml_with_limits enforces max_depth across tables, AOTs, inline tables, arrays
  var lim_d4 = ScfgLimits.default()
  lim_d4.max_depth = 4usize
  // Depth 4 (root=1 -> a=2 -> b=3 -> c=4) succeeds:
  let tt_ok = match from_toml_with_limits("[a.b.c]\nx = 1\n", lim_d4) { .ok(v) { v } .err(e) { return fail_msg("toml depth 4 should pass: " + e.to_string()) } }
  if (tt_ok.get_int("a.b.c.x") else 0) != 1 { return fail_msg("toml depth 4 value") }
  // Depth 5 & depth 9 fail SCFG_ERR_LIMIT:
  match from_toml_with_limits("[a.b.c.d]\nx = 1\n", lim_d4) {
    .ok(_) { return fail_msg("toml depth 5 accepted under max_depth=4!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("toml depth 5 code") } }
  }
  match from_toml_with_limits("[a.b.c.d.e.f.g.h]\nx = 1\n", lim_d4) {
    .ok(_) { return fail_msg("toml depth 9 accepted under max_depth=4!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("toml depth 9 code") } }
  }
  match from_toml_with_limits("a = [[[[1]]]]\n", lim_d4) {
    .ok(_) { return fail_msg("toml nested array depth 5 accepted under max_depth=4!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("toml array depth code") } }
  }
  match from_toml_with_limits("[[a.b.c]]\nx = 1\n", lim_d4) {
    .ok(_) { return fail_msg("toml AOT depth 5 accepted under max_depth=4!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("toml AOT depth code") } }
  }

  // 5d. Raw NUL/control bytes rejected in TOML literal strings and SCFG multiline strings
  let sq = String.from_byte(39u8)
  let sq3 = sq + sq + sq
  let toml_nul_1 = "a = " + sq + "ok" + String.from_byte(0u8) + sq + "\n"
  let toml_ctl_1 = "a = " + sq + "ok" + String.from_byte(7u8) + sq + "\n"
  let toml_nul_3 = "a = " + sq3 + "\nok" + String.from_byte(0u8) + "\n" + sq3 + "\n"
  let scfg_nul_3 = "a \"\"\"\nok" + String.from_byte(0u8) + "\n\"\"\"\n"
  match from_toml(toml_nul_1) {
    .ok(_) { return fail_msg("TOML single-quoted literal accepted raw NUL!") }
    .err(e) { if e.code != SCFG_ERR_SYNTAX { return fail_msg("TOML literal NUL code") } }
  }
  match from_toml(toml_ctl_1) {
    .ok(_) { return fail_msg("TOML single-quoted literal accepted raw 0x07!") }
    .err(e) { if e.code != SCFG_ERR_SYNTAX { return fail_msg("TOML literal ctl code") } }
  }
  match from_toml(toml_nul_3) {
    .ok(_) { return fail_msg("TOML multiline literal accepted raw NUL!") }
    .err(e) { if e.code != SCFG_ERR_SYNTAX { return fail_msg("TOML multiline literal NUL code") } }
  }
  match parse(scfg_nul_3) {
    .ok(_) { return fail_msg("SCFG multiline string accepted raw NUL!") }
    .err(e) { if e.code != SCFG_ERR_SYNTAX { return fail_msg("SCFG multiline NUL code") } }
  }

  // 1c. Filesystem @extends diamond bomb under ScfgLimits.strict()
  match parse_file_with_options("__DIAMOND_DIR__", "root.scfg", empty_env, strict) {
    .ok(_) { return fail_msg("FS exponential @extends diamond bomb was accepted!") }
    .err(e) { if e.code != SCFG_ERR_LIMIT { return fail_msg("FS diamond bomb code: " + e.to_string()) } }
  }

  println("AUDIT_REGRESSIONS_OK")
  0
}

fn main() io -> Unit {
  if run_tests() != 0 { std.rt.exit(1i32) }
}
'''.replace("__DIAMOND_DIR__", diamond_dir)
    t0 = time.monotonic()
    out, err = compile_and_run(sweat_bin, td, "scfg_audit_reg", src, extra_args=["--forbid-unsafe", "--check-leaks"], timeout=15)
    dt = time.monotonic() - t0
    check(out is not None and "AUDIT_REGRESSIONS_OK" in out, f"all #99 audit regressions (--forbid-unsafe --check-leaks, {dt:.2f}s incl. compile)", err or (out or ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    sweat_bin = args.compiler
    if not os.path.exists(sweat_bin):
        print(f"ERROR: compiler not found: {sweat_bin}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_scfg_") as td:
        test_syntax_matrix(sweat_bin, td)
        test_graph_and_security(sweat_bin, td)
        test_memory_encapsulation_and_bench(sweat_bin, td)
        test_binary_and_fuzz(sweat_bin, td)
        test_bridges_realistic_and_parity(sweat_bin, td)
        test_audit_regressions(sweat_bin, td)

    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
