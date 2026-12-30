#!/usr/bin/env python3
"""End-to-end tests for Wave-3 SCFG toolchain:
  1. Native `sweat.scfg` project manifests (multi-module, @extends, @ref, lints, path deps, `sweat init --scfg`)
  2. Refreshed `service` and `api-sqlite` templates (`std.web.App`, `std.config`, `std.log`, `security_headers`, `test_get`)
  3. Compile-time `.scfg` baking (`sweat generate scfg-embed`: valid `.scfgb` + 0-parse runtime + build-time rejections)
  4. Single-source `.scfg` schema codegen (`sweat generate schema`: `models.swt` + `db.swt` + `routes.swt`, `--forbid-unsafe`, SQLite CRUD, `std.web` E2E, 0 leaks)
  5. `sweat-mcp` parity (`sweat_generate_schema`, `sweat_sim`, `sweat_optimize`, `sweat_init --scfg`, `sweat.scfg` onboarding)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SWEAT = Path(os.environ.get("SWEAT_BIN", ROOT / "build" / "sweat-stage2")).resolve()
MCP = Path(os.environ.get("SWEAT_MCP_BIN", ROOT / "build" / "sweat-mcp")).resolve()

passed = 0
failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {name}")
    else:
        failed += 1
        print(f"  FAIL  {name}" + (f": {detail[:800]}" if detail else ""))


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def test_sweat_scfg_manifest(tmp: Path) -> None:
    print("\n=== 1. Native sweat.scfg Project Manifest ===")
    helper = tmp / "helper_pkg"
    (helper / "src").mkdir(parents=True)
    (helper / "sweat.scfg").write_text(
        """// Helper package using native sweat.scfg
package {
  name "helper_pkg"
  version "0.1.0"
  src "src"
}
lints {
  unsafe forbid
  unused_must_use deny
}
"""
    )
    (helper / "src" / "lib.swt").write_text(
        """module helper_pkg

pub fn triple(x: Int) -> Int { x * 3 }
"""
    )

    app = tmp / "scfg_app"
    (app / "src").mkdir(parents=True)
    (app / "base.scfg").write_text(
        """/* Shared base manifest inherited via @extends */
meta {
  app_version "0.2.0"
}
lints {
  unsafe forbid
  unused_must_use deny
}
"""
    )
    (app / "sweat.scfg").write_text(
        """@extends "base.scfg"

// Application manifest with NO sweat.json!
package {
  name "scfg_app"
  version @meta.app_version
  entry "src/main.swt"
}

dependencies {
  helper_pkg { path "../helper_pkg" }
}

features {
  default ["fast"]
  fast []
}
"""
    )
    (app / "src" / "calc.swt").write_text(
        """module scfg_app.calc

use helper_pkg (triple)

@cfg(feature = "fast")
pub fn compute(x: Int) -> Int { triple(x) + 1 }
"""
    )
    (app / "src" / "main.swt").write_text(
        """module scfg_app.main

use std.io (println)
use scfg_app.calc (compute)

fn main() io -> Unit {
  println("VAL=" + String.from_int(compute(7)))
}

test "scfg manifest multi-module and dep" {
  assert compute(7) == 22
}
"""
    )
    assert not (app / "sweat.json").exists()

    rc_chk = run([str(SWEAT), "check", str(app), "--no-cache", "--human"])
    check("sweat check works with sweat.scfg only (@extends, @ref, features, path dep)",
          rc_chk.returncode == 0, rc_chk.stdout + rc_chk.stderr)

    rc_tst = run([str(SWEAT), "test", str(app), "--no-cache", "--check-leaks", "--human"])
    check("sweat test --check-leaks works with sweat.scfg only",
          rc_tst.returncode == 0, rc_tst.stdout + rc_tst.stderr)

    out_bin = tmp / "scfg_app_bin"
    rc_bld = run([str(SWEAT), "build", str(app), "--no-cache", "--release", "--strip", "-o", str(out_bin), "--human"])
    check("sweat build --release --strip works with sweat.scfg only",
          rc_bld.returncode == 0 and out_bin.is_file(), rc_bld.stdout + rc_bld.stderr)
    if out_bin.is_file():
        rc_run = run([str(out_bin)])
        check("built sweat.scfg binary runs with expected output",
              rc_run.returncode == 0 and rc_run.stdout.strip() == "VAL=22", rc_run.stdout + rc_run.stderr)

    # Verify lints { unsafe forbid } inherited via @extends is strictly enforced!
    unsafe_app = tmp / "scfg_unsafe"
    (unsafe_app / "src").mkdir(parents=True)
    (unsafe_app / "base.scfg").write_text("lints { unsafe forbid }\n")
    (unsafe_app / "sweat.scfg").write_text(
        '@extends "base.scfg"\npackage { name "scfg_unsafe"; version "0.1.0"; entry "src/main.swt" }\n'
    )
    (unsafe_app / "src" / "main.swt").write_text(
        "module scfg_unsafe.main\nfn main() -> Unit { let _ = unsafe { 1 } }\n"
    )
    rc_un = run([str(SWEAT), "check", str(unsafe_app), "--no-cache", "--human"])
    check("sweat.scfg enforces inherited lints { unsafe forbid }",
          rc_un.returncode != 0 and ("unsafe" in (rc_un.stdout + rc_un.stderr).lower()),
          rc_un.stdout + rc_un.stderr)

    # Verify malformed / escaping sweat.scfg is rejected cleanly
    bad_app = tmp / "scfg_bad"
    (bad_app / "src").mkdir(parents=True)
    (bad_app / "sweat.scfg").write_text('@extends "../helper_pkg/sweat.scfg"\npackage { name "bad" }\n')
    (bad_app / "src" / "main.swt").write_text("module bad.main\nfn main() {}\n")
    rc_bad = run([str(SWEAT), "check", str(bad_app), "--no-cache", "--human"])
    check("sweat.scfg rejects @extends parent directory traversal",
          rc_bad.returncode != 0, rc_bad.stdout + rc_bad.stderr)

    # Symlinked sweat.scfg rejected
    sym_app = tmp / "scfg_sym"
    (sym_app / "src").mkdir(parents=True)
    (sym_app / "sweat.scfg").symlink_to(app / "sweat.scfg")
    (sym_app / "src" / "main.swt").write_text("module sym.main\nfn main() {}\n")
    rc_sym = run([str(SWEAT), "check", str(sym_app), "--no-cache", "--human"])
    check("sweat.scfg rejects symlinked manifest",
          rc_sym.returncode != 0 and "symlink" in (rc_sym.stdout + rc_sym.stderr).lower(),
          rc_sym.stdout + rc_sym.stderr)


def test_init_scfg_and_templates(tmp: Path) -> None:
    print("\n=== 2. sweat init --scfg & Refreshed std.web + .scfg Templates ===")
    for tmpl, use_scfg in [
        ("hello", True),
        ("service", True),
        ("api-sqlite", True),
        ("service", False),
        ("api-sqlite", False),
    ]:
        tag = f"{tmpl}_{'scfg' if use_scfg else 'json'}"
        dest = tmp / f"init_{tag}"
        cmd = [str(SWEAT), "init", str(dest), "--template", tmpl]
        if use_scfg:
            cmd.append("--scfg")
        r_init = run(cmd)
        man_file = dest / ("sweat.scfg" if use_scfg else "sweat.json")
        other_file = dest / ("sweat.json" if use_scfg else "sweat.scfg")
        check(f"sweat init {tag} creates expected manifest",
              r_init.returncode == 0 and man_file.is_file() and not other_file.exists(),
              r_init.stdout + r_init.stderr)
        src_text = (dest / "src" / "main.swt").read_text()
        if tmpl in ("service", "api-sqlite"):
            check(f"template {tag} showcases std.web.App, std.config, std.log, security_headers, test_get",
                  "use std.web (" in src_text and "use std.config (" in src_text
                  and "use std.log (" in src_text and "security_headers(" in src_text
                  and ".test_get(" in src_text,
                  src_text[:300])
        r_chk = run([str(SWEAT), "check", str(dest), "--no-cache", "--human"])
        check(f"template {tag} passes sweat check",
              r_chk.returncode == 0, r_chk.stdout + r_chk.stderr)
        if tmpl != "hello":
            r_tst = run([str(SWEAT), "test", str(dest), "--no-cache", "--check-leaks", "--human"])
            check(f"template {tag} passes sweat test --check-leaks (0 leaks)",
                  r_tst.returncode == 0, r_tst.stdout + r_tst.stderr)


    ws_scfg = tmp / "init_ws_scfg"
    r_ws = run([str(SWEAT), "init", str(ws_scfg), "--workspace", "--scfg"])
    check("sweat init --workspace --scfg creates workspace sweat.scfg and member sweat.scfg",
          r_ws.returncode == 0
          and (ws_scfg / "sweat.scfg").is_file()
          and (ws_scfg / "crates" / "init_ws_scfg" / "sweat.scfg").is_file(),
          r_ws.stdout + r_ws.stderr)


def test_scfg_embed_baking(tmp: Path) -> None:
    print("\n=== 3. Compile-Time .scfg Baking (sweat generate scfg-embed) ===")
    cfg_dir = tmp / "embed_cfg"
    cfg_dir.mkdir()
    (cfg_dir / "base.scfg").write_text(
        """server {
  host "127.0.0.1"
  port 8080 where >= 1 && <= 65535
  timeout 30s
  max_body 16mib
  accent #58a6ff
  obsolete true
}
service "api" {
  workers 4 where >= 1 && <= 64
}
"""
    )
    (cfg_dir / "prod.scfg").write_text(
        """@extends "base.scfg"

env "prod" where in ["dev", "staging", "prod"]
server {
  port 8443
  backup_port @server.port
  obsolete @delete
}
service "api" {
  workers 16
}
"""
    )

    proj = tmp / "embed_proj"
    (proj / "src").mkdir(parents=True)
    (proj / "sweat.scfg").write_text(
        'package { name "embed_proj"; version "0.1.0"; entry "src/main.swt" }\nlints { unsafe forbid; unused_must_use deny }\n'
    )
    out_swt = proj / "src" / "baked_cfg.swt"
    r_gen = run([str(SWEAT), "generate", "scfg-embed", str(cfg_dir / "prod.scfg"),
                 "--module", "embed_proj.baked_cfg", "-o", str(out_swt)])
    check("sweat generate scfg-embed succeeds on valid @extends + @ref + where config",
          r_gen.returncode == 0 and out_swt.is_file(), r_gen.stdout + r_gen.stderr)

    baked_text = out_swt.read_text()
    check("emitted baked module has @forbid(unsafe), embed_scfg_bytes(), SCFG\\x01 magic, load_embedded()",
          "@forbid(unsafe)" in baked_text
          and "pub fn embed_scfg_bytes() -> [U8;" in baked_text
          and "83u8, 67u8, 70u8, 71u8, 1u8" in baked_text
          and "pub fn load_embedded() -> ScfgTape" in baked_text,
          baked_text[:400])

    r_chk_fresh = run([str(SWEAT), "generate", "scfg-embed", str(cfg_dir / "prod.scfg"),
                       "--module", "embed_proj.baked_cfg", "-o", str(out_swt), "--check"])
    check("sweat generate scfg-embed --check succeeds when up to date",
          r_chk_fresh.returncode == 0, r_chk_fresh.stdout + r_chk_fresh.stderr)

    (proj / "src" / "main.swt").write_text(
        r"""module embed_proj.main

use std.io (println)
use embed_proj.baked_cfg (EMBED_SCFG_LEN, embed_scfg_bytes, load_embedded)

fn main() io -> Unit {
  let tape = load_embedded()
  let host = tape.get_str("server.host") else ""
  let port = tape.get_int("server.port") else 0
  let bport = tape.get_int("server.backup_port") else 0
  let dur = tape.get_duration_ms("server.timeout") else 0i64
  let sz = tape.get_bytes_size("server.max_body") else 0u64
  let col = tape.get_color_hex("server.accent") else ""
  let workers = tape.get_int("service.api.workers") else 0
  let env_v = tape.get_str("env") else ""
  assert host == "127.0.0.1"
  assert port == 8443
  assert bport == 8443
  assert dur == 30000i64
  assert sz == 16777216u64
  assert col == "#58a6ff"
  assert workers == 16
  assert env_v == "prod"
  assert !tape.has("server.obsolete")
  let raw = embed_scfg_bytes()
  assert EMBED_SCFG_LEN > 48usize
  assert raw[0usize] == 83u8
  println("BAKED_OK")
}

test "zero-parse embedded .scfgb loads cleanly" {
  let tape = load_embedded()
  assert (tape.get_int("server.port") else 0) == 8443
  assert (tape.get_int("server.backup_port") else 0) == 8443
  assert (tape.get_str("server.host") else "") == "127.0.0.1"
  assert (tape.get_int("service.api.workers") else 0) == 16
  assert !tape.has("server.obsolete")
}
"""
    )
    r_tst = run([str(SWEAT), "test", str(proj), "--no-cache", "--forbid-unsafe", "--check-leaks", "--human"])
    check("baked .scfgb module compiles under --forbid-unsafe and passes --check-leaks",
          r_tst.returncode == 0, r_tst.stdout + r_tst.stderr)
    bin_p = tmp / "embed_proj_bin"
    r_bld = run([str(SWEAT), "build", str(proj), "--no-cache", "--forbid-unsafe", "-o", str(bin_p), "--human"])
    check("baked .scfgb binary builds and runs cleanly",
          r_bld.returncode == 0 and run([str(bin_p)]).stdout.strip() == "BAKED_OK",
          r_bld.stdout + r_bld.stderr)

    # Compile-time rejections: broken @ref, cyclic @ref, violated where, cyclic @extends, traversal
    bad_cases = [
        ("unresolved @ref", "a @missing.target\n", "unresolved"),
        ("cyclic @ref", "a @b\nb @a\n", "cyclic"),
        ("violated where constraint", "port 99999 where >= 1 && <= 65535\n", "where"),
        ("violated inherited where", '@extends "base.scfg"\nserver { port 70000 }\n', "where"),
        ("traversal @extends", '@extends "../outside.scfg"\nx 1\n', "unsafe"),
        ("syntax error", "server { port 8080\n", "unterminated"),
    ]
    for label, content, needle in bad_cases:
        bad_f = cfg_dir / f"bad_{label.replace(' ', '_').replace('@', '')}.scfg"
        bad_f.write_text(content)
        bad_out = tmp / f"should_not_exist_{bad_f.stem}.swt"
        r_bad = run([str(SWEAT), "generate", "scfg-embed", str(bad_f), "-o", str(bad_out)])
        msg = (r_bad.stdout + r_bad.stderr).lower()
        check(f"scfg-embed rejects {label} at build time",
              r_bad.returncode != 0 and not bad_out.exists() and needle in msg,
              f"rc={r_bad.returncode} out={msg}")

    # Symlinked @extends target rejected
    outside = tmp / "outside_secret.scfg"
    outside.write_text('secret "nope"\n')
    (cfg_dir / "evil_link.scfg").symlink_to(outside)
    (cfg_dir / "bad_sym_ext.scfg").write_text('@extends "evil_link.scfg"\nx 1\n')
    r_se = run([str(SWEAT), "generate", "scfg-embed", str(cfg_dir / "bad_sym_ext.scfg"), "-o", str(tmp / "sym_out.swt")])
    check("scfg-embed rejects symlinked @extends target",
          r_se.returncode != 0 and not (tmp / "sym_out.swt").exists(), r_se.stdout + r_se.stderr)

    # Large .scfg (> 4096 B .scfgb -> .rodata EMBED_SCFG_HEX path) compiles & loads cleanly
    big_lines = [f'k{i} "value_{i}_padding_bytes_0123456789"' for i in range(120)]
    (cfg_dir / "big.scfg").write_text("\n".join(big_lines) + "\n")
    big_proj = tmp / "big_embed_proj"
    (big_proj / "src").mkdir(parents=True)
    (big_proj / "sweat.scfg").write_text('package { name "big_embed"; version "0.1.0"; entry "src/main.swt" }\nlints { unsafe forbid }\n')
    r_bg = run([str(SWEAT), "generate", "scfg-embed", str(cfg_dir / "big.scfg"),
                "--module", "big_embed.cfg", "-o", str(big_proj / "src" / "cfg.swt")])
    check("scfg-embed > 4096 B uses EMBED_SCFG_HEX .rodata path",
          r_bg.returncode == 0 and "pub const EMBED_SCFG_HEX: String =" in (big_proj / "src" / "cfg.swt").read_text(),
          r_bg.stdout + r_bg.stderr)
    (big_proj / "src" / "main.swt").write_text(
        'module big_embed.main\nuse big_embed.cfg (load_embedded)\nfn main() -> Unit {}\n'
        'test "large baked scfgb loads cleanly" {\n'
        '  let t = load_embedded()\n'
        '  assert (t.get_str("k0") else "") == "value_0_padding_bytes_0123456789"\n'
        '  assert (t.get_str("k119") else "") == "value_119_padding_bytes_0123456789"\n'
        '}\n'
    )
    r_bt = run([str(SWEAT), "test", str(big_proj), "--no-cache", "--forbid-unsafe", "--check-leaks", "--human"])
    check("large baked .scfgb passes --forbid-unsafe --check-leaks",
          r_bt.returncode == 0, r_bt.stdout + r_bt.stderr)

    # Cyclic @extends
    (cfg_dir / "cyc_a.scfg").write_text('@extends "cyc_b.scfg"\na 1\n')
    (cfg_dir / "cyc_b.scfg").write_text('@extends "cyc_a.scfg"\nb 2\n')
    r_cyc = run([str(SWEAT), "generate", "scfg-embed", str(cfg_dir / "cyc_a.scfg"), "-o", str(tmp / "cyc.swt")])
    check("scfg-embed rejects cyclic @extends at build time",
          r_cyc.returncode != 0 and "cyclic" in (r_cyc.stdout + r_cyc.stderr).lower(),
          r_cyc.stdout + r_cyc.stderr)


def test_schema_codegen(tmp: Path) -> None:
    print("\n=== 4. Single-Source .scfg Schema Codegen (models/db/routes E2E) ===")
    schema_file = tmp / "users.scfg"
    schema_file.write_text(
        """// Single-source declarative schema
model "User" {
  id Int @pk;
  email String @unique where len >= 3;
  age Int where >= 0 && <= 150;
  active Bool
}

endpoint "GET /users" {
  model User
}
endpoint "GET /users/:id" {
  model User
}
endpoint "POST /users" {
  model User
}
endpoint "DELETE /users/:id" {
  model User
}
"""
    )

    proj = tmp / "schema_app"
    gen_dir = proj / "src" / "gen"
    (proj / "src").mkdir(parents=True)
    (proj / "sweat.scfg").write_text(
        'package { name "schema_app"; version "0.1.0"; entry "src/main.swt" }\nlints { unsafe forbid; unused_must_use deny }\n'
    )

    r_gen = run([str(SWEAT), "generate", "schema", str(schema_file), "--module", "schema_app.gen", "-o", str(gen_dir)])
    check("sweat generate schema succeeds",
          r_gen.returncode == 0
          and (gen_dir / "models.swt").is_file()
          and (gen_dir / "db.swt").is_file()
          and (gen_dir / "routes.swt").is_file(),
          r_gen.stdout + r_gen.stderr)

    for fname in ("models.swt", "db.swt", "routes.swt"):
        txt = (gen_dir / fname).read_text()
        check(f"generated {fname} starts with @forbid(unsafe)",
              "@forbid(unsafe)" in txt, txt[:200])

    r_check = run([str(SWEAT), "generate", "schema", str(schema_file), "--module", "schema_app.gen", "-o", str(gen_dir), "--check"])
    check("sweat generate schema --check passes when up to date",
          r_check.returncode == 0, r_check.stdout + r_check.stderr)

    (proj / "src" / "main.swt").write_text(
        r"""module schema_app.main

use std.io (println)
use std.json (parse_tape)
use std.scfg (parse)
use std.sqlite (Db)
use schema_app.gen.models (User)
use schema_app.gen.db (init_schema, user_insert, user_find_by_id, user_list, user_delete)
use schema_app.gen.routes (build_app)

fn main() io -> Unit {
  // 1. Validate User.from_scfg + where constraints
  let ok_scfg = "seed { id 10; email \"alice@example.com\"; age 30; active true }\n"
  let st = parse(ok_scfg) else { panic("scfg parse") }
  let u0 = User.from_scfg(st, "seed") else { panic("from_scfg failed") }
  assert u0.id == 10 && u0.email == "alice@example.com" && u0.age == 30 && u0.active

  let bad_scfg = "seed { id 11; email \"a\"; age -1; active true }\n"
  let bst = parse(bad_scfg) else { panic("bad scfg parse") }
  let bad_ok = match User.from_scfg(bst, "seed") { .ok(_) { true } .err(_) { false } }
  assert !bad_ok

  // 2. Validate User.from_json_tape + where constraints
  let jsrc = "{\"email\":\"bob@example.com\",\"age\":25,\"active\":true}"
  let jt = parse_tape(jsrc) else { panic("json parse") }
  let u1 = User.from_json_tape(jt, jt.root()) else { panic("from_json_tape failed") }
  assert u1.email == "bob@example.com" && u1.age == 25 && u1.active

  // 3. Real SQLite CRUD + SQL injection immunity via SafeSql
  let db = Db.open_memory() else { panic("db open") }
  init_schema(db) else { panic("init_schema") }
  let inj = User(id: 0, email: "'; DROP TABLE users; --@x.io", age: 40, active: false)
  let inj_id = user_insert(db, inj) else { panic("inj insert") }
  let found_inj = user_find_by_id(db, inj_id) else { panic("find inj") }
  match found_inj {
    .some(v) { assert v.email == "'; DROP TABLE users; --@x.io" && !v.active }
    .none { panic("missing injected row") }
  }
  let _ = user_delete(db, inj_id) else { panic("delete inj") }

  // 4. std.web.App zero-socket HTTP CRUD E2E
  let app = build_app(db)
  let h = app.test_get("/health")
  assert h.status == 200
  assert h.has_header("X-Content-Type-Options")

  let c_bad = app.test_post_json("/users", "{\"email\":\"bad@x.io\",\"age\":-5,\"active\":true}")
  assert c_bad.status == 400
  assert c_bad.body_text().contains("violates constraint")

  let c_ok = app.test_post_json("/users", "{\"email\":\"carol@example.com\",\"age\":29,\"active\":true}")
  assert c_ok.status == 201
  assert c_ok.body_text().contains("carol@example.com")

  let listed = app.test_get("/users")
  assert listed.status == 200
  assert listed.body_text().contains("carol@example.com")

  let users_now = user_list(db) else { panic("list") }
  assert users_now.len() == 1usize
  let cid = users_now[0usize].id
  let got = app.test_get("/users/" + String.from_int(cid))
  assert got.status == 200
  assert got.body_text().contains("carol@example.com")

  let empty_h: Map[String, String] = Map.empty()
  let del = app.test_request("DELETE", "/users/" + String.from_int(cid), empty_h, "")
  assert del.status == 200
  let gone = app.test_get("/users/" + String.from_int(cid))
  assert gone.status == 404

  db.close()
  println("SCHEMA_E2E_OK")
}
"""
    )

    r_tst = run([str(SWEAT), "test", str(proj), "--no-cache", "--forbid-unsafe", "--check-leaks", "--human"])
    check("generated schema modules pass sweat test --forbid-unsafe --check-leaks",
          r_tst.returncode == 0, r_tst.stdout + r_tst.stderr)

    exe = tmp / "schema_e2e_bin"
    r_bld = run([str(SWEAT), "build", str(proj), "--no-cache", "--forbid-unsafe", "-o", str(exe), "--human"])
    check("schema E2E app builds under --forbid-unsafe",
          r_bld.returncode == 0 and exe.is_file(), r_bld.stdout + r_bld.stderr)
    if exe.is_file():
        r_run = run([str(exe)])
        check("schema E2E executes SQLite CRUD + SafeSql SQLi immunity + std.web zero-socket routes",
              r_run.returncode == 0 and r_run.stdout.strip() == "SCHEMA_E2E_OK",
              r_run.stdout + r_run.stderr)


def test_mcp_parity(tmp: Path) -> None:
    print("\n=== 5. MCP Parity (sweat_generate_schema, sweat_sim, sweat_optimize, sweat.scfg) ===")
    ws = tmp / "mcp_ws"
    ws.mkdir()
    env = dict(os.environ, SWEAT_BIN=str(SWEAT), SWEAT_MCP_ROOT=str(ws), SWEAT_MCP_READ_ONLY="0")
    env.pop("SWEAT_MCP_EXEC", None)

    r_onb = run([str(MCP), "--call", "sweat_onboarding"], cwd=ws, env=env)
    check("sweat-mcp --call sweat_onboarding succeeds with 69 tools",
          r_onb.returncode == 0 and json.loads(r_onb.stdout)["server"]["visibleTools"] == 69,
          r_onb.stdout + r_onb.stderr)
    if r_onb.returncode == 0:
        ob = json.loads(r_onb.stdout)
        check("sweat_generate_schema classified in writes; sweat_sim & sweat_optimize in execution",
              "sweat_generate_schema" in ob["workflows"]["writes"]["tools"]
              and "sweat_sim" in ob["workflows"]["execution"]["tools"]
              and "sweat_optimize" in ob["workflows"]["execution"]["tools"])

    for tname in ("sweat_generate_schema", "sweat_sim", "sweat_optimize"):
        r_h = run([str(MCP), "--call", "sweat_tool_help", json.dumps({"name": tname})], cwd=ws, env=env)
        defn = json.loads(r_h.stdout) if r_h.returncode == 0 else {}
        check(f"sweat-mcp --call sweat_tool_help returns closed schema for {tname}",
              r_h.returncode == 0 and defn.get("name") == tname
              and defn.get("inputSchema", {}).get("additionalProperties") is False,
              r_h.stdout + r_h.stderr)

    # Generate schema via MCP --call
    sch = ws / "item.scfg"
    sch.write_text('model "Item" { id Int @pk; title String where len >= 1 }\nendpoint "GET /items" { model Item }\n')
    r_gs = run([str(MCP), "--call", "sweat_generate_schema",
                json.dumps({"path": "item.scfg", "out_dir": "gen_out", "module": "mcp_gen"})],
               cwd=ws, env=env)
    check("sweat-mcp --call sweat_generate_schema writes models/db/routes cleanly",
          r_gs.returncode == 0 and (ws / "gen_out" / "models.swt").is_file()
          and (ws / "gen_out" / "db.swt").is_file() and (ws / "gen_out" / "routes.swt").is_file(),
          r_gs.stdout + r_gs.stderr)

    r_gsc = run([str(MCP), "--call", "sweat_generate_schema",
                 json.dumps({"path": "item.scfg", "out_dir": "gen_out", "module": "mcp_gen", "check": True})],
                cwd=ws, env=env)
    check("sweat-mcp --call sweat_generate_schema check=true succeeds",
          r_gsc.returncode == 0, r_gsc.stdout + r_gsc.stderr)

    # Path escape rejected
    r_esc = run([str(MCP), "--call", "sweat_generate_schema",
                 json.dumps({"path": "item.scfg", "out_dir": "../escaped_dir"})],
                cwd=ws, env=env)
    check("sweat-mcp sweat_generate_schema rejects out_dir outside SWEAT_MCP_ROOT",
          r_esc.returncode != 0, r_esc.stdout + r_esc.stderr)

    # sweat_init with scfg=true + onboarding detection of sweat.scfg
    r_ini = run([str(MCP), "--call", "sweat_init",
                 json.dumps({"path": "scfg_svc", "template": "service", "scfg": True})],
                cwd=ws, env=env)
    check("sweat-mcp --call sweat_init scfg=true creates sweat.scfg project",
          r_ini.returncode == 0 and (ws / "scfg_svc" / "sweat.scfg").is_file(),
          r_ini.stdout + r_ini.stderr)
    if (ws / "scfg_svc").is_dir():
        r_onb2 = run([str(MCP), "--call", "sweat_onboarding"], cwd=ws / "scfg_svc", env=env)
        ob2 = json.loads(r_onb2.stdout) if r_onb2.returncode == 0 else {}
        check("sweat-mcp onboarding detects sweat.scfg package",
              r_onb2.returncode == 0 and ob2.get("project", {}).get("detected") is True,
              r_onb2.stdout + r_onb2.stderr)

    # Exec-gate checks for sweat_sim and sweat_optimize
    for tname in ("sweat_sim", "sweat_optimize"):
        r_ex = run([str(MCP), "--call", tname, json.dumps({"path": "scfg_svc"})], cwd=ws, env=env)
        check(f"sweat-mcp {tname} requires SWEAT_MCP_EXEC=1",
              r_ex.returncode != 0 and "SWEAT_MCP_EXEC=1" in (r_ex.stdout + r_ex.stderr),
              r_ex.stdout + r_ex.stderr)

    # Read-only mode hides all 3 new tools
    ro_env = dict(env, SWEAT_MCP_READ_ONLY="1")
    for tname in ("sweat_generate_schema", "sweat_sim", "sweat_optimize"):
        r_ro = run([str(MCP), "--call", tname, json.dumps({"path": "scfg_svc"})], cwd=ws, env=ro_env)
        check(f"sweat-mcp read-only mode hides {tname}",
              r_ro.returncode == 2 and "Unknown tool" in (r_ro.stdout + r_ro.stderr),
              r_ro.stdout + r_ro.stderr)


def test_audit_regressions(tmp: Path) -> None:
    print("\n=== 6. Security & Soundness Audit Regressions (#144) ===")
    aud = tmp / "audit144"
    aud.mkdir()

    # 1a. No Sweat {...} interpolation injection in schema where strings / error messages
    inj_sch = aud / "inj.scfg"
    inj_sch.write_text(
        'model "User" {\n'
        '  id Int @pk\n'
        '  secret String\n'
        '  email String where == "{self.secret}"\n'
        '}\n'
    )
    inj_proj = aud / "inj_proj"
    (inj_proj / "src").mkdir(parents=True)
    (inj_proj / "sweat.scfg").write_text('package { name "inj_proj"; version "0.1.0"; src "src" }\nlints { unsafe forbid }\n')
    r_inj_gen = run([str(SWEAT), "generate", "schema", str(inj_sch), "--module", "inj_proj", "-o", str(inj_proj / "src")])
    check("1a. schema where string with {self.secret} generates raw literal",
          r_inj_gen.returncode == 0 and 'r#"{self.secret}"#' in (inj_proj / "src" / "models.swt").read_text(),
          r_inj_gen.stdout + r_inj_gen.stderr)
    (inj_proj / "src" / "main.swt").write_text(
        "@forbid(unsafe)\nmodule inj_proj.main\n"
        "use std.io (println)\n"
        "use inj_proj.models (User)\n"
        "fn main() io {\n"
        "  let u1 = User(id: 1, secret: \"MY_API_KEY_999\", email: \"MY_API_KEY_999\")\n"
        "  match u1.validate() {\n"
        "    .ok(_) { println(\"LEAKED_MATCH\") }\n"
        "    .err(msg) {\n"
        "      if msg.contains(\"MY_API_KEY_999\") { println(\"LEAKED_ERR\") }\n"
        "      else { println(\"SAFE_ERR\") }\n"
        "    }\n"
        "  }\n"
        "  let u2 = User(id: 2, secret: \"MY_API_KEY_999\", email: r#\"{self.secret}\"#)\n"
        "  match u2.validate() {\n"
        "    .ok(_) { println(\"LITERAL_MATCH_OK\") }\n"
        "    .err(_) { println(\"LITERAL_FAIL\") }\n"
        "  }\n"
        "}\n"
    )
    inj_bin = aud / "inj_bin"
    r_inj_b = run([str(SWEAT), "build", str(inj_proj), "--forbid-unsafe", "--no-cache", "-o", str(inj_bin)])
    r_inj_r = run([str(inj_bin)]) if r_inj_b.returncode == 0 else None
    check("1a. generated validate() never interpolates {self.secret} in comparison or error",
          r_inj_b.returncode == 0 and r_inj_r is not None and r_inj_r.returncode == 0
          and "SAFE_ERR" in r_inj_r.stdout and "LITERAL_MATCH_OK" in r_inj_r.stdout
          and "LEAKED" not in r_inj_r.stdout,
          (r_inj_b.stdout + r_inj_b.stderr) + (r_inj_r.stdout if r_inj_r else ""))

    # 1b. Endpoint path rejects {ident} interpolation injection
    bad_ep = aud / "bad_ep.scfg"
    bad_ep.write_text('model "User" { id Int @pk }\nendpoint "GET /users/{app}" { model User }\n')
    r_bep = run([str(SWEAT), "generate", "schema", str(bad_ep)])
    check("1b. schema rejects {ident} in endpoint path", r_bep.returncode != 0, r_bep.stdout + r_bep.stderr)

    # 2. sweat-mcp checked_path enforces sweat.scfg src confinement and workspace rejection
    mcp_ws = aud / "mcp_confine"
    mcp_ws.mkdir()
    esc_pkg = mcp_ws / "esc_pkg"
    (esc_pkg / "src").mkdir(parents=True)
    (esc_pkg / "sweat.scfg").write_text('package { name "esc"; version "0.1.0"; src "../../outside_secret" }\n')
    (esc_pkg / "src" / "main.swt").write_text("module esc\nfn main() {}\n")
    ws_pkg = mcp_ws / "ws_pkg"
    ws_pkg.mkdir()
    (ws_pkg / "sweat.scfg").write_text('workspace { members ["crates/*"] }\n')
    env_mcp = dict(os.environ, SWEAT_COMPILER=str(SWEAT), SWEAT_MCP_ROOT=str(mcp_ws))
    r_m_esc = run([str(MCP), "--call", "sweat_build", json.dumps({"path": "esc_pkg"})], cwd=mcp_ws, env=env_mcp)
    check("2a. sweat-mcp checked_path blocks escaping package.src in sweat.scfg",
          r_m_esc.returncode != 0 and "escapes package root" in (r_m_esc.stdout + r_m_esc.stderr),
          r_m_esc.stdout + r_m_esc.stderr)
    r_m_ws = run([str(MCP), "--call", "sweat_test", json.dumps({"path": "ws_pkg", "list": True})], cwd=mcp_ws, env=env_mcp)
    check("2b. sweat-mcp checked_path blocks workspace sweat.scfg on package_only tools",
          r_m_ws.returncode != 0 and "individual package" in (r_m_ws.stdout + r_m_ws.stderr),
          r_m_ws.stdout + r_m_ws.stderr)

    # 3a. @extends exponential diamond bomb blocked by cumulative load cap (64)
    dia = aud / "diamond"
    dia.mkdir()
    (dia / "l0.scfg").write_text("v 1\n")
    for lvl in range(1, 13):
        prev = f"l{lvl - 1}.scfg"
        (dia / f"l{lvl}.scfg").write_text(f'@extends ["{prev}", "{prev}"]\nk{lvl} {lvl}\n')
    r_dia = run([str(SWEAT), "generate", "scfg-embed", str(dia / "l12.scfg")])
    check("3a. scfg-embed rejects 12-level @extends diamond bomb",
          r_dia.returncode != 0 and "limit" in (r_dia.stdout + r_dia.stderr).lower(),
          r_dia.stdout + r_dia.stderr)

    # 3b. @ref string-amplification >16 MiB bomb blocked at bake time
    amp = aud / "amp.scfg"
    big_s = "A" * 100000
    amp_lines = [f'big "{big_s}"'] + [f"r{i} @big" for i in range(200)]
    amp.write_text("\n".join(amp_lines) + "\n")
    r_amp = run([str(SWEAT), "generate", "scfg-embed", str(amp)])
    check("3b. scfg-embed rejects >16 MiB @ref amplification bomb at bake time",
          r_amp.returncode != 0 and "16 MiB" in (r_amp.stdout + r_amp.stderr),
          r_amp.stdout + r_amp.stderr)

    # 4a. sweat-mcp sweat_generate_schema rejects symlink input and nonexistent/../link_dir out_dir
    sym_ws = aud / "mcp_sym"
    sym_ws.mkdir()
    real_sch = sym_ws / "real.scfg"
    real_sch.write_text('model "Item" { id Int @pk }\n')
    (sym_ws / "link.scfg").symlink_to(real_sch)
    victim_dir = aud / "victim_dir"
    victim_dir.mkdir()
    (sym_ws / "link_dir").symlink_to(victim_dir)
    env_sym = dict(os.environ, SWEAT_COMPILER=str(SWEAT), SWEAT_MCP_ROOT=str(sym_ws))
    r_ms1 = run([str(MCP), "--call", "sweat_generate_schema",
                 json.dumps({"path": "link.scfg", "out_dir": "out1"})], cwd=sym_ws, env=env_sym)
    check("4a. sweat-mcp sweat_generate_schema rejects symlinked schema input",
          r_ms1.returncode != 0 and not (sym_ws / "out1").exists(), r_ms1.stdout + r_ms1.stderr)
    r_ms2 = run([str(MCP), "--call", "sweat_generate_schema",
                 json.dumps({"path": "real.scfg", "out_dir": "nonexistent/../link_dir"})], cwd=sym_ws, env=env_sym)
    check("4b. sweat-mcp sweat_generate_schema rejects nonexistent/../link_dir out_dir",
          r_ms2.returncode != 0 and not (victim_dir / "models.swt").exists(), r_ms2.stdout + r_ms2.stderr)

    # 4c. CLI generate schema rejects ancestor symlink, nonexistent/../symlink, & avoids partial writes
    r_cli_anc = run([str(SWEAT), "generate", "schema", str(real_sch), "-o", str(sym_ws / "link_dir" / "escaped")])
    check("4c. CLI generate schema rejects ancestor symlink in -o",
          r_cli_anc.returncode != 0 and not (victim_dir / "escaped").exists(), r_cli_anc.stdout + r_cli_anc.stderr)
    r_cli_ne = run([str(SWEAT), "generate", "schema", str(real_sch), "-o", str(sym_ws / "nonexistent2" / ".." / "link_dir" / "escaped_nested")])
    check("4c2. CLI generate schema rejects nonexistent/../link_dir/escaped_nested without creating dirs",
          r_cli_ne.returncode != 0 and not (victim_dir / "escaped_nested").exists() and not (sym_ws / "nonexistent2").exists(),
          r_cli_ne.stdout + r_cli_ne.stderr)
    partial_dir = aud / "partial_dir"
    partial_dir.mkdir()
    (partial_dir / "routes.swt").write_text("// handwritten user file\nmodule x\n")
    r_part = run([str(SWEAT), "generate", "schema", str(real_sch), "-o", str(partial_dir)])
    check("4d. CLI generate schema does not partially write models.swt/db.swt when routes.swt is handwritten",
          r_part.returncode != 0 and not (partial_dir / "models.swt").exists() and not (partial_dir / "db.swt").exists(),
          r_part.stdout + r_part.stderr)
    # 4e. CLI generate scfg-embed rejects symlinked parent dir
    real_cfg_dir = aud / "real_cfg_dir"
    real_cfg_dir.mkdir()
    (real_cfg_dir / "c.scfg").write_text("a 1\n")
    (aud / "sym_cfg_dir").symlink_to(real_cfg_dir)
    r_emb_sym = run([str(SWEAT), "generate", "scfg-embed", str(aud / "sym_cfg_dir" / "c.scfg")])
    check("4e. CLI generate scfg-embed rejects symlinked parent directory",
          r_emb_sym.returncode != 0, r_emb_sym.stdout + r_emb_sym.stderr)

    # 5. Fail-closed manifests (fmt --check, path dep) and lockfile @extends hash
    bad_fmt = aud / "bad_fmt"
    (bad_fmt / "src").mkdir(parents=True)
    (bad_fmt / "sweat.scfg").write_text('@extends "../outside.scfg"\npackage { name "bf"; version "0.1.0"; src "src" }\n')
    (bad_fmt / "src" / "main.swt").write_text("module bf\nfn main() {}\n")
    r_fmt = run([str(SWEAT), "fmt", str(bad_fmt), "--check"])
    check("5a. sweat fmt --check fails closed on escaping @extends in sweat.scfg",
          r_fmt.returncode != 0, r_fmt.stdout + r_fmt.stderr)

    dep_root = aud / "dep_failclosed"
    (dep_root / "app" / "src").mkdir(parents=True)
    (dep_root / "baddep" / "src").mkdir(parents=True)
    (dep_root / "baddep" / "sweat.scfg").write_text(
        '@extends "../outside.scfg"\npackage { name "baddep"; version "0.1.0"; src "src" }\nlints { unsafe forbid }\n'
    )
    (dep_root / "baddep" / "src" / "lib.swt").write_text("module baddep\npub fn x() -> Int { 1 }\n")
    (dep_root / "app" / "sweat.scfg").write_text(
        'package { name "app"; version "0.1.0"; src "src" }\ndependencies { baddep "../baddep" }\n'
    )
    (dep_root / "app" / "src" / "main.swt").write_text("module app\nfn main() {}\n")
    r_dep_fc = run([str(SWEAT), "check", str(dep_root / "app"), "--no-cache"])
    check("5b. sweat check fails closed when path dep has invalid/escaping sweat.scfg",
          r_dep_fc.returncode != 0, r_dep_fc.stdout + r_dep_fc.stderr)

    lk_proj = aud / "lock_ext"
    (lk_proj / "src").mkdir(parents=True)
    (lk_proj / "base.scfg").write_text("lints { unsafe forbid }\n")
    (lk_proj / "sweat.scfg").write_text('@extends "base.scfg"\npackage { name "lk"; version "0.1.0"; src "src" }\n')
    (lk_proj / "src" / "main.swt").write_text("module lk\nfn main() {}\n")
    r_lk1 = run([str(SWEAT), "lock", str(lk_proj)])
    r_lk2 = run([str(SWEAT), "lock", str(lk_proj), "--check"])
    (lk_proj / "base.scfg").write_text("lints { unsafe allow }\n")
    r_lk3 = run([str(SWEAT), "lock", str(lk_proj), "--check"])
    check("5c. mutating @extends base.scfg invalidates sweat.lock --check",
          r_lk1.returncode == 0 and r_lk2.returncode == 0 and r_lk3.returncode != 0,
          f"lk1={r_lk1.returncode} lk2={r_lk2.returncode} lk3={r_lk3.returncode}")

    # 6. Schema codegen soundness (@pk type, snake/table collisions, typed where literals)
    for label, text in [
        ("non-Int/String @pk", 'model "BadPk" { flag Bool @pk; name String }\n'),
        ("case/snake collision", 'model "User" { id Int @pk }\nmodel "user" { id Int @pk }\n'),
        ("negative where len", 'model "M" { id Int @pk; s String where len >= -1 }\n'),
        ("float where len", 'model "M" { id Int @pk; s String where len >= 1.5 }\n'),
        ("string literal on Int where", 'model "M" { id Int @pk; n Int where == "abc" }\n'),
        ("ordered op on Bool where", 'model "M" { id Int @pk; b Bool where > false }\n'),
    ]:
        p = aud / f"bad_sch_{abs(hash(label))}.scfg"
        p.write_text(text)
        rc = run([str(SWEAT), "generate", "schema", str(p)])
        check(f"6. schema rejects {label}", rc.returncode != 0, rc.stdout + rc.stderr)

    # 7. embed.swt SCFG parity (list where, dotted block tag, multiline escapes, transitive @ref, NUL block keys, entry escape)
    list_w = aud / "list_where.scfg"
    list_w.write_text("servers [ { port 99999 where >= 1 && <= 65535 } ]\n")
    r_lw = run([str(SWEAT), "generate", "scfg-embed", str(list_w)])
    check("7a. scfg-embed enforces where constraints inside objects in lists",
          r_lw.returncode != 0, r_lw.stdout + r_lw.stderr)

    dot_blk = aud / "dot_blk.scfg"
    dot_blk.write_text('"my.svc" "api" { workers 999 where <= 10 }\n')
    r_db = run([str(SWEAT), "generate", "scfg-embed", str(dot_blk)])
    check("7b. scfg-embed enforces where constraints inside dotted named-block tags",
          r_db.returncode != 0, r_db.stdout + r_db.stderr)

    ml_ctrl = aud / "ml_ctrl.scfg"
    ml_ctrl.write_bytes(b'msg """hello\x01world"""\n')
    r_mlc = run([str(SWEAT), "generate", "scfg-embed", str(ml_ctrl)])
    check("7c. scfg-embed rejects unescaped control char in multiline string",
          r_mlc.returncode != 0, r_mlc.stdout + r_mlc.stderr)

    # Transitive @ref + multiline escape decoding + NUL-free block keys
    tr_dir = aud / "tr_proj"
    (tr_dir / "src").mkdir(parents=True)
    (tr_dir / "sweat.scfg").write_text('package { name "tr_proj"; version "0.1.0"; src "src" }\nlints { unsafe forbid }\n')
    (tr_dir / "tr.scfg").write_text(
        'a { x 42 }\n'
        'b @a\n'
        'c @b.x\n'
        'ml """line1\\nline2"""\n'
        '"p\\u0000q" "r" { v 1 }\n'
        '"p" "q\\u0000r" { v 2 }\n'
    )
    r_tr_gen = run([str(SWEAT), "generate", "scfg-embed", str(tr_dir / "tr.scfg"),
                    "--module", "tr_proj.cfg", "-o", str(tr_dir / "src" / "cfg.swt")])
    (tr_dir / "src" / "main.swt").write_text(
        "@forbid(unsafe)\nmodule tr_proj.main\nuse tr_proj.cfg (load_embedded)\n"
        "test \"transitive ref and multiline escapes\" {\n"
        "  let t = load_embedded()\n"
        "  assert (t.get_int(\"c\") else 0) == 42\n"
        "  assert (t.get_str(\"ml\") else \"\") == \"line1\\nline2\"\n"
        "}\n"
        "fn main() {}\n"
    )
    r_tr_t = run([str(SWEAT), "test", str(tr_dir), "--forbid-unsafe", "--check-leaks", "--no-cache"]) if r_tr_gen.returncode == 0 else None
    check("7d. scfg-embed resolves transitive @ref (@b.x), multiline escapes, and NUL-safe block pair keys",
          r_tr_gen.returncode == 0 and r_tr_t is not None and r_tr_t.returncode == 0,
          (r_tr_gen.stdout + r_tr_gen.stderr) + (r_tr_t.stdout + r_tr_t.stderr if r_tr_t else ""))

    abs_ent = aud / "abs_ent"
    (abs_ent / "src").mkdir(parents=True)
    (abs_ent / "sweat.scfg").write_text('package { name "ae"; version "0.1.0"; entry "/etc/passwd" }\n')
    (abs_ent / "src" / "main.swt").write_text("module ae\nfn main() {}\n")
    r_ae = run([str(SWEAT), "check", str(abs_ent), "--no-cache"])
    check("7e. sweat.scfg rejects absolute entry '/etc/passwd'",
          r_ae.returncode != 0, r_ae.stdout + r_ae.stderr)

    # 8. #155 follow-up regressions: multi-hop @ref chains, self-cycles, and package.workspace rejection
    hop_dir = aud / "hop_proj"
    (hop_dir / "src").mkdir(parents=True)
    (hop_dir / "sweat.scfg").write_text('package { name "hop_proj"; version "0.1.0"; src "src" }\nlints { unsafe forbid }\n')
    (hop_dir / "hops.scfg").write_text(
        's1 7\ns2 @s1\ns3 @s2\n'
        'a { x 42 }\nb @a\nc @b\nd @c.x\n'
    )
    r_hop_g = run([str(SWEAT), "generate", "scfg-embed", str(hop_dir / "hops.scfg"),
                   "--module", "hop_proj.cfg", "-o", str(hop_dir / "src" / "cfg.swt")])
    (hop_dir / "src" / "main.swt").write_text(
        "@forbid(unsafe)\nmodule hop_proj.main\nuse hop_proj.cfg (load_embedded)\n"
        "test \"multi-hop ref chains\" {\n"
        "  let t = load_embedded()\n"
        "  assert (t.get_int(\"s3\") else 0) == 7\n"
        "  assert (t.get_int(\"d\") else 0) == 42\n"
        "}\n"
        "fn main() {}\n"
    )
    r_hop_t = run([str(SWEAT), "test", str(hop_dir), "--forbid-unsafe", "--check-leaks", "--no-cache"]) if r_hop_g.returncode == 0 else None
    check("8a. scfg-embed resolves 2-hop scalar (b @a; c @b) and object-field (b @a; c @b; d @c.x) @ref chains",
          r_hop_g.returncode == 0 and r_hop_t is not None and r_hop_t.returncode == 0,
          (r_hop_g.stdout + r_hop_g.stderr) + (r_hop_t.stdout + r_hop_t.stderr if r_hop_t else ""))

    for cyc_name, cyc_src in [
        ("2-node cycle", "a @b\nb @a\n"),
        ("container self-cycle", "a { x @a }\n"),
        ("list self-cycle", "a [ @a ]\n"),
    ]:
        cp = aud / f"cyc_{abs(hash(cyc_name))}.scfg"
        cp.write_text(cyc_src)
        rc = run([str(SWEAT), "generate", "scfg-embed", str(cp)])
        check(f"8b. scfg-embed rejects {cyc_name}", rc.returncode != 0, rc.stdout + rc.stderr)

    sneaky_ws = mcp_ws / "ws_sneaky"
    sneaky_ws.mkdir()
    (sneaky_ws / "sweat.scfg").write_text('package { name "ws"; workspace { members ["crates/*"] } }\n')
    r_sneaky = run([str(MCP), "--call", "sweat_test", json.dumps({"path": "ws_sneaky", "list": True})],
                   cwd=mcp_ws, env=env_mcp)
    check("8c. sweat-mcp blocks package.workspace on package_only tools",
          r_sneaky.returncode != 0 and "individual package" in (r_sneaky.stdout + r_sneaky.stderr),
          r_sneaky.stdout + r_sneaky.stderr)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sweat_scfg_wave3_") as td:
        tmp = Path(td)
        test_sweat_scfg_manifest(tmp)
        test_init_scfg_and_templates(tmp)
        test_scfg_embed_baking(tmp)
        test_schema_codegen(tmp)
        test_mcp_parity(tmp)
        test_audit_regressions(tmp)
    print(f"\nSummary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
