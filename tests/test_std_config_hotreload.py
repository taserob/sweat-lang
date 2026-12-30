#!/usr/bin/env python3
"""Comprehensive tests for std.config and safe @forbid(unsafe) std.hotreload.HotPlugin[S].

Covers:
  1. std.config layered precedence (Defaults < TOML < .env < Env(prefix) < CLI),
     typed getters (str, int, int_range, u16, bool, duration_ms, list_str),
     single-pass multi-error Config.validate(rules), SecretBytes take_and_scrub +
     redacted() + constant-time eq + zeroize-on-drop, malformed input rejection,
     --forbid-unsafe, --check-leaks, and --max-allocs 0 on parse_duration_ms.
  2. std.hotreload.HotPlugin[S] compiled under @forbid(unsafe) + --forbid-unsafe:
     open, poll, reload, call_inout, call_inout_f64, call_inout_f64_int,
     call_inout_int, call_ref, generation tracking, live state preservation across
     v1 -> v2 reload, and rejection of layout mismatch, ABI signature change, and
     removed export while keeping v2 active.
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail[:1000]}")


def run_cmd(cmd, cwd=None, env=None, timeout=60):
    return subprocess.run(
        [str(x) for x in cmd],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def test_std_config(compiler: Path, td: Path) -> None:
    print("\n=== Section 1: std.config (Precedence, Typed Getters, Validate, SecretBytes) ===")

    cfg_dir = td / "cfg_fixture"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    toml_path = cfg_dir / "app.toml"
    dotenv_path = cfg_dir / ".env"
    scfg_base_path = cfg_dir / "base.scfg"
    scfg_app_path = cfg_dir / "app.scfg"

    scfg_base_path.write_text(
        """
defaults {
  timeout 15s where >= 100ms
  max_body 16mib where <= 128mib
  accent #58a6ff
}
server {
  host "base.scfg.internal"
  port 8081 where in 1..=65535
  workers 4
  debug false
}
""".strip()
        + "\n",
        encoding="utf-8",
    )

    scfg_app_path.write_text(
        """
@extends "base.scfg"
server {
  host "scfg.internal"
  timeout @defaults.timeout
  max_body @defaults.max_body
}
ui {
  accent @defaults.accent
}
tags [alpha, beta, gamma]
""".strip()
        + "\n",
        encoding="utf-8",
    )

    toml_path.write_text(
        """
host = "toml.internal"
port = 8081
workers = 4
debug = false
timeout = "15s"
tags = "alpha, beta, gamma"

[db]
host = "db.toml"
max_conns = 16
""".strip()
        + "\n",
        encoding="utf-8",
    )

    dotenv_path.write_text(
        """
# .env overrides TOML
APP_PORT=8082
APP_DEBUG=true
APP_TIMEOUT="2m"
APP_DB__HOST=db.dotenv
export APP_EXTRA="from-dotenv"
""".strip()
        + "\n",
        encoding="utf-8",
    )

    unit_src = f'''@forbid(unsafe)
module test_config_unit

use std.config (Config, ConfigBuilder, ConfigRule, ConfigError, SecretBytes, parse_duration_ms, parse_bytes_size)
use std.env (var_opt)
use std.cli (CliApp)

test "zero_alloc_parse_duration_ms" {{
  assert parse_duration_ms("250ms") == Option.some(250u64)
  assert parse_duration_ms("30s") == Option.some(30000u64)
  assert parse_duration_ms("2m") == Option.some(120000u64)
  assert parse_duration_ms("1h") == Option.some(3600000u64)
  assert parse_duration_ms("1d") == Option.some(86400000u64)
  assert parse_duration_ms("500") == Option.some(500u64)
  assert parse_duration_ms("").is_none()
  assert parse_duration_ms("10x").is_none()
  assert parse_duration_ms("abc").is_none()
  assert parse_bytes_size("512b") == Option.some(512u64)
  assert parse_bytes_size("16mib") == Option.some(16777216u64)
  assert parse_bytes_size("64kb") == Option.some(64000u64)
  assert parse_bytes_size("1024") == Option.some(1024u64)
  assert parse_bytes_size("bad").is_none()
}}

test "config_scfg_primary_with_extends_refs_and_typed_values" {{
  // 1. scfg_str with @ref, durations, byte sizes, colors, bools, ints, strings
  var bs = Config.builder()
  (inout bs).default("server.host", "default.local")
  (inout bs).scfg_str(r#"
defaults {{
  timeout 25s
  max_body 32mib
  accent #7ce8ff
}}
server {{
  host "inline.scfg"
  port 8443 where in 1..=65535
  tls true
  timeout @defaults.timeout
  max_body @defaults.max_body
}}
ui {{ accent @defaults.accent }}
"#)
  let cs = bs.build() else panic("scfg_str build failed")
  assert cs.str_or("server.host", "") == "inline.scfg"
  assert (cs.u16_or("server.port", 0u16) else panic("port")) == 8443u16
  assert (cs.bool_or("server.tls", false) else panic("tls"))
  assert (cs.duration_ms_or("server.timeout", 0u64) else panic("timeout")) == 25000u64
  assert (cs.bytes_size_or("server.max_body", 0u64) else panic("max_body")) == 33554432u64
  assert cs.color_hex("ui.accent").unwrap_or("") == "#7ce8ff"

  // 2. scfg_file + scfg_file_under with @extends + @ref + precedence < Env < CLI
  var bf = Config.builder()
  (inout bf).default("server.host", "default.local")
  (inout bf).scfg_file("{scfg_app_path}")
  let env_list: List[String] = ["APP_SERVER__PORT=9091"]
  (inout bf).env_entries("APP_", env_list)
  let cli_args: List[String] = ["app", "--server.workers=12"]
  (inout bf).cli_args(cli_args, true)
  let cf = bf.build() else panic("scfg_file build failed")
  assert cf.str_or("server.host", "") == "scfg.internal"
  assert (cf.u16_or("server.port", 0u16) else panic("port")) == 9091u16
  assert (cf.int_or("server.workers", 0) else panic("workers")) == 12
  assert (cf.duration_ms_or("server.timeout", 0u64) else panic("timeout")) == 15000u64
  assert (cf.bytes_size_or("server.max_body", 0u64) else panic("max_body")) == 16777216u64
  assert cf.color_hex("ui.accent").unwrap_or("") == "#58a6ff"
  let ts = cf.list_str("tags")
  assert ts.len() == 3usize && ts[0usize] == "alpha" && ts[2usize] == "gamma"

  // 3. Confined scfg_file_under succeeds for valid rel path and rejects traversal
  var bu = Config.builder()
  (inout bu).scfg_file_under("{cfg_dir}", "app.scfg")
  let cu = bu.build() else panic("scfg_file_under build failed")
  assert cu.str_or("server.host", "") == "scfg.internal"
  assert (cu.u16_or("server.port", 0u16) else panic("port")) == 8081u16

  var b_esc = Config.builder()
  (inout b_esc).scfg_file_under("{cfg_dir}", "../escape.scfg")
  assert b_esc.build().is_err()
}}

test "config_layered_precedence_and_typed_getters" {{
  var b = Config.builder()
  (inout b).default("host", "default.local")
  (inout b).default_int("port", 8080)
  (inout b).default_int("workers", 2)
  (inout b).default_bool("debug", false)
  (inout b).default("only_default", "kept")

  (inout b).toml_file_opt("{toml_path}")
  (inout b).dotenv_file_opt("{dotenv_path}")
  // Simulated env layer (overrides TOML and .env)
  let env_list: List[String] = [
    "APP_PORT=9090",
    "APP_DB__MAX_CONNS=32",
    "UNRELATED_KEY=ignored"
  ]
  (inout b).env_entries("APP_", env_list)
  // CLI layer (highest precedence)
  let argv: List[String] = [
    "myserver",
    "--port", "9443",
    "--db.host=db.cli",
    "--no-debug",
    "--feature-x"
  ]
  (inout b).cli_args(argv, true)

  let cfg = b.build() else panic("config build failed")
  assert cfg.str_or("only_default", "") == "kept"
  assert cfg.str_or("host", "") == "toml.internal"
  assert cfg.str_or("extra", "") == "from-dotenv"
  assert (cfg.u16_or("port", 0u16) else panic("port")) == 9443u16
  assert (cfg.int_or("workers", 0) else panic("workers")) == 4
  assert (cfg.int_range("workers", 1, 64, 1) else panic("range")) == 4
  assert (cfg.int_or("db.max_conns", 0) else panic("db.max_conns")) == 32
  assert cfg.str_or("db.host", "") == "db.cli"
  assert !(cfg.bool_or("debug", true) else panic("debug"))
  assert (cfg.bool_or("feature_x", false) else panic("feature_x"))
  assert (cfg.duration_ms_or("timeout", 0u64) else panic("timeout")) == 120000u64
  assert !cfg.has("unrelated_key")

  let tags = cfg.list_str("tags")
  assert tags.len() == 3usize
  assert tags[0usize] == "alpha" && tags[1usize] == "beta" && tags[2usize] == "gamma"

  // Validate passes on valid config
  let rules: List[ConfigRule] = [
    ConfigRule.required_str("host"),
    ConfigRule.port("port", true),
    ConfigRule.int_range("workers", 1, 128, true),
    ConfigRule.flag_bool("debug", true),
    ConfigRule.duration("timeout", true)
  ]
  match cfg.validate(rules) {{
    .ok(_) {{}}
    .err(e) {{ panic("unexpected validate failure: " + e.summary()) }}
  }}
}}

test "config_validate_collects_all_errors_in_one_pass" {{
  var b = Config.builder()
  (inout b).default("port", "70000")
  (inout b).default("workers", "999")
  (inout b).default("debug", "maybe")
  (inout b).default("timeout", "soon")
  let cfg = b.build() else panic("build")

  let rules: List[ConfigRule] = [
    ConfigRule.required_str("db.url"),
    ConfigRule.port("port", true),
    ConfigRule.int_range("workers", 1, 64, true),
    ConfigRule.flag_bool("debug", true),
    ConfigRule.duration("timeout", true),
    ConfigRule.required_secret("jwt_secret")
  ]
  match cfg.validate(rules) {{
    .ok(_) {{ panic("expected validate to fail") }}
    .err(e) {{
      assert e.errors.len() == 6usize
      let s = e.summary()
      assert s.contains("db.url")
      assert s.contains("port")
      assert s.contains("workers")
      assert s.contains("debug")
      assert s.contains("timeout")
      assert s.contains("jwt_secret")
    }}
  }}
}}

test "config_error_handling_and_cli_matches" {{
  // Malformed TOML fails build()
  var bad = Config.builder()
  (inout bad).toml_str("host = [unclosed")
  assert bad.build().is_err()

  // Out-of-range int_range and bad u16 fail typed getters
  var b2 = Config.builder()
  (inout b2).default("port", "0")
  (inout b2).default("n", "500")
  (inout b2).default("bad_int", "xyz")
  let c2 = b2.build() else panic("b2")
  assert c2.int_range("n", 1, 100, 10).is_err()
  assert c2.int("bad_int").is_err()
  assert c2.u16("port").is_ok()
  assert c2.require_str("missing").is_err()

  // CliMatches integration
  var cli = CliApp.new("demo", "demo app")
  (inout cli).option("listen", "l", "", "listen addr")
  (inout cli).flag("verbose", "v", "verbose")
  let argv: List[String] = ["--listen", "127.0.0.1:4000", "--verbose"]
  let m = cli.try_parse(argv) else panic("cli parse")
  var b3 = Config.builder()
  (inout b3).cli_option("listen", m, "listen")
  (inout b3).cli_flag("verbose", m, "verbose")
  let c3 = b3.build() else panic("b3")
  assert c3.str_or("listen", "") == "127.0.0.1:4000"
  assert (c3.bool_or("verbose", false) else panic("verbose"))
}}

test "config_secret_bytes_redaction_ct_eq_and_env_scrub" {{
  let s1 = SecretBytes.from_string("super-secret-token-42")
  let s2 = SecretBytes.from_string("super-secret-token-42")
  let s3 = SecretBytes.from_string("super-secret-token-99")
  assert s1.eq_secret(s2)
  assert !s1.eq_secret(s3)
  assert s1.redacted() == "[REDACTED:21B]"
  assert !s1.redacted().contains("super")
  assert s1.len() == 21usize
  // Scoped exposure & detached as_bytes() copy keep backing buffer RC==1
  s1.with_bytes(fn(bs: Bytes) -> Unit {{ assert bs.len() == 21usize }})
  let detached = s1.as_bytes()
  assert detached.len() == 21usize

  // Regression 1: env_prefix + secret() scrubs envp AND removes plaintext from Config.values
  var b = Config.builder()
  (inout b).mark_secret("marked_key")
  (inout b).env_prefix("SWCFG_")
  let cli_override: List[String] = ["app", "--cli_tok=from-cli-secret"]
  (inout b).cli_args(cli_override, true)
  var cfg = b.build() else panic("build secret cfg")
  // Marked secret never enters plaintext Config.values, yet validates as present!
  assert cfg.str("marked_key").is_none()
  let sec_rules: List[ConfigRule] = [ConfigRule.required_secret("marked_key")]
  assert cfg.validate(sec_rules).is_ok()
  let mk = (inout cfg).secret("marked_key") else panic("expected SWCFG_MARKED_KEY")
  assert mk.expose_str() == "marked-env-val"
  assert var_opt("SWCFG_MARKED_KEY").unwrap_or("") == ""

  // Even without mark_secret, secret() scrubs envp AND deletes plaintext from cfg.str()!
  let api_key = (inout cfg).secret("api_key") else panic("expected SWCFG_API_KEY")
  assert api_key.expose_str() == "s3cr3t-v4lue-999"
  assert api_key.redacted() == "[REDACTED:16B]"
  assert var_opt("SWCFG_API_KEY").unwrap_or("") == ""
  assert cfg.str("api_key").is_none()

  // Regression 2: Precedence Env < CLI obeyed by secret(), while still scrubbing envp & cfg.str()!
  let tok = (inout cfg).secret("cli_tok") else panic("expected cli_tok")
  assert tok.expose_str() == "from-cli-secret"
  assert var_opt("SWCFG_CLI_TOK").unwrap_or("") == ""
  assert cfg.str("cli_tok").is_none()
}}

fn main() {{}}
'''
    unit_path = td / "test_config_unit.swt"
    unit_path.write_text(unit_src, encoding="utf-8")

    env = os.environ.copy()
    env["SWCFG_API_KEY"] = "s3cr3t-v4lue-999"
    env["SWCFG_MARKED_KEY"] = "marked-env-val"
    env["SWCFG_CLI_TOK"] = "from-env-secret"

    r_all = run_cmd(
        [compiler, "test", unit_path, "--forbid-unsafe", "--check-leaks", "--report-allocs", "--no-cache", "--human"],
        env=env,
        timeout=120,
    )
    check(
        r_all.returncode == 0 and "6 passed" in r_all.stdout and "0 failed" in r_all.stdout,
        "std.config 6 inline tests (incl. std.scfg) pass under --forbid-unsafe --check-leaks --report-allocs",
        r_all.stdout + "\n" + r_all.stderr,
    )

    r_zero = run_cmd(
        [compiler, "test", unit_path, "--filter", "zero_alloc", "--max-allocs", "0", "--forbid-unsafe", "--check-leaks", "--no-cache", "--human"],
        env=env,
        timeout=120,
    )
    check(
        r_zero.returncode == 0 and "1 passed" in r_zero.stdout and "0 failed" in r_zero.stdout,
        "std.config parse_duration_ms passes --max-allocs 0 gate",
        r_zero.stdout + "\n" + r_zero.stderr,
    )

    # Regression: SecretBytes is a linear move-only resource struct (copying/aliasing rejected at compile time)
    move_err_swt = td / "secret_move_err.swt"
    move_err_swt.write_text(
        "@forbid(unsafe)\nmodule secret_move_err\nuse std.config (SecretBytes)\nfn take(x: SecretBytes) -> USize { x.len() }\nfn main() {\n  let s = SecretBytes.from_string(\"abc\")\n  let _ = take(s)\n  let _ = take(s)\n}\n",
        encoding="utf-8",
    )
    r_mv = run_cmd([compiler, "check", move_err_swt, "--forbid-unsafe", "--no-cache", "--human"], timeout=60)
    check(
        r_mv.returncode != 0,
        "std.config SecretBytes move-only resource rejects silent alias/copy at compile time",
        r_mv.stdout + r_mv.stderr,
    )


def test_hotplugin(compiler: Path, td: Path) -> None:
    print("\n=== Section 2: std.hotreload.HotPlugin[S] (@forbid(unsafe) Safe Wrapper) ===")
    plug_dir = td / "hotplugin_work"
    plug_dir.mkdir(parents=True, exist_ok=True)

    state_def = """
@repr(C)
struct SimState {
  ticks: Int
  pos: F64
  score: Int
}
"""

    plug_v1 = f"""
module plugin_v1
{state_def}
export "C" fn sweat_hot_layout() -> U64 {{ @layout_hash(SimState) }}

export "C" fn step_void(inout s: SimState) -> Unit {{
  s.ticks += 1
  s.pos += 1.0
}}

export "C" fn step_dt(inout s: SimState, dt: F64) -> Unit {{
  s.ticks += 1
  s.pos += dt * 2.0
}}

export "C" fn step_dt_score(inout s: SimState, dt: F64) -> Int {{
  s.ticks += 1
  s.pos += dt
  s.score += 10
  s.score
}}

export "C" fn step_bonus(inout s: SimState, bonus: Int) -> Int {{
  s.score += bonus
  s.score
}}

export "C" fn inspect_ro(ref s: SimState) -> Unit {{
  let _ = s.ticks
}}
"""

    plug_v2 = f"""
module plugin_v2
{state_def}
export "C" fn sweat_hot_layout() -> U64 {{ @layout_hash(SimState) }}

export "C" fn step_void(inout s: SimState) -> Unit {{
  s.ticks += 10
  s.pos += 10.0
}}

export "C" fn step_dt(inout s: SimState, dt: F64) -> Unit {{
  s.ticks += 2
  s.pos += dt * 5.0
}}

export "C" fn step_dt_score(inout s: SimState, dt: F64) -> Int {{
  s.ticks += 1
  s.pos += dt * 3.0
  s.score += 100
  s.score
}}

export "C" fn step_bonus(inout s: SimState, bonus: Int) -> Int {{
  s.score += bonus * 2
  s.score
}}

export "C" fn inspect_ro(ref s: SimState) -> Unit {{
  let _ = s.score
}}
"""

    # Bad layout: extra field changes @layout_hash
    plug_bad_layout = """
module plugin_bad_layout
@repr(C)
struct SimState {
  ticks: Int
  pos: F64
  score: Int
  extra: Int
}
export "C" fn sweat_hot_layout() -> U64 { @layout_hash(SimState) }
export "C" fn step_dt_score(inout s: SimState, dt: F64) -> Int {
  s.extra += 1
  s.score
}
"""

    # Bad ABI signature: step_dt_score takes extra Int param
    plug_bad_sig = f"""
module plugin_bad_sig
{state_def}
export "C" fn sweat_hot_layout() -> U64 {{ @layout_hash(SimState) }}
export "C" fn step_dt_score(inout s: SimState, dt: F64, extra: Int) -> Int {{
  s.score + extra
}}
"""

    # Removed export
    plug_removed = f"""
module plugin_removed
{state_def}
export "C" fn sweat_hot_layout() -> U64 {{ @layout_hash(SimState) }}
export "C" fn other_fn(inout s: SimState) -> Unit {{ s.ticks += 1 }}
"""

    so_paths = {}
    for tag, src in [
        ("v1", plug_v1),
        ("v2", plug_v2),
        ("bad_layout", plug_bad_layout),
        ("bad_sig", plug_bad_sig),
        ("removed", plug_removed),
    ]:
        p_swt = plug_dir / f"plug_{tag}.swt"
        p_so = plug_dir / f"plug_{tag}.so"
        p_swt.write_text(src, encoding="utf-8")
        r = run_cmd([compiler, "build", p_swt, "--dylib", "--no-cache", "-o", p_so], timeout=60)
        check(r.returncode == 0, f"build plugin {tag} --dylib", r.stderr)
        so_paths[tag] = p_so

    active_so = plug_dir / "active.so"
    active_so.write_bytes(so_paths["v1"].read_bytes())

    host_src = f'''@forbid(unsafe)
module hotplugin_host

use std.hotreload (HotPlugin)
use std.fs (atomic_write, read_bounded)
use std.io (println)
use std.rt (heap_live_count)
{state_def}

fn run_host() io fails IoError -> Unit {{
  var st = SimState(ticks: 0, pos: 0.0, score: 0)

  // Open all 5 typed call shapes from v1 using zero unsafe blocks!
  var p_void = HotPlugin.[SimState].open("{active_so}", "step_void")?
  var p_dt = HotPlugin.[SimState].open("{active_so}", "step_dt")?
  var p_score = HotPlugin.[SimState].open("{active_so}", "step_dt_score")?
  var p_bonus = HotPlugin.[SimState].open("{active_so}", "step_bonus")?
  var p_ro = HotPlugin.[SimState].open("{active_so}", "inspect_ro")?

  assert p_score.generation() == 1u64
  assert p_score.fn_name() == "step_dt_score"
  assert p_score.layout_hash() == @layout_hash(SimState)
  assert p_score.last_error().is_empty()

  // Initial v1 calls
  p_void.call_inout(inout st)?
  assert st.ticks == 1 && st.pos == 1.0
  p_dt.call_inout_f64(inout st, 0.5)?
  assert st.ticks == 2 && st.pos == 2.0
  let s1 = p_score.call_inout_f64_int(inout st, 1.5)?
  assert s1 == 10 && st.ticks == 3 && st.pos == 3.5 && st.score == 10
  let s2 = p_bonus.call_inout_int(inout st, 5)?
  assert s2 == 15 && st.score == 15
  p_ro.call_ref(st)?

  // Regression: ABI & mutability soundness under @forbid(unsafe)!
  // Calling call_ref on an `inout` export MUST fail (cannot mutate immutable ref!)
  let ticks_before = st.ticks
  assert p_void.call_ref(st).is_err()
  assert st.ticks == ticks_before
  // Calling call_inout (1-arg -> Unit) on a 2-arg -> Int export MUST fail!
  assert p_score.call_inout(inout st).is_err()
  // Calling call_inout on a `ref` export MUST fail!
  assert p_ro.call_inout(inout st).is_err()
  // Calling call_inout_int on an F64-arg export MUST fail!
  assert p_score.call_inout_int(inout st, 1).is_err()

  // Hot-swap active.so -> v2 and reload via poll() / reload()
  let v2_bytes = read_bounded("{so_paths['v2']}", 4194304usize)?
  atomic_write("{active_so}", v2_bytes)?
  let swapped = (inout p_score).poll()?
  assert swapped
  assert p_score.generation() == 2u64
  (inout p_bonus).reload()?
  assert p_bonus.generation() == 2u64

  // State preserved across reload; v2 logic active (+100 score, bonus*2)
  let s3 = p_score.call_inout_f64_int(inout st, 2.0)?
  assert s3 == 115 && st.ticks == 4 && st.pos == 9.5 && st.score == 115
  let s4 = p_bonus.call_inout_int(inout st, 7)?
  assert s4 == 129 && st.score == 129

  // Reject bad layout while preserving v2
  let bad_l = read_bounded("{so_paths['bad_layout']}", 4194304usize)?
  atomic_write("{active_so}", bad_l)?
  match (inout p_score).reload() {{
    .ok(_) {{ panic("bad_layout should have been rejected") }}
    .err(_) {{}}
  }}
  assert p_score.generation() == 2u64
  assert !p_score.last_error().is_empty()
  // v2 still runs cleanly!
  let s5 = p_score.call_inout_f64_int(inout st, 1.0)?
  assert s5 == 229 && st.score == 229

  // Reject changed ABI signature while preserving v2
  let bad_s = read_bounded("{so_paths['bad_sig']}", 4194304usize)?
  atomic_write("{active_so}", bad_s)?
  match (inout p_score).reload() {{
    .ok(_) {{ panic("bad_sig should have been rejected") }}
    .err(_) {{}}
  }}
  assert p_score.generation() == 2u64

  // Reject removed export while preserving v2
  let bad_r = read_bounded("{so_paths['removed']}", 4194304usize)?
  atomic_write("{active_so}", bad_r)?
  match (inout p_score).reload() {{
    .ok(_) {{ panic("removed export should have been rejected") }}
    .err(_) {{}}
  }}
  assert p_score.generation() == 2u64
  let s6 = p_score.call_inout_f64_int(inout st, 0.0)?
  assert s6 == 329 && st.score == 329
  println("HOTPLUGIN_OK=1")
}}

fn main() io {{
  match run_host() {{
    .ok(_) {{}}
    .err(e) {{ panic("hotplugin failed: " + e.message) }}
  }}
  if heap_live_count() == 0 {{
    println("HOTPLUGIN_LEAK_FREE=1")
  }} else {{
    panic("leaked heap blocks: " + heap_live_count().to_string())
  }}
}}
'''
    host_swt = plug_dir / "host.swt"
    host_bin = plug_dir / "host"
    host_swt.write_text(host_src, encoding="utf-8")

    r_b = run_cmd(
        [compiler, "build", host_swt, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "--human", "-o", host_bin],
        timeout=60,
    )
    check(
        r_b.returncode == 0,
        "HotPlugin[S] host compiles under @forbid(unsafe) + --forbid-unsafe",
        r_b.stdout + "\n" + r_b.stderr,
    )
    if r_b.returncode == 0:
        r_run = run_cmd([host_bin], timeout=30)
        check(
            r_run.returncode == 0 and "HOTPLUGIN_OK=1" in r_run.stdout and "HOTPLUGIN_LEAK_FREE=1" in r_run.stdout,
            "HotPlugin[S] loads, calls all 5 shapes, reloads v1->v2 preserving state, rejects bad layout/sig/export with 0 leaks",
            r_run.stdout + "\n" + r_run.stderr,
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"
    print(f"Testing std.config & std.hotreload.HotPlugin with: {compiler}")
    with tempfile.TemporaryDirectory(prefix="sweat_cfg_hot_") as tmp:
        td = Path(tmp)
        test_std_config(compiler, td)
        test_hotplugin(compiler, td)
    print(f"\n=== SUMMARY (test_std_config_hotreload): {PASS} passed, {FAIL} failed ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
