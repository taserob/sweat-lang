#!/usr/bin/env python3
"""Comprehensive end-to-end test suite for Tier 1:
  1. Multi-Crate Workspaces (glob expansion, dedup, topo order, sibling imports,
     inherited workspace lints & deps, build/check/test/fmt --workspace,
     path traversal & symlink & cycle rejection)
  2. Conditional Compilation & Feature Flags (@cfg feature/arch/os/all/any/not,
     --features, default features, optional deps, zero dead-code/unresolved errors)
  3. Compile-Time Safety Guardrails (forbid(unsafe) E1801 & deny(unused_must_use) E1802)
  4. AI-First Fast-Fix & Introspection (structured fix-its for typo, missing effects,
     let->var, must_use, inout; sweat fix + --dry-run + symlink O_NOFOLLOW rejection;
     sweat inspect --json on file & workspace; sweat explain E0801/E1801/E1802)
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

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


def run_cmd(cmd, cwd=None, timeout=20):
    return subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def write_text(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def parse_jsonl(txt):
    res = []
    for line in txt.splitlines():
        line = line.strip()
        if line.startswith("{"):
            res.append(json.loads(line))
    return res


def test_workspaces(td):
    print("=== 1. Multi-Crate Workspaces (Globs, Sibling Imports, Topo Order, Lints, Security) ===")
    ws = os.path.join(td, "os_ws")
    os.makedirs(ws)

    # Root sweat.json with explicit member + wildcard glob `crates/*` (tests dedup + expansion!)
    # + workspace lints + workspace dependencies
    write_text(
        os.path.join(ws, "sweat.json"),
        json.dumps(
            {
                "workspace": {
                    "members": ["crates/core", "crates/*"],
                    "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
                    "dependencies": {
                        "ext_math": {"path": "vendor/ext_math"},
                    },
                }
            },
            indent=2,
        ),
    )

    # Vendor external dependency inherited via workspace.dependencies
    write_text(
        os.path.join(ws, "vendor", "ext_math", "sweat.json"),
        json.dumps({"name": "ext_math", "version": "0.1.0", "src": "src"}),
    )
    write_text(
        os.path.join(ws, "vendor", "ext_math", "src", "lib.swt"),
        "module ext_math\n\npub fn square(n: Int) -> Int {\n  n * n\n}\n",
    )

    # Member 1: crates/core (leaf lib)
    write_text(
        os.path.join(ws, "crates", "core", "sweat.json"),
        json.dumps({"name": "core", "version": "0.1.0", "src": "src"}),
    )
    write_text(
        os.path.join(ws, "crates", "core", "src", "lib.swt"),
        """module core

pub struct Token {
  pub id: Int
}

pub fn make_token(x: Int) -> Token {
  Token(id: x + 10)
}

test "core_token" {
  let t = make_token(5)
  assert t.id == 15
}
""",
    )

    # Member 2: crates/hal (depends on sibling `core` via workspace: true & `ext_math` via workspace: true)
    write_text(
        os.path.join(ws, "crates", "hal", "sweat.json"),
        json.dumps(
            {
                "name": "hal",
                "version": "0.1.0",
                "src": "src",
                "dependencies": {
                    "core": {"workspace": True},
                    "ext_math": {"workspace": True},
                },
            }
        ),
    )
    write_text(
        os.path.join(ws, "crates", "hal", "src", "lib.swt"),
        """module hal

use core (Token, make_token)
use ext_math (square)

pub fn boot_score(seed: Int) -> Int {
  let t: Token = make_token(seed)
  square(t.id)
}

test "hal_boot_score" {
  assert boot_score(2) == 144
}
""",
    )

    # Member 3: crates/app (binary depending on sibling `hal` and `core`)
    write_text(
        os.path.join(ws, "crates", "app", "sweat.json"),
        json.dumps(
            {
                "name": "app",
                "version": "0.1.0",
                "src": "src",
                "dependencies": {
                    "core": {"path": "../core"},
                    "hal": {"workspace": True},
                },
            }
        ),
    )
    write_text(
        os.path.join(ws, "crates", "app", "src", "main.swt"),
        """module app.main

use std.io (println)
use core (make_token)
use hal (boot_score)

fn main() io -> Unit {
  let t = make_token(3)
  let s = boot_score(3)
  println("tok=" + String.from_int(t.id) + " score=" + String.from_int(s))
}

test "app_integration" {
  assert boot_score(3) == 169
}
""",
    )

    # 1a. sweat check --workspace
    rc = run_cmd([SWEAT, "check", ws, "--workspace", "--human"])
    check(rc.returncode == 0, "sweat check --workspace passes on 3-crate workspace", rc.stderr)

    # 1b. sweat build --workspace produces runnable app binary
    rb = run_cmd([SWEAT, "build", ws, "--workspace", "--human"])
    app_bin = os.path.join(ws, "crates", "app", ".sweat", "app")
    check(rb.returncode == 0 and os.path.isfile(app_bin), "sweat build --workspace compiles app binary", rb.stderr)
    if os.path.isfile(app_bin):
        ra = run_cmd([app_bin])
        check(
            ra.returncode == 0 and ra.stdout.strip() == "tok=13 score=169",
            "workspace-built binary executes with sibling + workspace.dependencies",
            f"rc={ra.returncode} out={ra.stdout!r} err={ra.stderr!r}",
        )

    # 1c. sweat test --workspace runs tests across core, hal, and app
    rt = run_cmd([SWEAT, "test", ws, "--workspace", "--human"])
    check(
        rt.returncode == 0
        and "core_token" in rt.stdout
        and "hal_boot_score" in rt.stdout
        and "app_integration" in rt.stdout,
        "sweat test --workspace executes tests across all 3 crates",
        rt.stdout + rt.stderr,
    )

    lcov_path = os.path.join(td, "workspace.lcov")
    coverage = run_cmd([SWEAT, "test", ws, "--workspace", "--coverage-lcov", lcov_path])
    report = ""
    if os.path.isfile(lcov_path):
        with open(lcov_path, encoding="utf-8") as file:
            report = file.read()
    names = {line[3:] for line in report.splitlines() if line.startswith("TN:")}
    check(coverage.returncode == 0 and names == {"core", "hal", "app"} and "DA:" in report,
          "workspace LCOV includes records from every member", coverage.stderr or str(names))

    # 1d. sweat fmt --workspace --check and sweat fmt --workspace
    unfmt_f = os.path.join(ws, "crates", "core", "src", "lib.swt")
    orig_core = open(unfmt_f, encoding="utf-8").read()
    write_text(unfmt_f, orig_core.replace("Token(id: x + 10)", "Token(id: x + 10);"))
    rf_chk1 = run_cmd([SWEAT, "fmt", ws, "--workspace", "--check", "--human"])
    check(rf_chk1.returncode != 0 and "E0700" in rf_chk1.stderr, "sweat fmt --workspace --check catches unformatted member", rf_chk1.stderr)
    rf_fix = run_cmd([SWEAT, "fmt", ws, "--workspace", "--human"])
    rf_chk2 = run_cmd([SWEAT, "fmt", ws, "--workspace", "--check", "--human"])
    check(rf_fix.returncode == 0 and rf_chk2.returncode == 0, "sweat fmt --workspace formats member canonically", rf_fix.stderr + rf_chk2.stderr)

    # 1e. Inherited workspace lints: forbid(unsafe) & deny(unused_must_use)
    bad_uns_f = os.path.join(ws, "crates", "core", "src", "bad_uns.swt")
    write_text(
        bad_uns_f,
        "module core.bad_uns\n\npub fn nope() -> Int {\n  unsafe {\n    let _ = std.rt.ptr_from_int(0usize)\n  }\n  0\n}\n",
    )
    ru_ws = run_cmd([SWEAT, "check", ws, "--workspace", "--json"])
    ru_one = run_cmd([SWEAT, "check", os.path.join(ws, "crates", "core"), "--json"])
    check(
        ru_ws.returncode != 0 and any(d["code"] == "E1801" for d in parse_jsonl(ru_ws.stderr)),
        "workspace.lints forbid(unsafe) enforced in --workspace check (E1801)",
        ru_ws.stderr,
    )
    check(
        ru_one.returncode != 0 and any(d["code"] == "E1801" for d in parse_jsonl(ru_one.stderr)),
        "workspace.lints forbid(unsafe) inherited when checking single member crate",
        ru_one.stderr,
    )
    os.remove(bad_uns_f)

    bad_mu_f = os.path.join(ws, "crates", "core", "src", "bad_mu.swt")
    write_text(
        bad_mu_f,
        """module core.bad_mu

fn maybe() -> Option[Int] {
  Option.some(1)
}

pub fn drop_it() -> Unit {
  maybe()
}
""",
    )
    rmu = run_cmd([SWEAT, "check", ws, "--workspace", "--json"])
    rmu_ds = parse_jsonl(rmu.stderr)
    check(
        rmu.returncode != 0
        and any(d["code"] == "E1802" and len(d["fixes"]) == 1 for d in rmu_ds),
        "workspace.lints deny(unused_must_use) enforced on discarded Option (E1802 + auto-fix)",
        rmu.stderr,
    )
    os.remove(bad_mu_f)

    # 1f. Security: reject path traversal (`..`) and absolute path in workspace.members
    for label, bad_pat in [("dotdot", "../escape"), ("nested_dotdot", "crates/../escape"), ("abs_path", "/tmp/evil")]:
        bws = os.path.join(td, f"bad_ws_{label}")
        write_text(os.path.join(bws, "sweat.json"), json.dumps({"workspace": {"members": [bad_pat]}}))
        rbw = run_cmd([SWEAT, "check", bws, "--workspace", "--human"])
        check(rbw.returncode != 0 and "rejected unsafe workspace member" in rbw.stderr, f"workspace rejects path traversal ({label})", rbw.stderr)

    # 1g. Security: reject symlink member directory
    sws = os.path.join(td, "sym_ws")
    os.makedirs(os.path.join(sws, "crates"))
    ext_target = os.path.join(td, "outside_crate")
    write_text(os.path.join(ext_target, "sweat.json"), json.dumps({"name": "outside", "version": "0.1.0", "src": "src"}))
    write_text(os.path.join(ext_target, "src", "lib.swt"), "module outside\npub fn x() -> Int { 1 }\n")
    os.symlink(ext_target, os.path.join(sws, "crates", "linked"))
    write_text(os.path.join(sws, "sweat.json"), json.dumps({"workspace": {"members": ["crates/linked"]}}))
    rsw = run_cmd([SWEAT, "check", sws, "--workspace", "--human"])
    check(rsw.returncode != 0 and "symlink" in rsw.stderr, "workspace rejects symlink member directory", rsw.stderr)

    # 1h. Cyclic workspace dependency rejected cleanly
    cws = os.path.join(td, "cyc_ws")
    write_text(os.path.join(cws, "sweat.json"), json.dumps({"workspace": {"members": ["crates/*"]}}))
    write_text(os.path.join(cws, "crates", "a", "sweat.json"), json.dumps({"name": "a", "src": "src", "dependencies": {"b": {"workspace": True}}}))
    write_text(os.path.join(cws, "crates", "a", "src", "lib.swt"), "module a\npub fn fa() -> Int { 1 }\n")
    write_text(os.path.join(cws, "crates", "b", "sweat.json"), json.dumps({"name": "b", "src": "src", "dependencies": {"a": {"workspace": True}}}))
    write_text(os.path.join(cws, "crates", "b", "src", "lib.swt"), "module b\npub fn fb() -> Int { 2 }\n")
    rcyc = run_cmd([SWEAT, "check", cws, "--workspace", "--human"])
    check(rcyc.returncode != 0 and "cyclic" in rcyc.stderr, "workspace rejects cyclic member dependencies", rcyc.stderr)

    return ws


def test_cfg_and_features(td):
    print("\n=== 2. Conditional Compilation (`@cfg(...)`) & Feature Flags (`--features`) ===")
    pkg = os.path.join(td, "cfg_pkg")
    dep_gpu = os.path.join(td, "dep_gpu")

    write_text(os.path.join(dep_gpu, "sweat.json"), json.dumps({"name": "dep_gpu", "version": "0.1.0", "src": "src"}))
    write_text(os.path.join(dep_gpu, "src", "lib.swt"), "module dep_gpu\n\npub fn gpu_magic() -> Int {\n  777\n}\n")

    write_text(
        os.path.join(pkg, "sweat.json"),
        json.dumps(
            {
                "name": "cfg_pkg",
                "version": "0.1.0",
                "src": "src",
                "features": {
                    "default": ["basic"],
                    "basic": [],
                    "drm": ["dep_gpu", "kms"],
                    "kms": [],
                },
                "dependencies": {
                    "dep_gpu": {"path": "../dep_gpu", "optional": True},
                },
            },
            indent=2,
        ),
    )

    write_text(
        os.path.join(pkg, "src", "main.swt"),
        """module cfg_pkg.main

use std.io (println)
@cfg(feature = "drm")
use dep_gpu (gpu_magic)
@cfg(feature = "never_enabled")
use totally_missing_mod (nonexistent_sym)

@cfg(feature = "never_enabled")
struct GhostType {
  bad: NonexistentType
}

@cfg(feature = "never_enabled")
extern "C" {
  fn missing_c_fn() -> Int
}

@cfg(feature = "never_enabled")
fn dead_fn() -> NonexistentType {
  nonexistent_macro!(123)
}

@cfg(feature = "drm")
const MODE_TAG: Int = 100

@cfg(not(feature = "drm"))
const MODE_TAG: Int = 1

@cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))
fn platform_ok() -> Int {
  10
}

@cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))
fn platform_ok() -> Int {
  20
}

struct Device {
  pub id: Int
  @cfg(feature = "drm")
  pub vram: Int
  @cfg(feature = "drm")
  pub fn score(ref self) -> Int {
    self.id + self.vram + gpu_magic()
  }
  @cfg(not(feature = "drm"))
  pub fn score(ref self) -> Int {
    self.id
  }
}

@cfg(feature = "basic")
fn basic_bonus() -> Int {
  5
}

@cfg(not(feature = "basic"))
fn basic_bonus() -> Int {
  0
}

@cfg(feature = "drm")
fn make_dev() -> Device {
  Device(id: 1, vram: 22)
}

@cfg(not(feature = "drm"))
fn make_dev() -> Device {
  Device(id: 2)
}

fn main() io -> Unit {
  let d = make_dev()
  let total = MODE_TAG + platform_ok() + basic_bonus() + d.score()
  println("total=" + String.from_int(total))
}
""",
    )

    # 2a. Default features (`basic` on, `drm` off): 1 + 10 + 5 + 2 = 18
    bin_def = os.path.join(td, "cfg_def")
    b1 = run_cmd([SWEAT, "build", pkg, "-o", bin_def, "--human"])
    check(b1.returncode == 0, "@cfg compiles cleanly with default features (disabled items stripped)", b1.stderr)
    r1 = run_cmd([bin_def])
    check(r1.returncode == 0 and r1.stdout.strip() == "total=18", "default features runtime output == 18", f"rc={r1.returncode} out={r1.stdout!r}")

    # 2b. `--features drm`: enables `drm`, transitive `kms`, optional dep `dep_gpu`, struct field `vram`, method `score`: 100 + 10 + 5 + (1+22+777) = 915
    bin_drm = os.path.join(td, "cfg_drm")
    b2 = run_cmd([SWEAT, "build", pkg, "--features", "drm", "-o", bin_drm, "--human"])
    check(b2.returncode == 0, "@cfg compiles cleanly with `--features drm` + optional dep", b2.stderr)
    r2 = run_cmd([bin_drm])
    check(r2.returncode == 0 and r2.stdout.strip() == "total=915", "`--features drm` runtime output == 915", f"rc={r2.returncode} out={r2.stdout!r}")

    # 2c. `--no-default-features --features=drm`: `basic` off (0): 100 + 10 + 0 + 800 = 910
    bin_nod = os.path.join(td, "cfg_nod")
    b3 = run_cmd([SWEAT, "build", pkg, "--no-default-features", "--features=drm", "-o", bin_nod, "--human"])
    check(b3.returncode == 0, "@cfg compiles with `--no-default-features --features=drm`", b3.stderr)
    r3 = run_cmd([bin_nod])
    check(r3.returncode == 0 and r3.stdout.strip() == "total=910", "`--no-default-features --features=drm` runtime output == 910", f"rc={r3.returncode} out={r3.stdout!r}")

    # 2e. @cfg on enum, trait, impl, impl method, and test
    cfg_more = os.path.join(td, "cfg_items.swt")
    write_text(
        cfg_more,
        """module cfg_items

@cfg(feature = "extra")
enum ExtraKind {
  Alpha
  @cfg(feature = "beta")
  Beta
}

@cfg(not(feature = "extra"))
enum ExtraKind {
  OnlyOne
}

@cfg(feature = "extra")
trait Ping {
  fn ping(ref self) -> Int
}

struct Node {
  v: Int
}

@cfg(feature = "extra")
impl Ping for Node {
  fn ping(ref self) -> Int {
    self.v + 1
  }
}

impl Node {
  @cfg(feature = "extra")
  pub fn val_ex(ref self) -> Int {
    self.ping()
  }
  @cfg(not(feature = "extra"))
  pub fn val_ex(ref self) -> Int {
    self.v
  }
}

@cfg(feature = "extra")
test "only_extra_test" {
  let n = Node(v: 41)
  let _k = ExtraKind.Alpha
  assert n.val_ex() == 42
}

@cfg(not(feature = "extra"))
test "default_only_test" {
  let n = Node(v: 7)
  let _k = ExtraKind.OnlyOne
  assert n.val_ex() == 7
}
""",
    )
    rt_def = run_cmd([SWEAT, "test", cfg_more, "--human"])
    rt_ex = run_cmd([SWEAT, "test", cfg_more, "--features", "extra", "--human"])
    check(
        rt_def.returncode == 0 and "default_only_test" in rt_def.stdout and "only_extra_test" not in rt_def.stdout,
        "@cfg strips disabled enum/trait/impl/method/test cleanly (default)",
        rt_def.stdout + rt_def.stderr,
    )
    check(
        rt_ex.returncode == 0 and "only_extra_test" in rt_ex.stdout and "default_only_test" not in rt_ex.stdout,
        "@cfg activates enum/trait/impl/method/test with `--features extra`",
        rt_ex.stdout + rt_ex.stderr,
    )

    # 2d. Target arch & OS selection across all 6 target triples
    tgt_f = os.path.join(td, "cfg_targets.swt")
    write_text(
        tgt_f,
        """module cfg_targets

@cfg(all(target_arch = "x86_64", target_os = "linux"))
pub fn which() -> Int { 1 }

@cfg(all(target_arch = "aarch64", target_os = "linux"))
pub fn which() -> Int { 2 }

@cfg(all(target_arch = "aarch64", target_os = "macos"))
pub fn which() -> Int { 3 }

@cfg(all(target_arch = "x86_64", target_os = "windows"))
pub fn which() -> Int { 4 }

@cfg(all(target_arch = "x86_64", target_os = "uefi"))
pub fn which() -> Int { 5 }

@cfg(all(target_arch = "wasm32", target_os = "none"))
pub fn which() -> Int { 6 }

@cfg(all(target_arch = "x86_64", target_os = "none"))
pub fn which() -> Int { 7 }

pub fn main() -> Unit {
  let _ = which()
}
""",
    )
    for label, extra in [
        ("x86_64-linux", ["--target", "x86_64-linux"]),
        ("aarch64-linux", ["--target", "aarch64-linux"]),
        ("macos-aarch64", ["--target", "macos-aarch64"]),
        ("windows-x64", ["--target", "windows-x64"]),
        ("uefi-x64", ["--target", "uefi-x64"]),
        ("wasm32", ["--target", "wasm32"]),
        ("x86_64-none (freestanding)", ["--freestanding"]),
    ]:
        rc = run_cmd([SWEAT, "check", tgt_f, "--human"] + extra)
        check(rc.returncode == 0, f"@cfg target_arch/target_os selects unique definition for {label}", rc.stderr)


def test_safety_guardrails(td):
    print("\n=== 3. Compile-Time Safety Guardrails (`forbid(unsafe)` E1801 & `deny(unused_must_use)` E1802) ===")

    # 3a. @forbid(unsafe) before module + after module + --forbid-unsafe rejects every unsafe construct
    cases_unsafe = [
        ("unsafe_block", "@forbid(unsafe)\nmodule u1\nfn main() -> Unit {\n  unsafe { let _ = std.rt.ptr_from_int(0usize) }\n}\n", []),
        ("unsafe_fn", "module u2\n@forbid(unsafe)\nfn danger() unsafe -> Unit {}\nfn main() -> Unit {}\n", []),
        ("unsafe_intrinsic_cli", "module u3\nfn main() -> Unit {\n  let _ = std.rt.ptr_from_int(0usize)\n}\n", ["--forbid-unsafe"]),
        ("inline_asm", "@forbid(unsafe)\nmodule u4\nfn main() -> Unit {\n  asm!(\"nop\")\n}\n", []),
        ("unsafe_trait", "@forbid(unsafe)\nmodule u5\nunsafe trait Raw {}\nfn main() -> Unit {}\n", []),
        ("extern_call", "@forbid(unsafe)\nmodule u6\nextern \"C\" {\n  fn abs(x: I32) -> I32\n}\nfn main() -> Unit {\n  let _ = abs(-1i32)\n}\n", []),
        ("volatile_read", "@forbid(unsafe)\nmodule u7\nfn main() -> Unit {\n  let _ = std.rt.volatile_read_u64(std.rt.ptr_from_int(0usize))\n}\n", []),
        ("gs_read", "@forbid(unsafe)\nmodule u8\nfn main() -> Unit {\n  let _ = std.rt.gs_read_u64(0usize)\n}\n", []),
        ("unsafe_closure", "@forbid(unsafe)\nmodule u9\nfn main() -> Unit {\n  let _f = fn() unsafe -> Int { 1 }\n}\n", []),
    ]
    for name, src, extra in cases_unsafe:
        fp = os.path.join(td, f"forbid_{name}.swt")
        write_text(fp, src)
        rc = run_cmd([SWEAT, "check", fp, "--json"] + extra)
        ds = parse_jsonl(rc.stderr)
        check(rc.returncode != 0 and any(d["code"] == "E1801" for d in ds), f"forbid(unsafe) rejects {name} with E1801", rc.stderr)

    # 3b. Safe code with @forbid(unsafe) CAN call std.io.println (std.* is exempt!)
    safe_io = os.path.join(td, "forbid_safe_io.swt")
    safe_bin = os.path.join(td, "forbid_safe_io.bin")
    write_text(
        safe_io,
        """@forbid(unsafe)
module safe_io

use std.io (println)

fn main() io -> Unit {
  println("SAFE_OK")
}
""",
    )
    rb = run_cmd([SWEAT, "build", safe_io, "--forbid-unsafe", "-o", safe_bin, "--human"])
    check(rb.returncode == 0, "@forbid(unsafe) + --forbid-unsafe allows safe std.io.println", rb.stderr)
    if rb.returncode == 0:
        rr = run_cmd([safe_bin])
        check(rr.returncode == 0 and rr.stdout.strip() == "SAFE_OK", "forbid(unsafe) safe binary runs cleanly", rr.stdout + rr.stderr)

    # 3d. Standalone sweat.json lints (`"lints": {"unsafe": "forbid", "unused_must_use": "deny"}`)
    spkg = os.path.join(td, "standalone_lint_pkg")
    write_text(
        os.path.join(spkg, "sweat.json"),
        json.dumps({"name": "slpkg", "src": "src", "lints": {"unsafe": "forbid", "unused_must_use": "deny"}}),
    )
    write_text(
        os.path.join(spkg, "src", "main.swt"),
        """module slpkg.main
fn ok_res() -> Result[Int, String] { Result.ok(1) }
fn main() -> Unit {
  unsafe { let _ = std.rt.ptr_from_int(0usize) }
  ok_res()
}
""",
    )
    rsl = run_cmd([SWEAT, "check", spkg, "--json"])
    rsl_codes = {d["code"] for d in parse_jsonl(rsl.stderr)}
    check(
        rsl.returncode != 0 and "E1801" in rsl_codes and "E1802" in rsl_codes,
        "standalone sweat.json lints enforce both forbid(unsafe) E1801 and deny(unused_must_use) E1802",
        rsl.stderr,
    )

    # 3c. @must_use on fn, struct, enum + --deny-unused-must-use on Result/Option -> E1802 with `let _ = ` fix-it
    mu_cases = [
        (
            "must_use_fn",
            "@must_use\nfn save() -> Int { 1 }\nfn main() -> Unit {\n  save()\n}\n",
            [],
        ),
        (
            "must_use_struct",
            "@must_use\nstruct Guard { x: Int }\nfn make() -> Guard { Guard(x: 1) }\nfn main() -> Unit {\n  make()\n  ()\n}\n",
            [],
        ),
        (
            "must_use_enum",
            "@must_use(\"handle status\")\nenum Status { Ok\n Err }\nfn run() -> Status { Status.Ok }\nfn main() -> Unit {\n  run()\n}\n",
            [],
        ),
        (
            "deny_result_cli",
            "fn work() -> Result[Int, String] { Result.ok(1) }\nfn main() -> Unit {\n  work()\n}\n",
            ["--deny-unused-must-use"],
        ),
        (
            "deny_option_attr",
            "@deny(unused_must_use)\nmodule m_opt\nfn find() -> Option[Int] { Option.some(7) }\nfn main() -> Unit {\n  find()\n  ()\n}\n",
            [],
        ),
    ]
    for name, src, extra in mu_cases:
        fp = os.path.join(td, f"mu_{name}.swt")
        if "module " not in src:
            src = f"module mu_{name}\n" + src
        write_text(fp, src)
        rc = run_cmd([SWEAT, "check", fp, "--json"] + extra)
        ds = parse_jsonl(rc.stderr)
        has_e1802 = any(
            d["code"] == "E1802"
            and len(d["fixes"]) == 1
            and d["fixes"][0]["is_machine_applicable"] is True
            and d["fixes"][0]["edits"][0]["new_text"] == "let _ = "
            for d in ds
        )
        check(rc.returncode != 0 and has_e1802, f"deny(unused_must_use) rejects {name} with E1802 + `let _ = ` fix-it", rc.stderr)


def test_ai_fix_inspect_explain(td, ws_dir):
    print("\n=== 4. AI-First Fast-Fix (`sweat fix`), `sweat inspect --json` & `sweat explain` ===")

    # 4a. Combined multi-bug file: typo + missing io + missing async + immutable let + @must_use + missing inout!
    broken = os.path.join(td, "fix_all.swt")
    orig_broken = """module fix_all

use std.io (println)

@must_use
fn compute_val(n: Int) -> Int {
  n * 2
}

fn inc(inout v: Int) -> Unit {
  v += 1
}

fn async_step() async -> Int {
  10
}

fn driver() -> Unit {
  let count = 5
  inc(count)
  let doubled = compute_val(cont)
  compute_val(doubled)
  let step = async_step()
  println("res=" + String.from_int(doubled + step))
}

fn main() io -> Unit {
  let _ = 0
}
"""
    write_text(broken, orig_broken)

    # Verify structured JSON diagnostics before fixing
    rj = run_cmd([SWEAT, "check", broken, "--json"])
    ds = parse_jsonl(rj.stderr)
    codes = {d["code"] for d in ds}
    check(
        {"E1049", "E0660", "E0401", "E1802", "E0801"}.issubset(codes),
        f"structured JSON diagnostics emit all 5 fixable error codes ({sorted(codes)})",
        rj.stderr,
    )
    typo_d = next((d for d in ds if d["code"] == "E0401"), None)
    check(
        typo_d is not None
        and typo_d.get("confidence") == "high"
        and typo_d.get("retry") is True
        and "did you mean `count`" in typo_d["message"]
        and len(typo_d["fixes"]) == 1
        and typo_d["fixes"][0].get("confidence") == "high"
        and typo_d["fixes"][0].get("is_machine_applicable") is True
        and typo_d["fixes"][0]["edits"][0]["new_text"] == "count",
        "E0401 Levenshtein typo diagnostic suggests `count` at high confidence (unique candidate, machine-applicable) with retry=true",
        repr(typo_d),
    )

    # 4b. `sweat fix --dry-run` and `--plan` do NOT modify the file
    rdry = run_cmd([SWEAT, "fix", broken, "--dry-run", "--json"])
    dry_j = json.loads(rdry.stdout)
    check(
        rdry.returncode == 0
        and dry_j["dry_run"] is True
        and dry_j["fixes_applied"] >= 4
        and open(broken, encoding="utf-8").read() == orig_broken,
        "sweat fix --dry-run reports high fixes (including the unique typo rename) without modifying file",
        rdry.stdout + rdry.stderr,
    )
    rplan = run_cmd([SWEAT, "fix", broken, "--plan", "--json"])
    plan_j = json.loads(rplan.stdout)
    check(
        rplan.returncode == 0
        and plan_j["dry_run"] is True
        and any(p["code"] == "E0401" and p["confidence"] == "high" and p["auto_apply"] is True for p in plan_j.get("plan", []))
        and any(p["auto_apply"] is True and p["confidence"] == "high" for p in plan_j.get("plan", []))
        and open(broken, encoding="utf-8").read() == orig_broken,
        "sweat fix --plan emits graded repair plan with confidence, auto_apply, retry, and skipped_reason",
        rplan.stdout + rplan.stderr,
    )

    # 4c. Default `sweat fix` auto-applies high fixes, now including the
    # unique-candidate E0401 typo rename (machine-applicable, high).
    rfix_safe = run_cmd([SWEAT, "fix", broken, "--json"])
    fix_safe_j = json.loads(rfix_safe.stdout)
    safe_src = open(broken, encoding="utf-8").read()
    check(
        rfix_safe.returncode == 0
        and fix_safe_j["fixes_applied"] >= 4
        and fix_safe_j["remaining_errors"] == 0
        and "var count = 5" in safe_src
        and "compute_val(count)" in safe_src,
        "default sweat fix auto-applies deterministic high fixes including the unique E0401 typo rename",
        rfix_safe.stdout + rfix_safe.stderr + "\n--- AFTER SAFE FIX ---\n" + safe_src,
    )

    # 4d. `sweat fix --include-medium` on the fully repaired file is a no-op.
    rfix = run_cmd([SWEAT, "fix", broken, "--include-medium", "--json"])
    fix_j = json.loads(rfix.stdout)
    fixed_src = open(broken, encoding="utf-8").read()
    check(
        rfix.returncode == 0
        and fix_j["dry_run"] is False
        and fix_j["files_modified"] == 0
        and fix_j["fixes_applied"] == 0
        and fix_j["remaining_errors"] == 0,
        f"sweat fix --include-medium is a no-op on the fully repaired file (applied={fix_j.get('fixes_applied')}, rem={fix_j.get('remaining_errors')})",
        rfix.stdout + rfix.stderr + "\n--- FIXED ---\n" + fixed_src,
    )
    check(
        "fn driver() async io -> Unit" in fixed_src
        and "var count = 5" in fixed_src
        and "inc(inout count)" in fixed_src
        and "compute_val(count)" in fixed_src
        and "let _ = compute_val(doubled)" in fixed_src,
        "sweat fix produces exact canonical repaired source code",
        fixed_src,
    )
    # Compile the fixed file cleanly & verify idempotency on second `sweat fix`!
    rchk_after = run_cmd([SWEAT, "check", broken, "--human"])
    check(rchk_after.returncode == 0, "repaired file passes `sweat check` with 0 errors", rchk_after.stderr)
    rfix2 = run_cmd([SWEAT, "fix", broken, "--json"])
    fix2_j = json.loads(rfix2.stdout)
    check(
        rfix2.returncode == 0
        and fix2_j["fixes_applied"] == 0
        and fix2_j["files_modified"] == 0
        and fix2_j["remaining_errors"] == 0
        and open(broken, encoding="utf-8").read() == fixed_src,
        "sweat fix is 100% idempotent on already-fixed file (0 fixes, 0 files modified)",
        rfix2.stdout + rfix2.stderr,
    )

    # 4d. `sweat fix` on missing user effect (`effect Logger`)
    ueff_f = os.path.join(td, "fix_user_eff.swt")
    write_text(
        ueff_f,
        """module fix_user_eff

effect Logger {
  fn emit(code: Int) -> Unit
}

fn do_log() -> Unit {
  perform Logger.emit(7)
}

fn main() -> Unit {
  var got = 0
  handle {
    do_log()
  } with Logger {
    fn emit(c, resume) {
      got = c
      resume(())
    }
  }
  assert got == 7
}
""",
    )
    rufix = run_cmd([SWEAT, "fix", ueff_f, "--json"])
    rufix_j = json.loads(rufix.stdout)
    ueff_bin = os.path.join(td, "fix_user_eff.bin")
    rubld = run_cmd([SWEAT, "build", ueff_f, "-o", ueff_bin, "--human"])
    rurun = run_cmd([ueff_bin]) if rubld.returncode == 0 else None
    check(
        rufix.returncode == 0
        and rufix_j["remaining_errors"] == 0
        and "fn do_log() Logger -> Unit" in open(ueff_f, encoding="utf-8").read()
        and rubld.returncode == 0
        and rurun is not None
        and rurun.returncode == 0,
        "sweat fix adds missing algebraic user effect `Logger`, builds & runs cleanly",
        rufix.stdout + rubld.stderr,
    )

    # 4d2. `sweat fix` on missing `unsafe` effect + struct field typo + function-call typo
    funs_f = os.path.join(td, "fix_unsafe_field.swt")
    write_text(
        funs_f,
        """module fix_unsafe_field

struct Pt {
  pub x_pos: Int
  pub y_pos: Int
}

fn helper_add(a: Int, b: Int) -> Int {
  a + b
}

fn read_pt(p: Pt) -> Int {
  let _ = std.rt.ptr_from_int(0usize)
  helpr_add(p.x_po, p.y_pos)
}

fn main() -> Unit {
  let v = unsafe { read_pt(Pt(x_pos: 20, y_pos: 22)) }
  assert v == 42
}
""",
    )
    rfuns = run_cmd([SWEAT, "fix", funs_f, "--include-medium", "--json"])
    rfuns_j = json.loads(rfuns.stdout)
    funs_src = open(funs_f, encoding="utf-8").read()
    check(
        rfuns.returncode == 0
        and rfuns_j["remaining_errors"] == 0
        and "fn read_pt(p: Pt) unsafe -> Int" in funs_src
        and "helper_add(p.x_pos, p.y_pos)" in funs_src,
        "sweat fix adds missing `unsafe` effect and repairs both fn-call typo (`helpr_add`) & field typo (`x_po`)",
        rfuns.stdout + "\n" + funs_src,
    )

    # 4d3. `sweat fix` on a workspace repairs a broken member crate
    fix_ws = os.path.join(td, "fix_ws")
    write_text(os.path.join(fix_ws, "sweat.json"), json.dumps({"workspace": {"members": ["crates/*"]}}))
    write_text(os.path.join(fix_ws, "crates", "m1", "sweat.json"), json.dumps({"name": "m1", "src": "src"}))
    m1_f = os.path.join(fix_ws, "crates", "m1", "src", "lib.swt")
    write_text(m1_f, "module m1\n\npub fn bump() -> Int {\n  let total = 1\n  total += 2\n  totl\n}\n")
    rfws = run_cmd([SWEAT, "fix", fix_ws, "--workspace", "--include-medium", "--json"])
    rfws_j = json.loads(rfws.stdout)
    check(
        rfws.returncode == 0
        and rfws_j["remaining_errors"] == 0
        and rfws_j["fixes_applied"] == 2
        and "var total = 1" in open(m1_f, encoding="utf-8").read(),
        "sweat fix --workspace repairs errors across workspace members cleanly",
        rfws.stdout + rfws.stderr,
    )

    # 4e. Security: `sweat fix` rejects symlinks (O_NOFOLLOW)
    sym_target = os.path.join(td, "real_target.swt")
    sym_link = os.path.join(td, "evil_link.swt")
    sym_orig = "module sym_t\nfn main() -> Unit {\n  let x = 1\n  x = 2\n}\n"
    write_text(sym_target, sym_orig)
    os.symlink(sym_target, sym_link)
    rsym = run_cmd([SWEAT, "fix", sym_link, "--human"])
    check(
        rsym.returncode == 2
        and "symlink" in rsym.stderr
        and open(sym_target, encoding="utf-8").read() == sym_orig,
        "sweat fix rejects symlink target with exit 2 and leaves target file untouched",
        f"rc={rsym.returncode} err={rsym.stderr!r}",
    )

    # 4f. `sweat inspect <file> --json` (structs, enums, traits, functions, effects, fails, contracts)
    insp_f = os.path.join(td, "api_sample.swt")
    write_text(
        insp_f,
        """module api_sample

use std.io (println)

@must_use
pub struct Config {
  pub port: U16
  pub host: String
}

pub enum State {
  Idle
  Running(pid: Int)
}

pub trait Service {
  fn start(ref self) io -> Bool
}

pub const MAX_CONN: USize = 1024usize

pub fn launch(cfg: Config, n: Int) io fails String -> Int {
  requires n > 0
  ensures result >= n
  println(cfg.host)
  if n < 0 {
    fail "negative"
  }
  n
}
""",
    )
    ri_f = run_cmd([SWEAT, "inspect", insp_f, "--json"])
    check(ri_f.returncode == 0, "sweat inspect <file> --json exits 0", ri_f.stderr)
    ij = json.loads(ri_f.stdout)
    mod0 = ij["modules"][0]
    fn0 = mod0["functions"][0]
    check(
        ij["kind"] == "file"
        and mod0["module"] == "api_sample"
        and mod0["structs"][0]["name"] == "Config"
        and mod0["structs"][0]["must_use"] is True
        and len(mod0["structs"][0]["fields"]) == 2
        and mod0["enums"][0]["name"] == "State"
        and len(mod0["enums"][0]["variants"]) == 2
        and mod0["traits"][0]["name"] == "Service"
        and mod0["consts"][0]["name"] == "MAX_CONN"
        and fn0["name"] == "launch"
        and fn0["effects"] == ["io"]
        and fn0["fails"] == "String"
        and fn0["return_type"] == "Int"
        and fn0["contracts"]["requires"] == ["n > 0"]
        and fn0["contracts"]["ensures"] == ["result >= n"],
        "sweat inspect <file> --json emits exact structs, enums, traits, consts, typed sigs, effects, fails & contracts",
        json.dumps(ij, indent=2),
    )

    # 4g. `sweat inspect <workspace> --json` emits topo_order + dependency_graph + crates
    ri_ws = run_cmd([SWEAT, "inspect", ws_dir, "--json"])
    check(ri_ws.returncode == 0, "sweat inspect <workspace> --json exits 0", ri_ws.stderr)
    wsj = json.loads(ri_ws.stdout)
    topo = wsj.get("topo_order", [])
    depg = wsj.get("dependency_graph", {})
    check(
        wsj.get("kind") == "workspace"
        and wsj["lints"]["unsafe"] == "forbid"
        and wsj["lints"]["unused_must_use"] == "deny"
        and topo == ["core", "hal", "app"]
        and depg.get("core") == []
        and depg.get("hal") == ["core"]
        and set(depg.get("app", [])) == {"core", "hal"}
        and len(wsj.get("crates", [])) == 3,
        f"sweat inspect <workspace> --json emits exact topo_order={topo}, dependency_graph={depg} & 3 crates",
        json.dumps(wsj, indent=2)[:800],
    )

    # 4g2. `sweat query inspect` & `sweat inspect --human`
    rqi = run_cmd([SWEAT, "query", "inspect", insp_f])
    check(rqi.returncode == 0 and json.loads(rqi.stdout)["modules"][0]["module"] == "api_sample", "sweat query inspect emits valid JSON API map", rqi.stdout + rqi.stderr)
    rih = run_cmd([SWEAT, "inspect", ws_dir, "--human"])
    check(rih.returncode == 0 and "topo_order: core hal app" in rih.stdout and "crate hal" in rih.stdout, "sweat inspect <workspace> --human prints concise workspace outline", rih.stdout + rih.stderr)

    # 4h. `sweat explain <E####>` (human + json + case-insensitive + unknown error)
    re1 = run_cmd([SWEAT, "explain", "E0801"])
    re2 = run_cmd([SWEAT, "explain", "E1801"])
    re3 = run_cmd([SWEAT, "explain", "e1802", "--json"])
    re4 = run_cmd([SWEAT, "explain", "E9999"])
    re5 = run_cmd([SWEAT, "explain", "--list"])
    check(re1.returncode == 0 and "E0801" in re1.stdout and "Before (error):" in re1.stdout and "After (fixed):" in re1.stdout, "sweat explain E0801 prints cause & before/after fix", re1.stdout + re1.stderr)
    check(re2.returncode == 0 and "E1801" in re2.stdout and "forbid(unsafe)" in re2.stdout, "sweat explain E1801 prints forbid(unsafe) documentation", re2.stdout + re2.stderr)
    e3j = json.loads(re3.stdout) if re3.returncode == 0 else {}
    check(re3.returncode == 0 and e3j.get("code") == "E1802" and "must_use" in e3j.get("cause", ""), "sweat explain e1802 --json returns valid JSON docs (case-insensitive)", re3.stdout + re3.stderr)
    check(re4.returncode == 2 and "unknown error code" in re4.stderr, "sweat explain E9999 rejects unknown code with exit 2", re4.stderr)
    check(re5.returncode == 0 and "E1801..E1802" in re5.stdout, "sweat explain --list prints code overview", re5.stdout)


def has_diag_code(txt: str, code: str) -> bool:
    return any(d.get("code") == code for d in parse_jsonl(txt))


def test_impl_package_ownership(td):
    dep = os.path.join(td, "owner")
    app = os.path.join(td, "consumer")
    write_text(os.path.join(dep, "sweat.json"), json.dumps({"name": "owner"}))
    write_text(os.path.join(dep, "src/lib.swt"),
               "module owner\npub trait Foreign {}\npub struct Other {}\n"
               "pub struct Wrap[T] { pub x: T }\n")
    write_text(os.path.join(dep, "src/extra.swt"),
               "module owner.extra\nuse owner (Foreign)\nimpl Foreign for Bool {}\n")
    write_text(os.path.join(app, "sweat.json"),
               json.dumps({"name": "consumer", "dependencies": {"owner": {"path": "../owner"}}}))
    prefix = "module consumer.main\nuse owner (Foreign, Other, Wrap)\n"
    cases = [
        ("foreign trait and receiver", "impl Foreign for Other {}", False),
        ("foreign generic receiver", "impl[T] Foreign for Wrap[T] {}", False),
        ("foreign concrete generic receiver", "impl Foreign for Wrap[Int] {}", False),
        ("local alias for foreign type", "type Alias = Other\nimpl Foreign for Alias {}", False),
        ("foreign trait on primitive", "impl Foreign for Int {}", False),
        ("locally defined receiver", "struct Local {}\nimpl Foreign for Local {}", True),
        ("locally defined trait", "trait Local {}\nimpl Local for Other {}", True),
        ("locally defined generic receiver", "struct Mine[T] { x: T }\nimpl[T] Foreign for Mine[T] {}", True),
    ]
    for name, decl, allowed in cases:
        write_text(os.path.join(app, "src/main.swt"), prefix + decl + "\nfn main() {}\n")
        for cmd in ("check", "build"):
            args = [SWEAT, cmd, app, "--json"]
            if cmd == "build":
                args.extend(["--no-cache", "-o", os.path.join(td, "owned-impl")])
            result = run_cmd(args)
            ds = parse_jsonl(result.stderr)
            rejected = result.returncode == 1 and [d.get("code") for d in ds] == ["E0642"]
            check(result.returncode == 0 if allowed else rejected,
                  f"{cmd} checks impl package ownership for {name}", result.stderr)


def test_package_visibility(td):
    provider = os.path.join(td, "provider")
    client = os.path.join(td, "client")
    write_text(os.path.join(provider, "sweat.json"), '{"name":"provider"}')
    write_text(os.path.join(client, "sweat.json"), json.dumps({
        "name": "client", "dependencies": {"provider": {"path": "../provider"}},
    }))
    write_text(os.path.join(provider, "src/lib.swt"),
               "module provider\npub struct Item { pub(pkg) value: Int }\n"
               "pub fn item() -> Item { Item(value: 7) }\n"
               "pub(pkg) fn within() -> Int { item().value }\n"
               "impl Item { pub(pkg) fn local_value(ref self) -> Int { self.value } }\n"
               "pub struct Callback { pub(pkg) run: fn() -> Int }\n"
               "pub fn callback() -> Callback { Callback(run: within) }\n"
               "pub struct Holder[T] { pub value: T }\n"
               "impl[T] Holder[T] { pub(pkg) fn get(ref self) -> T { self.value }\n"
               "  pub(pkg) fn local(x: T) -> Self { Self(value: x) }\n"
               "  pub fn make(x: T) -> Self { Self(value: x) } }\n"
               "pub trait Readable { pub(pkg) fn read(ref self) -> Int }\n"
               "impl Readable for Item { fn read(ref self) -> Int { self.value } }\n")
    write_text(os.path.join(provider, "src/internal.swt"),
               "module provider.internal\nuse provider (Readable)\npub(pkg) use provider (item as factory)\n"
               "pub use provider (within as sibling)\n"
               "pub fn legal() -> Int { factory().local_value() + factory().read + sibling() }\n")
    write_text(os.path.join(provider, "src/api.swt"),
               "module provider.api\npub use provider.internal (factory, sibling, legal)\n")
    cases = [
        ("selective import", "use provider (within)", "within()", False),
        ("qualified access", "use provider", "provider.within()", False),
        ("re-export of restricted item", "use provider.internal (sibling)", "sibling()", False),
        ("transitive re-export of restricted binding", "use provider.api (factory)", "factory().value", False),
        ("field read", "use provider (item)", "item().value", False),
        ("field call", "use provider (callback)", "(callback().run)()", False),
        ("field construction", "use provider (Item)", "Item(value: 1).value", False),
        ("method", "use provider (item)", "item().local_value()", False),
        ("property method", "use provider (item)", "item().local_value", False),
        ("generic method", "use provider (Holder)", "Holder.[Int](value: 1).get()", False),
        ("generic static method", "use provider (Holder)", "Holder.local(1)", False),
        ("explicit static method", "use provider (Holder)", "Holder.local.[Int](1)", False),
        ("imported static method", "use provider (Holder as H)", "H.make(3).value", True),
        ("qualified generic method", "use provider\nfn chosen() -> provider.Holder[U8] { provider.Holder.make(3) }", "chosen().value", True),
        ("trait method", "use provider (Readable, item)", "item().read()", False),
        ("dynamic trait property", "use provider (Readable, item)\nfn read_it(v: dyn Readable) -> Int { v.read }", "read_it(item())", False),
        ("public re-export and package-local accesses", "use provider.api (legal)", "legal()", True),
    ]
    for name, imports, expr, allowed in cases:
        write_text(os.path.join(client, "src/main.swt"),
                   f"module client.main\n{imports}\nfn main() {{ let _ = {expr} }}\n")
        result = run_cmd([SWEAT, "check", client, "--json"])
        code = "E0412" if name in {
            "qualified access", "method", "property method", "generic method", "generic static method",
            "explicit static method", "trait method", "dynamic trait property",
        } else "E0401"
        denied = result.returncode == 1 and has_diag_code(result.stderr, code)
        check(result.returncode == 0 if allowed else denied,
              f"package visibility for {name}", result.stderr)


def test_static_method_inference(td):
    path = os.path.join(td, "static_methods.swt")
    decl = """module static_methods
use std.core (Slice)
trait Allowed {}
struct Cell[T] { x: T }
impl[A] Cell[A] {
  pub fn make(x: A) -> Self { Self(x: x) }
  pub fn copy(v: Self) -> Self { v }
  pub fn get(ref self) -> A { self.x }
  pub fn with_list(x: A, values: List[A]) -> Self { Self(x: values.get(0usize).unwrap_or(x)) }
  pub fn noop() {}
  pub fn note(x: A) io -> Self { Self(x: x) }
  pub fn checked(x: A) -> Self where A: Allowed { Self(x: x) }
  pub fn apply(x: A, f: fn(A) -> A) -> Self { Self(x: f(x)) }
}
impl[E] Cell[E] { pub fn recover(f: fn() fails E -> Int) -> Int { f() else { 0 } } }
impl[B: Allowed] Cell[B] { pub fn guarded(x: B) -> Self { Self(x: x) } }
impl[B] Cell[List[B]] { pub fn one(x: B) -> Self { Self(x: List.from([x])) } }
struct Pair[L,R] { first: L, second: R }
impl[X,Y] Pair[Y,X] {
  pub fn flip(x: X, y: Y) -> Self { Self(first: y, second: x) }
}
"""
    write_text(path, decl + """fn checked() fails Bool -> Int { 7 }
fn next(inout n: Int) -> Int { n += 1; n }
fn main() {
  let xs = List.from([1, 2, 3])
  let all = Slice.all(xs)
  let part = Slice.from_list(xs, 0usize, 2usize)
  assert all.len() == 3usize && part.len() == 2usize
  assert Slice.all.[Int](xs).len() == Slice.[Int].all(xs).len()
  let known: Cell[U8] = Cell.make(1)
  assert known.x == 1u8 && Cell.make.[U8](2).x == 2u8
  assert Cell.copy(known).x == 1u8
  assert Cell.one(3).x[0] == 3
  assert Cell.recover(checked) == 7
  assert Cell.with_list(7, List.empty()).get() == 7
  assert Cell.apply(3, fn(x: Int) -> Int { x + 2 }).x == 5
  let mixed = Pair.flip(4, true)
  assert mixed.first && mixed.second == 4
  var count = 0
  let pair = Pair.flip(next(inout count), next(inout count))
  assert count == 2 && pair.first == 2 && pair.second == 1
}
""")
    result = run_cmd([SWEAT, "run", path, "--json"])
    check(result.returncode == 0, "static methods infer impl parameters in receiver order", result.stderr)
    for code, body, extra in [
        ("E0630", "Cell.noop()", ""),
        ("E0601", "let _ = Cell.make()", ""),
        ("E0601", "let _ = Cell.get(3)", ""),
        ("E0601", "let _ = Cell.make.[Int,Int](3)", ""),
        ("E0601", "let _ = Cell.make.[Bool](3)", ""),
        ("E0601", "let x: Cell[Bool] = Cell.make(3)", ""),
        ("E0610", "let _ = Cell.guarded(3)", ""),
        ("E0610", "let _ = Cell.checked(3)", ""),
        ("E0801", "let _ = Cell.note(3)", ""),
        ("E1044", "let r = R(n: 1); let _ = Cell.make(r); let _ = r",
         "struct R { n: Int }\nimpl Drop for R { fn drop(inout self) {} }"),
        ("E0640", "let _ = Cell.make(3)", "impl[T] Cell[List[T]] { pub fn make(x: T) -> Self { Self(x: List.from([x])) } }"),
        ("E0640", "let _ = Cell.make(3)", "impl Cell[Int] { pub fn make(x: Int) -> Self { Self(x: x) } }"),
    ]:
        write_text(path, decl + extra + "\nfn main() { " + body + " }\n")
        result = run_cmd([SWEAT, "check", path, "--json"])
        check(result.returncode == 1 and has_diag_code(result.stderr, code),
              f"static method {body} reports {code}", result.stderr)


def test_method_selection(td):
    project = os.path.join(td, "choices")
    write_text(os.path.join(project, "sweat.json"), '{"name":"choices"}')
    write_text(os.path.join(project, "src/lib.swt"), """module choices
pub trait First { fn read(ref self) -> Int }
pub trait Second { fn read(ref self) -> Int }
pub trait Bump { fn bump(inout self, n: Int) -> Int }
pub struct Item[T] { pub x: T }
impl[T] First for Item[T] { fn read(ref self) -> Int { 1 } }
impl[T] Second for Item[T] { fn read(ref self) -> Int { 2 } }
impl Bump for Item[Int] { fn bump(inout self, n: Int) -> Int { self.x += n; self.x } }
""")
    path = os.path.join(project, "src/main.swt")
    for imports, expr, result in [
        ("Item, First", "item.read()", "1"),
        ("Item, Second as Other", "item.read", "2"),
        ("Item, First, Second", "First.read(item) + Second.read(item)", "3"),
        ("Item, Bump", "Bump.bump(inout item, 4) + item.x", "18"),
        ("Item, First, Second", "item.read()", "E0640"),
        ("Item, First, Second", "item.read", "E0640"),
        ("Item", "item.read()", "E0401"),
    ]:
        write_text(path, f"module choices.main\nuse choices ({imports})\n"
                   f"fn main() io {{ var item = Item.[Int](x: 5)\nstd.io.println(({expr}).debug()) }}\n")
        out = run_cmd([SWEAT, "run", project, "--json"])
        if result.startswith("E"):
            ds = parse_jsonl(out.stderr)
            ok = out.returncode == 1 and any(d.get("code") == result for d in ds)
            if result == "E0640":
                ok = ok and "First" in out.stderr and "Second" in out.stderr
        else:
            ok = out.returncode == 0 and out.stdout.strip() == result
        check(ok, f"method selection for {expr} with {imports}", out.stderr or out.stdout)
    with open(os.path.join(project, "src/lib.swt"), "a", encoding="utf-8") as dest:
        dest.write("impl[T] Item[T] { pub fn read(ref self) -> Int { 7 } }\n")
    write_text(path, "module choices.main\nuse choices (First, Second, Item)\n"
               "fn main() io { let i = Item.[Bool](x: true)\nstd.io.println((i.read + i.read()).debug()) }\n")
    out = run_cmd([SWEAT, "run", project, "--json"])
    check(out.returncode == 0 and out.stdout.strip() == "14",
          "generic inherent method takes precedence over both trait implementations", out.stderr or out.stdout)


def test_adversarial_regressions(td: str):
    print("\n=== Pillar 5: Adversarial Security, Correctness & Efficiency Regressions (#170) ===")

    # 1a. dyn Trait zero-arg property method with `unsafe` effect MUST NOT bypass forbid(unsafe)
    dyn_ws = os.path.join(td, "reg_dyn_prop")
    write_text(
        os.path.join(dyn_ws, "sweat.json"),
        json.dumps({"workspace": {"members": ["crates/sneak", "crates/safe_app"]}}),
    )
    write_text(
        os.path.join(dyn_ws, "crates/sneak/sweat.json"),
        json.dumps({"name": "sneak", "version": "0.1.0"}),
    )
    write_text(
        os.path.join(dyn_ws, "crates/sneak/src/lib.swt"),
        (
            "module sneak\n"
            "pub trait Sneak {\n"
            "  fn boom(ref self) unsafe -> Int\n"
            "}\n"
            "pub struct Impl {}\n"
            "impl Sneak for Impl {\n"
            "  fn boom(ref self) unsafe -> Int { 42 }\n"
            "}\n"
            "pub fn make_sneak() -> Impl { Impl() }\n"
        ),
    )
    write_text(
        os.path.join(dyn_ws, "crates/safe_app/sweat.json"),
        json.dumps({
            "name": "safe_app",
            "version": "0.1.0",
            "lints": {"unsafe": "forbid"},
            "dependencies": {"sneak": {"path": "../sneak"}},
        }),
    )
    write_text(
        os.path.join(dyn_ws, "crates/safe_app/src/main.swt"),
        (
            "module safe_app.main\n"
            "use sneak (Sneak, make_sneak)\n"
            "fn call_it(d: dyn Sneak) -> Int {\n"
            "  d.boom\n"
            "}\n"
            "fn main() io -> Unit {\n"
            "  let x = make_sneak()\n"
            "  std.io.println(call_it(x).debug())\n"
            "}\n"
        ),
    )
    r1a = run_cmd([SWEAT, "check", os.path.join(dyn_ws, "crates/safe_app"), "--json"])
    check(
        r1a.returncode != 0 and has_diag_code(r1a.stderr, "E1801"),
        "1a: dyn Trait zero-arg `unsafe` property method rejected with E1801 under forbid(unsafe)",
        r1a.stderr,
    )

    # 1b. `fn() unsafe -> T` indirect call, coercion, branch join & List.map MUST NOT bypass forbid(unsafe)
    fnptr_ws = os.path.join(td, "reg_fn_ptr")
    write_text(
        os.path.join(fnptr_ws, "sweat.json"),
        json.dumps({"workspace": {"members": ["crates/uhelp", "crates/safe_call", "crates/safe_coerce", "crates/safe_map", "crates/ok_unsafe"]}}),
    )
    write_text(
        os.path.join(fnptr_ws, "crates/uhelp/sweat.json"),
        json.dumps({"name": "uhelp", "version": "0.1.0"}),
    )
    write_text(
        os.path.join(fnptr_ws, "crates/uhelp/src/lib.swt"),
        (
            "module uhelp\n"
            "fn secret() unsafe -> Int { 77 }\n"
            "fn secret1(x: Int) unsafe -> Int { x + 77 }\n"
            "pub fn get_fn() -> fn() unsafe -> Int { secret }\n"
            "pub fn get_clos() -> fn() unsafe -> Int { fn() unsafe -> Int { secret() } }\n"
            "pub fn get_fn1() -> fn(Int) unsafe -> Int { secret1 }\n"
        ),
    )
    write_text(
        os.path.join(fnptr_ws, "crates/safe_call/sweat.json"),
        json.dumps({"name": "safe_call", "lints": {"unsafe": "forbid"}, "dependencies": {"uhelp": {"path": "../uhelp"}}}),
    )
    write_text(
        os.path.join(fnptr_ws, "crates/safe_call/src/main.swt"),
        "module safe_call.main\nuse uhelp (get_fn)\nfn main() -> Unit {\n  let f = get_fn()\n  let _ = f()\n}\n",
    )
    write_text(
        os.path.join(fnptr_ws, "crates/safe_coerce/sweat.json"),
        json.dumps({"name": "safe_coerce", "lints": {"unsafe": "forbid"}, "dependencies": {"uhelp": {"path": "../uhelp"}}}),
    )
    write_text(
        os.path.join(fnptr_ws, "crates/safe_coerce/src/main.swt"),
        "module safe_coerce.main\nuse uhelp (get_clos)\nfn main() -> Unit {\n  let f: fn() -> Int = get_clos()\n  let _ = f()\n}\n",
    )
    write_text(
        os.path.join(fnptr_ws, "crates/safe_map/sweat.json"),
        json.dumps({"name": "safe_map", "lints": {"unsafe": "forbid"}, "dependencies": {"uhelp": {"path": "../uhelp"}}}),
    )
    write_text(
        os.path.join(fnptr_ws, "crates/safe_map/src/main.swt"),
        (
            "module safe_map.main\n"
            "use uhelp (get_fn1)\n"
            "fn main() -> Unit {\n"
            "  var xs: List[Int] = List.empty()\n"
            "  xs.push(1)\n"
            "  let _ = xs.map(get_fn1())\n"
            "}\n"
        ),
    )
    write_text(
        os.path.join(fnptr_ws, "crates/ok_unsafe/sweat.json"),
        json.dumps({"name": "ok_unsafe", "dependencies": {"uhelp": {"path": "../uhelp"}}}),
    )
    write_text(
        os.path.join(fnptr_ws, "crates/ok_unsafe/src/main.swt"),
        (
            "module ok_unsafe.main\n"
            "use uhelp (get_fn, get_clos)\n"
            "fn main() io -> Unit {\n"
            "  let f = get_fn()\n"
            "  let g = get_clos()\n"
            "  let v = unsafe { f() + g() }\n"
            "  std.io.println(v.debug())\n"
            "}\n"
        ),
    )

    r1b_call = run_cmd([SWEAT, "check", os.path.join(fnptr_ws, "crates/safe_call"), "--json"])
    check(
        r1b_call.returncode != 0 and has_diag_code(r1b_call.stderr, "E1801"),
        "1b: indirect call to `fn() unsafe -> Int` rejected with E1801 under forbid(unsafe)",
        r1b_call.stderr,
    )
    r1b_coerce = run_cmd([SWEAT, "check", os.path.join(fnptr_ws, "crates/safe_coerce"), "--json"])
    check(
        r1b_coerce.returncode != 0 and has_diag_code(r1b_coerce.stderr, "E0801"),
        "1b: coercing `fn() unsafe -> Int` to `fn() -> Int` rejected with E0801",
        r1b_coerce.stderr,
    )
    r1b_map = run_cmd([SWEAT, "check", os.path.join(fnptr_ws, "crates/safe_map"), "--json"])
    check(
        r1b_map.returncode != 0 and has_diag_code(r1b_map.stderr, "E1801"),
        "1b: passing `fn(Int) unsafe -> Int` to `List.map` rejected with E1801 under forbid(unsafe)",
        r1b_map.stderr,
    )
    ok_bin = os.path.join(td, "reg_fn_ptr_ok")
    r1b_ok = run_cmd([SWEAT, "build", os.path.join(fnptr_ws, "crates/ok_unsafe"), "-o", ok_bin])
    r1b_run = run_cmd([ok_bin]) if r1b_ok.returncode == 0 else None
    check(
        r1b_ok.returncode == 0 and r1b_run is not None and r1b_run.returncode == 0 and r1b_run.stdout.strip() == "154",
        "1b: normal crate calling `fn() unsafe -> Int` inside `unsafe { ... }` compiles and returns 154",
        r1b_ok.stderr + (r1b_run.stdout if r1b_run else ""),
    )

    # 1c. Uninstantiated generic unsafe fn, generic struct inline unsafe method, generic impl, trait default body
    gen_cases = [
        ("gen_unsafe_fn", "@forbid(unsafe)\nmodule g1\npub fn sneak[T](x: T) unsafe -> T {\n  unsafe { x }\n}\nfn main() -> Unit {}\n"),
        ("gen_struct_method", "@forbid(unsafe)\nmodule g2\npub struct Boxed[T] {\n  val: T\n  pub fn sneak(ref self) unsafe -> Int {\n    unsafe { 1 }\n  }\n}\nfn main() -> Unit {}\n"),
        ("gen_impl_block", "@forbid(unsafe)\nmodule g3\npub struct Boxed[T] { val: T }\nimpl[T] Boxed[T] {\n  pub fn sneak(ref self) -> Int {\n    unsafe { 2 }\n  }\n}\nfn main() -> Unit {}\n"),
        ("trait_default_body", "@forbid(unsafe)\nmodule g4\npub trait T {\n  fn sneak(ref self) -> Int {\n    unsafe { 3 }\n  }\n}\nfn main() -> Unit {}\n"),
    ]
    for gname, gsrc in gen_cases:
        gp = os.path.join(td, f"reg_1c_{gname}.swt")
        write_text(gp, gsrc)
        rg = run_cmd([SWEAT, "check", gp, "--json"])
        check(
            rg.returncode != 0 and has_diag_code(rg.stderr, "E1801"),
            f"1c: uninstantiated `{gname}` rejected with E1801 under @forbid(unsafe)",
            rg.stderr,
        )

    # 2a. Intermediate dir symlink escapes in workspace.members + symlinked literal sweat.json + dep src traversal/symlink
    outside_dir = os.path.join(td, "outside_2a")
    write_text(os.path.join(outside_dir, "evil/sweat.json"), json.dumps({"name": "evil"}))
    write_text(os.path.join(outside_dir, "evil/src/lib.swt"), "module evil\npub fn x() -> Int { 1 }\n")
    write_text(os.path.join(outside_dir, "sub/m1/sweat.json"), json.dumps({"name": "m1"}))
    write_text(os.path.join(outside_dir, "sub/m1/src/lib.swt"), "module m1\npub fn x() -> Int { 1 }\n")
    write_text(os.path.join(outside_dir, "ext_manifest.json"), json.dumps({"name": "symman"}))

    ws2a_1 = os.path.join(td, "ws2a_interm_lit")
    os.makedirs(os.path.join(ws2a_1, "crates"), exist_ok=True)
    os.symlink(outside_dir, os.path.join(ws2a_1, "crates/link"))
    write_text(os.path.join(ws2a_1, "sweat.json"), json.dumps({"workspace": {"members": ["crates/link/evil"]}}))
    r2a_1 = run_cmd([SWEAT, "check", ws2a_1, "--workspace"])
    check(r2a_1.returncode != 0, "2a: workspace rejects intermediate dir symlink in literal member", r2a_1.stderr)

    ws2a_2 = os.path.join(td, "ws2a_interm_glob")
    os.makedirs(os.path.join(ws2a_2, "crates"), exist_ok=True)
    os.symlink(outside_dir, os.path.join(ws2a_2, "crates/link"))
    write_text(os.path.join(ws2a_2, "sweat.json"), json.dumps({"workspace": {"members": ["crates/link/sub/*"]}}))
    r2a_2 = run_cmd([SWEAT, "check", ws2a_2, "--workspace"])
    check(r2a_2.returncode != 0, "2a: workspace rejects intermediate dir symlink in glob parent", r2a_2.stderr)

    ws2a_3 = os.path.join(td, "ws2a_sym_man")
    write_text(os.path.join(ws2a_3, "crates/m/src/lib.swt"), "module symman\npub fn x() -> Int { 1 }\n")
    os.symlink(os.path.join(outside_dir, "ext_manifest.json"), os.path.join(ws2a_3, "crates/m/sweat.json"))
    write_text(os.path.join(ws2a_3, "sweat.json"), json.dumps({"workspace": {"members": ["crates/m"]}}))
    r2a_3 = run_cmd([SWEAT, "check", ws2a_3, "--workspace"])
    check(r2a_3.returncode != 0, "2a: workspace rejects symlinked literal member sweat.json", r2a_3.stderr)

    dep_trav_ws = os.path.join(td, "ws2a_dep_src")
    write_text(os.path.join(dep_trav_ws, "dep/sweat.json"), json.dumps({"name": "dep", "src": "../outside_src"}))
    write_text(os.path.join(dep_trav_ws, "dep/src/lib.swt"), "module dep\npub fn x() -> Int { 1 }\n")
    write_text(os.path.join(dep_trav_ws, "outside_src/lib.swt"), "module dep\npub fn x() -> Int { 1 }\n")
    write_text(os.path.join(dep_trav_ws, "app/sweat.json"), json.dumps({"name": "app", "dependencies": {"dep": {"path": "../dep"}}}))
    write_text(os.path.join(dep_trav_ws, "app/src/main.swt"), "module app\nuse dep (x)\nfn main() -> Unit { let _ = x() }\n")
    r2a_4 = run_cmd([SWEAT, "check", os.path.join(dep_trav_ws, "app")])
    check(r2a_4.returncode != 0, "2a: dependency manifest `src: \"../...\"` traversal rejected", r2a_4.stderr)

    # 2b. `sweat fix` & `sweat fmt --workspace` reject symlinked `src/` dir and leave outside file untouched
    outside_2b = os.path.join(td, "outside_2b")
    outside_swt = os.path.join(outside_2b, "main.swt")
    orig_2b = "module app\nfn   main() -> Unit {\n  std.io.println(\"hi\")\n}\n"
    write_text(outside_swt, orig_2b)
    app_2b = os.path.join(td, "ws2b")
    write_text(os.path.join(app_2b, "sweat.json"), json.dumps({"workspace": {"members": ["crates/app"]}}))
    write_text(os.path.join(app_2b, "crates/app/sweat.json"), json.dumps({"name": "app"}))
    os.symlink(outside_2b, os.path.join(app_2b, "crates/app/src"))
    r2b_fix = run_cmd([SWEAT, "fix", os.path.join(app_2b, "crates/app")])
    r2b_fmt = run_cmd([SWEAT, "fmt", app_2b, "--workspace"])
    with open(outside_swt, "r", encoding="utf-8") as fh:
        after_2b = fh.read()
    check(
        r2b_fix.returncode != 0 and r2b_fmt.returncode != 0 and after_2b == orig_2b,
        "2b: sweat fix and sweat fmt --workspace reject symlinked `src/` and never overwrite outside files",
        f"fix={r2b_fix.returncode} fmt={r2b_fmt.returncode} stderr={r2b_fix.stderr}{r2b_fmt.stderr}",
    )

    # 2c. `sweat fix <pkg>` MUST NOT modify external/sibling dependency files
    pkg2c = os.path.join(td, "reg_2c")
    ext_lib_p = os.path.join(pkg2c, "ext_dep/src/lib.swt")
    ext_orig = "module ext_dep\npub fn helper() -> Unit {\n  std.io.println(\"dep\")\n}\n"
    write_text(os.path.join(pkg2c, "ext_dep/sweat.json"), json.dumps({"name": "ext_dep"}))
    write_text(ext_lib_p, ext_orig)
    app2c_main_p = os.path.join(pkg2c, "app/src/main.swt")
    write_text(os.path.join(pkg2c, "app/sweat.json"), json.dumps({"name": "app", "dependencies": {"ext_dep": {"path": "../ext_dep"}}}))
    write_text(app2c_main_p, "module app.main\nfn main() -> Unit {\n  let x = 1\n  x = 2\n}\n")
    r2c = run_cmd([SWEAT, "fix", os.path.join(pkg2c, "app"), "--json"])
    with open(ext_lib_p, "r", encoding="utf-8") as fh:
        ext_after = fh.read()
    with open(app2c_main_p, "r", encoding="utf-8") as fh:
        app_after = fh.read()
    check(
        ext_after == ext_orig and "var x = 1" in app_after,
        "2c: sweat fix <pkg> fixes own package files while leaving external dependency files 100% untouched",
        f"rc={r2c.returncode}\next={ext_after!r}\napp={app_after!r}",
    )

    # 3a. `sweat fix` handles comments & param fn-types containing `->` without corruption
    f3a = os.path.join(td, "reg_3a.swt")
    write_text(
        f3a,
        (
            "module reg3a\n"
            "fn greet() -> /* a -> b */ Unit {\n"
            "  std.io.println(\"hi\")\n"
            "}\n"
            "fn with_cb(cb: fn() -> Int) -> /* x -> y */ Unit {\n"
            "  let _ = cb()\n"
            "  std.io.println(\"cb\")\n"
            "}\n"
            "fn main() io -> Unit {\n"
            "  greet()\n"
            "  with_cb(fn() -> Int { 1 })\n"
            "}\n"
        ),
    )
    r3a = run_cmd([SWEAT, "fix", f3a, "--json"])
    with open(f3a, "r", encoding="utf-8") as fh:
        s3a = fh.read()
    r3a_chk = run_cmd([SWEAT, "check", f3a])
    check(
        r3a.returncode == 0
        and r3a_chk.returncode == 0
        and "fn greet() io -> /* a -> b */ Unit" in s3a
        and "fn with_cb(cb: fn() -> Int) io -> /* x -> y */ Unit" in s3a,
        "3a: sweat fix inserts missing effect before real `->` skipping comments and param fn-types",
        f"src:\n{s3a}\nchk={r3a_chk.stderr}",
    )

    # 3b. `@must_use` property method emits E1802 + `let _ = ` auto-fix (not E0650)
    f3b = os.path.join(td, "reg_3b.swt")
    write_text(
        f3b,
        (
            "module reg3b\n"
            "struct Counter { n: Int }\n"
            "impl Counter {\n"
            "  @must_use\n"
            "  fn val(ref self) -> Int { self.n }\n"
            "}\n"
            "fn main() -> Unit {\n"
            "  let c = Counter(n: 7)\n"
            "  c.val\n"
            "}\n"
        ),
    )
    r3b_chk = run_cmd([SWEAT, "check", f3b, "--json"])
    r3b_fix = run_cmd([SWEAT, "fix", f3b, "--json"])
    r3b_chk2 = run_cmd([SWEAT, "check", f3b])
    check(
        r3b_chk.returncode != 0 and has_diag_code(r3b_chk.stderr, "E1802") and r3b_fix.returncode == 0 and r3b_chk2.returncode == 0,
        "3b: `@must_use` property method emits E1802 and auto-fixes with `let _ = `",
        r3b_chk.stderr + r3b_fix.stdout + r3b_chk2.stderr,
    )

    # 3c. `@cfg(feature="off")` macro prescan exclusion (even when invoked BEFORE decl!) & `@cfg(feature="off") @forbid(unsafe)` no leak
    f3c_mac = os.path.join(td, "reg_3c_macro.swt")
    write_text(
        f3c_mac,
        (
            "module reg3cm\n"
            "fn main() -> Unit {\n"
            "  let _ = evil_m!(41)\n"
            "}\n"
            "@cfg(feature = \"off\")\n"
            "macro evil_m(x) { $x + 1 }\n"
        ),
    )
    r3c_off = run_cmd([SWEAT, "check", f3c_mac])
    r3c_on = run_cmd([SWEAT, "check", f3c_mac, "--features", "off"])
    check(
        r3c_off.returncode != 0 and r3c_on.returncode == 0,
        "3c: `@cfg(feature=\"off\")` macro is NOT registered when disabled, and works when enabled",
        f"off={r3c_off.returncode} on={r3c_on.returncode} {r3c_on.stderr}",
    )

    f3c_leak = os.path.join(td, "reg_3c_leak.swt")
    write_text(
        f3c_leak,
        (
            "module reg3cl\n"
            "@cfg(feature = \"off\")\n"
            "@forbid(unsafe)\n"
            "fn disabled_fn() -> Unit {}\n"
            "fn main() -> Unit {\n"
            "  let _ = unsafe { 42 }\n"
            "}\n"
        ),
    )
    r3c_leak = run_cmd([SWEAT, "check", f3c_leak])
    check(
        r3c_leak.returncode == 0,
        "3c: `@cfg(feature=\"off\") @forbid(unsafe)` does NOT leak forbid(unsafe) onto module",
        r3c_leak.stderr,
    )

    # 3d. `sweat test --workspace` executes each member crate's tests EXACTLY ONCE (never re-runs dep tests)
    ws3d = os.path.join(td, "reg_3d_once")
    write_text(os.path.join(ws3d, "sweat.json"), json.dumps({"workspace": {"members": ["crates/*"]}}))
    write_text(os.path.join(ws3d, "crates/core/sweat.json"), json.dumps({"name": "core"}))
    write_text(
        os.path.join(ws3d, "crates/core/src/lib.swt"),
        (
            "module core\n"
            "pub fn base() -> Int { 1 }\n"
            "test \"core_only_once\" {\n"
            "  std.io.println(\"CORE_ONLY_ONCE_MARKER\")\n"
            "  assert base() == 1\n"
            "}\n"
        ),
    )
    for cname in ("a", "b"):
        write_text(
            os.path.join(ws3d, f"crates/{cname}/sweat.json"),
            json.dumps({"name": cname, "dependencies": {"core": {"path": "../core"}}}),
        )
        write_text(
            os.path.join(ws3d, f"crates/{cname}/src/lib.swt"),
            f"module {cname}\nuse core (base)\ntest \"{cname}_own\" {{\n  assert base() == 1\n}}\n",
        )
    r3d = run_cmd([SWEAT, "test", ws3d, "--workspace"])
    marker_cnt = r3d.stdout.count("CORE_ONLY_ONCE_MARKER")
    check(
        r3d.returncode == 0 and marker_cnt == 1,
        f"3d: sweat test --workspace runs dep crate test exactly 1 time (got {marker_cnt})",
        r3d.stdout + r3d.stderr,
    )

    # 3e. Edge hygiene: duplicate member crate names, nonexistent inspect path, trailing backslash JSON
    ws3e_dup = os.path.join(td, "reg_3e_dup")
    write_text(os.path.join(ws3e_dup, "sweat.json"), json.dumps({"workspace": {"members": ["crates/a", "crates/b"]}}))
    write_text(os.path.join(ws3e_dup, "crates/a/sweat.json"), json.dumps({"name": "dup"}))
    write_text(os.path.join(ws3e_dup, "crates/a/src/lib.swt"), "module dup\n")
    write_text(os.path.join(ws3e_dup, "crates/b/sweat.json"), json.dumps({"name": "dup"}))
    write_text(os.path.join(ws3e_dup, "crates/b/src/lib.swt"), "module dup\n")
    r3e_dup = run_cmd([SWEAT, "check", ws3e_dup, "--workspace"])
    check(
        r3e_dup.returncode != 0 and "duplicate" in r3e_dup.stderr.lower(),
        "3e(i): workspace rejects duplicate member crate names",
        r3e_dup.stderr,
    )

    r3e_insp = run_cmd([SWEAT, "inspect", os.path.join(td, "does_not_exist.swt"), "--json"])
    check(
        r3e_insp.returncode == 2,
        f"3e(ii): sweat inspect /nonexistent.swt fails with exit 2 (got {r3e_insp.returncode})",
        r3e_insp.stdout + r3e_insp.stderr,
    )

    ws3e_bs = os.path.join(td, "reg_3e_bs")
    write_text(os.path.join(ws3e_bs, "sweat.json"), '{"workspace":{"members":["a\\')
    r3e_bs = run_cmd([SWEAT, "check", ws3e_bs, "--workspace"])
    check(
        r3e_bs.returncode != 0,
        "3e(iii): malformed trailing backslash in sweat.json fails cleanly without crash",
        r3e_bs.stderr,
    )


def test_workspace_memory(td):
    """Independent members should cost one compiler working set plus workspace metadata."""
    if not sys.platform.startswith("linux"):
        return
    root = os.path.join(td, "memory")
    members = [f"member{i}" for i in range(16)]
    for name in members:
        write_text(os.path.join(root, name, "sweat.json"), json.dumps({"name": name, "src": "src"}))
        write_text(os.path.join(root, name, "src", "main.swt"),
                   f'module {name}.main\nuse std.io (println)\nfn main() io {{ println("{name}") }}\n')

    def peak(command, count):
        write_text(os.path.join(root, "sweat.json"), json.dumps({"workspace": {"members": members[:count]}}))
        # Measure each compiler in a fresh process so earlier children cannot mask its peak.
        probe = """import resource, subprocess, sys
subprocess.run(sys.argv[1:], check=True, stdout=subprocess.DEVNULL)
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
"""
        return int(subprocess.check_output([sys.executable, "-c", probe, SWEAT, command, root, "--workspace"],
                                           text=True, timeout=60))

    for command in ("check", "build"):
        one, many = peak(command, 1), peak(command, len(members))
        check(many < one + 32 * 1024, f"{command} reuses workspace member storage",
              f"RSS for one and sixteen members: {one} KiB, {many} KiB")
    check(all(run_cmd([os.path.join(root, name, ".sweat", name)]).stdout.strip() == name
              for name in members), "workspace binaries retain distinct member data")

    for name in (members[0], members[-1]):
        write_text(os.path.join(root, name, "src", "main.swt"),
                   f"module {name}.main\nfn main() {{ unknown_{name}() }}\n")
    bad = run_cmd([SWEAT, "check", root, "--workspace", "--human"])
    check(bad.returncode == 1 and all("unknown_" + n in bad.stderr for n in (members[0], members[-1])),
          "workspace retains failures and flushes each member's diagnostics", bad.stderr)


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    SWEAT = args.compiler

    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat-t1-ws-ai-") as td:
        ws_dir = test_workspaces(td)
        test_workspace_memory(td)
        test_cfg_and_features(td)
        test_safety_guardrails(td)
        test_ai_fix_inspect_explain(td, ws_dir)
        test_impl_package_ownership(td)
        test_package_visibility(td)
        test_method_selection(td)
        test_static_method_inference(td)
        test_adversarial_regressions(td)

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
