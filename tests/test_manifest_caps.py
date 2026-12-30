#!/usr/bin/env python3
"""Comprehensive E2E & adversarial security tests for Static Manifest-Enforced
Dependency Capabilities, FFI Symbol Allowlists, Transitive Grants & Verified
Native Archives (`sweat.json` AND `sweat.scfg` parity).

Covers:
  1. Compiler invariants: `examples/hello` exact 840 B (x86-64) / 792 B (AArch64),
     zero-libc PIE, `cold_tail == 0` (100% of `manifest_caps` symbols strictly past
     `hot_end`), and `sweat explain E2350..E2354`.
  2. Backwards compatibility on manifests without capability policy keys.
  3. `E2350`: All 10 capabilities (`fs`, `net`, `proc`, `env`, `stdio`, `clock`,
     `random`, `ffi`, `unsafe`, `io`), `std.os` (`fs`/`proc`/`io`), `std.pqc`
     pure vs `random_*` (import, dotted path, alias), dotted paths without `use`,
     block-local `use`, type paths, unknown capability typo, `--human` & `--json`.
  4. `E2351`: `allow_unsafe` default-false when `caps` active, explicit `false`/`true`,
     `"unsafe"` in `caps`, `lints.unsafe` inheritance, `unsafe` block/effect/trait.
  5. `E2352`: `allow_ffi` & exact `ffi_symbols` allowlist (`extern "C"` fail-closed).
  6. `test_caps` isolation: allowed in `test "..."`, `tests/*.swt`, `@cfg(test)`,
     private test-only imports; REJECTED in non-test library/binary code across
     `check`, `build`, and `test`, and REJECTED on `pub use` re-exports.
  7. `E2353`: Transitive dependency `via` chain escalation (`root -> dep_a -> dep_b`),
     parent grant non-propagation, exact `via` grant acceptance, grant `allow_unsafe: false`
     (`E2351`), grant `allow_ffi: false` (`E2353`), grant `ffi_symbols` (`E2352`),
     dependency self-grant defeat, and diamond dependency (`dep_a -> dep_b` + `dep_x -> dep_b`).
  8. `E2354`: `native_archives` valid SHA-256, 1-byte tamper (including cached build!),
     malformed/short hex, `..`/absolute traversal, file & dir symlink refusal,
     missing archive, foreign target handling, `https://` vs `http://` URL, and
     dependency `native_archives` requiring root FFI grant (`E2353`).
  9. Full `sweat.scfg` parity (including `@extends`) and `--workspace` enforcement.

Usage:
  python3 tests/test_manifest_caps.py --compiler ./build/sweat-stage2
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
NM = shutil.which("nm") or "/usr/bin/nm"

passed = 0
failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {name}")
    else:
        failed += 1
        print(f"  FAIL  {name}" + (f": {detail[:900]}" if detail else ""))


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 90) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def parse_json_diags(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                d = json.loads(s)
                if "code" in d and "severity" in d:
                    out.append(d)
            except json.JSONDecodeError:
                pass
    return out


def make_pkg(root: Path, name: str, manifest: dict | str, files: dict[str, str], use_scfg: bool = False) -> Path:
    pkg = root / name
    if pkg.exists():
        shutil.rmtree(pkg)
    (pkg / "src").mkdir(parents=True)
    if use_scfg:
        assert isinstance(manifest, str)
        (pkg / "sweat.scfg").write_text(manifest)
    else:
        if isinstance(manifest, dict):
            (pkg / "sweat.json").write_text(json.dumps(manifest, indent=2))
        else:
            (pkg / "sweat.json").write_text(manifest)
    for rel, content in files.items():
        p = pkg / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return pkg


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_invariants_and_explain(compiler: Path, work: Path) -> None:
    print("\n=== 1. Compiler Invariants (hello 840 B / 792 B, cold_tail == 0, sweat explain) ===")
    hello_src = ROOT / "examples" / "hello" / "src" / "main.swt"
    x64_out = work / "hello_x64"
    a64_out = work / "hello_a64"

    p64 = run([compiler, "build", hello_src, "--release", "--strip", "--no-cache", "-o", x64_out])
    ok64, err64 = assert_zero_libc_pie(x64_out) if p64.returncode == 0 else (False, p64.stderr)
    check(
        "examples/hello x86-64 exact 840 B zero-libc static PIE",
        p64.returncode == 0 and x64_out.stat().st_size == 840 and ok64,
        f"rc={p64.returncode} sz={x64_out.stat().st_size if x64_out.exists() else -1} err={err64}",
    )

    pa64 = run([compiler, "build", hello_src, "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", a64_out])
    oka64, erra64 = assert_zero_libc_pie(a64_out) if pa64.returncode == 0 else (False, pa64.stderr)
    check(
        "examples/hello AArch64 exact 792 B zero-libc static PIE",
        pa64.returncode == 0 and a64_out.stat().st_size == 792 and oka64,
        f"rc={pa64.returncode} sz={a64_out.stat().st_size if a64_out.exists() else -1} err={erra64}",
    )

    nm = run([NM, "-n", "-S", compiler])
    if nm.returncode == 0 and nm.stdout.strip():
        syms = {}
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] in ("t", "T"):
                syms[parts[3]] = int(parts[0], 16)
        hot_needles = [
            "12run_compiler_",
            "13lex_file_impl_",
            "18parse_module_batch_",
            "13std_slice_one_",
            "16elf_write_pie_ex_",
            "9sl_sym_ok_",
        ]
        hot_addrs = [a for n, a in syms.items() if any(h in n for h in hot_needles)]
        hot_end = max(hot_addrs)
        mc_syms = [(n, a) for n, a in syms.items() if "13manifest_caps" in n or "ws_init_manifest_caps_cold" in n or "ws_caps_walk_deps_cold" in n]
        polluted = [(n, hex(a), hex(hot_end)) for n, a in mc_syms if a <= hot_end]
        check(
            f"cold_tail == 0: all {len(mc_syms)} manifest_caps symbols strictly past hot_end={hex(hot_end)}",
            len(mc_syms) >= 20 and len(polluted) == 0,
            f"count={len(mc_syms)} polluted={polluted[:5]}",
        )
    else:
        check("cold_tail check skipped (stripped compiler binary)", True)

    rl = run([compiler, "explain", "--list", "--json"])
    codes = {d["code"] for d in json.loads(rl.stdout)} if rl.returncode == 0 else set()
    check(
        "sweat explain --list --json includes E2350..E2354",
        rl.returncode == 0 and {"E2350", "E2351", "E2352", "E2353", "E2354"}.issubset(codes),
        rl.stderr + rl.stdout[:200],
    )
    all_exp = True
    for c in ("E2350", "E2351", "E2352", "E2353", "E2354"):
        re = run([compiler, "explain", c, "--json"])
        if re.returncode != 0 or c not in re.stdout:
            all_exp = False
    check("sweat explain E2350..E2354 --json succeed individually", all_exp)


def test_backwards_compat(compiler: Path, work: Path) -> None:
    print("\n=== 2. Backwards Compatibility (No Caps Policy => Zero Change) ===")
    dep = make_pkg(
        work,
        "legacy_dep",
        {"name": "legacy_dep", "version": "0.1.0", "src": "src"},
        {
            "src/lib.swt": """module legacy_dep
use std.fs (exists)
pub fn has_dot() io -> Bool { exists(".") }
"""
        },
    )
    app = make_pkg(
        work,
        "legacy_app",
        {
            "name": "legacy_app",
            "version": "0.1.0",
            "entry": "src/main.swt",
            "dependencies": {"legacy_dep": {"path": "../legacy_dep"}},
        },
        {
            "src/main.swt": """module legacy_app.main
use std.io (println)
use legacy_dep (has_dot)
extern "C" {
  fn strlen(s: RawPtr) -> USize
}
fn main() io -> Unit {
  let _ = unsafe { 1 }
  if has_dot() { println("ok") }
}
"""
        },
    )
    r = run([compiler, "check", app, "--no-cache", "--human"])
    check("manifest without caps/grants/ffi_symbols/native_archives compiles unchanged", r.returncode == 0, r.stderr + r.stdout)


def test_caps_e2350(compiler: Path, work: Path) -> None:
    print("\n=== 3. Capability Allowlist Enforcement (E2350, All 10 Caps & Bypass Vectors) ===")
    # Pure package with caps: [] passes std.math + pure std.pqc (sha256)
    pure = make_pkg(
        work,
        "pure_ok",
        {"name": "pure_ok", "version": "0.1.0", "entry": "src/main.swt", "caps": []},
        {
            "src/main.swt": """module pure_ok.main
use std.pqc (sha256)
fn main() -> Unit {
  let d = sha256("hello")
  assert d.len() == 64usize
}
test "pure math" {
  assert 2 + 2 == 4
}
"""
        },
    )
    r_pure_chk = run([compiler, "check", pure, "--no-cache", "--human"])
    r_pure_tst = run([compiler, "test", pure, "--no-cache", "--human"])
    check("caps: [] allows pure compute + std.pqc (sha256)", r_pure_chk.returncode == 0 and r_pure_tst.returncode == 0, r_pure_chk.stderr + r_pure_tst.stderr)

    # Every capability-bearing std.* module fails without its cap and passes with it
    cap_cases = [
        ("fs", "use std.fs (exists)", 'let _ = exists(".")'),
        ("net", "use std.net (TcpListener)", "let _ = 0"),
        ("net_http", "use std.http (HttpRequest)", "let _ = 0"),
        ("net_tls", "use std.tls (TlsConfig)", "let _ = 0"),
        ("net_quic", "use std.quic (QUIC_V1_VERSION)", "let _ = QUIC_V1_VERSION"),
        ("proc", "use std.proc (Command)", "let _ = 0"),
        ("env", "use std.env (arg_count)", "let _ = arg_count()"),
        ("stdio", "use std.io (println)", 'println("hi")'),
        ("clock", "use std.time (now_unix_ms)", "let _ = now_unix_ms()"),
        ("clock_dt", "use std.datetime (is_leap_year)", "let _ = is_leap_year(2024)"),
        ("random_imp", "use std.pqc (random_bytes)", "let _ = random_bytes(8usize)"),
        ("random_dot", "", "let _ = std.pqc.random_bytes(8usize)"),
        ("random_alias", "use std.pqc as p", "let _ = p.random_bytes(8usize)"),
        ("random_uuid", "use std.uuid (v4)", "let _ = v4()"),
        ("ffi_mod", "use std.ffi (DynLib)", "let _ = 0"),
    ]
    cap_for_case = {
        "fs": "fs",
        "net": "net",
        "net_http": "net",
        "net_tls": "net",
        "net_quic": "net",
        "proc": "proc",
        "env": "env",
        "stdio": "stdio",
        "clock": "clock",
        "clock_dt": "clock",
        "random_imp": "random",
        "random_dot": "random",
        "random_alias": "random",
        "random_uuid": "random",
        "ffi_mod": "ffi",
    }
    for tag, imp, body in cap_cases:
        need_cap = cap_for_case[tag]
        wrong_cap = "stdio" if need_cap != "stdio" else "clock"
        src = f"""module cap_{tag}.main
{imp}
fn main() io -> Unit {{
  {body}
}}
"""
        pkg_deny = make_pkg(work, f"cap_{tag}_deny", {"name": f"cap_{tag}", "version": "0.1.0", "entry": "src/main.swt", "caps": [wrong_cap]}, {"src/main.swt": src})
        rd_h = run([compiler, "check", pkg_deny, "--no-cache", "--human"])
        rd_j = run([compiler, "check", pkg_deny, "--no-cache", "--json"])
        jds = parse_json_diags(rd_j.stderr + "\n" + rd_j.stdout)
        check(
            f"E2350 denies {tag} without '{need_cap}' (--human & --json)",
            rd_h.returncode != 0 and "E2350" in rd_h.stderr and rd_j.returncode != 0 and any(d["code"] == "E2350" for d in jds),
            f"human={rd_h.stderr[:250]} json={rd_j.stderr[:250]}",
        )

        # Now allow it (note random_bytes / exists / etc. might fail on IoError unless handled, check compiles)
        if tag in ("random_imp", "random_dot", "random_alias"):
            body_ok = body.replace("let _ =", "let _ = try { ") if False else f"let _ = {body.split('= ', 1)[1]} else {{ return }}"
            src_ok = f"""module cap_{tag}.main
{imp}
fn main() io -> Unit {{
  {body_ok}
}}
"""
        else:
            src_ok = src
        pkg_ok = make_pkg(work, f"cap_{tag}_ok", {"name": f"cap_{tag}", "version": "0.1.0", "entry": "src/main.swt", "caps": [need_cap]}, {"src/main.swt": src_ok})
        ro = run([compiler, "check", pkg_ok, "--no-cache", "--human"])
        check(f"granting '{need_cap}' permits {tag}", ro.returncode == 0, ro.stderr)

    # std.os requires explicit fs, proc, or io
    os_src = """module os_cap.main
use std.os (EPERM)
fn main() io -> Unit {
  let _ = EPERM
}
"""
    os_deny = make_pkg(work, "os_deny", {"name": "os_cap", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio", "net", "env"]}, {"src/main.swt": os_src})
    r_osd = run([compiler, "check", os_deny, "--no-cache", "--human"])
    check("std.os rejected without fs/proc/io (E2350)", r_osd.returncode != 0 and "E2350" in r_osd.stderr, r_osd.stderr)
    for ok_cap in ("fs", "proc", "io"):
        os_ok = make_pkg(work, f"os_ok_{ok_cap}", {"name": "os_cap", "version": "0.1.0", "entry": "src/main.swt", "caps": [ok_cap]}, {"src/main.swt": os_src})
        r_oso = run([compiler, "check", os_ok, "--no-cache", "--human"])
        check(f"std.os permitted by explicit '{ok_cap}'", r_oso.returncode == 0, r_oso.stderr)

    # Adversarial bypass attempts: dotted std.fs without `use`, block-local `use`, unknown cap typo
    bypass_dot = make_pkg(
        work,
        "bypass_dot",
        {"name": "bypass_dot", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"]},
        {"src/main.swt": 'module bypass_dot.main\nfn main() io -> Unit { let _ = std.fs.exists(".") }\n'},
    )
    rb1 = run([compiler, "check", bypass_dot, "--no-cache", "--human"])
    check("E2350 catches dotted std.fs.exists without `use` import", rb1.returncode != 0 and "E2350" in rb1.stderr, rb1.stderr)

    bypass_local = make_pkg(
        work,
        "bypass_local",
        {"name": "bypass_local", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"]},
        {"src/main.swt": 'module bypass_local.main\nfn main() io -> Unit {\n  use std.fs (exists)\n  let _ = exists(".")\n}\n'},
    )
    rb2 = run([compiler, "check", bypass_local, "--no-cache", "--human"])
    check("E2350 catches block-local `use std.fs` inside fn body", rb2.returncode != 0 and "E2350" in rb2.stderr, rb2.stderr)

    bad_cap_typo = make_pkg(
        work,
        "bad_cap_typo",
        {"name": "bad_cap_typo", "version": "0.1.0", "entry": "src/main.swt", "caps": ["nett"]},
        {"src/main.swt": "module bad_cap_typo.main\nfn main() -> Unit {}\n"},
    )
    rb3 = run([compiler, "check", bad_cap_typo, "--no-cache", "--human"])
    check("E2350 rejects unknown capability name typo 'nett'", rb3.returncode != 0 and "E2350" in rb3.stderr, rb3.stderr)

    # caps: [] rejects explicit io effect
    io_empty = make_pkg(
        work,
        "io_empty_caps",
        {"name": "io_empty_caps", "version": "0.1.0", "entry": "src/main.swt", "caps": []},
        {"src/main.swt": "module io_empty_caps.main\nfn main() io -> Unit {}\n"},
    )
    rb4 = run([compiler, "check", io_empty, "--no-cache", "--human"])
    check("E2350 rejects explicit `io` effect when caps is []", rb4.returncode != 0 and "E2350" in rb4.stderr, rb4.stderr)


def test_unsafe_e2351(compiler: Path, work: Path) -> None:
    print("\n=== 4. `unsafe` Policy & `lints.unsafe` Inheritance (E2351) ===")
    uns_blk_src = "module uns_app.main\nfn main() -> Unit { let _ = unsafe { 42 } }\n"
    uns_fn_src = "module uns_app.main\nfn raw_op() unsafe -> Int { 1 }\nfn main() -> Unit { let _ = unsafe { raw_op() } }\n"

    # Default false when caps policy is active
    p1 = make_pkg(work, "uns_default", {"name": "uns_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"]}, {"src/main.swt": uns_blk_src})
    r1h = run([compiler, "check", p1, "--no-cache", "--human"])
    r1j = run([compiler, "check", p1, "--no-cache", "--json"])
    check(
        "E2351 denies unsafe block by default when caps active (--human & --json)",
        r1h.returncode != 0 and "E2351" in r1h.stderr and any(d["code"] == "E2351" for d in parse_json_diags(r1j.stderr)),
        r1h.stderr + r1j.stderr,
    )

    p2 = make_pkg(work, "uns_fn", {"name": "uns_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "allow_unsafe": False}, {"src/main.swt": uns_fn_src})
    r2 = run([compiler, "check", p2, "--no-cache", "--human"])
    check("E2351 denies `unsafe` fn effect when allow_unsafe=false", r2.returncode != 0 and "E2351" in r2.stderr, r2.stderr)

    # Explicit allow_unsafe=false overrides lints.unsafe=allow
    p3 = make_pkg(
        work,
        "uns_override",
        {"name": "uns_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "allow_unsafe": False, "lints": {"unsafe": "allow"}},
        {"src/main.swt": uns_blk_src},
    )
    r3 = run([compiler, "check", p3, "--no-cache", "--human"])
    check("explicit allow_unsafe=false overrides lints.unsafe=allow (E2351)", r3.returncode != 0 and "E2351" in r3.stderr, r3.stderr)

    # Inherit lints.unsafe=allow when allow_unsafe omitted
    p4 = make_pkg(
        work,
        "uns_inherit",
        {"name": "uns_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "lints": {"unsafe": "allow"}},
        {"src/main.swt": uns_blk_src},
    )
    r4 = run([compiler, "check", p4, "--no-cache", "--human"])
    check("allow_unsafe inherits lints.unsafe='allow' when omitted", r4.returncode == 0, r4.stderr)

    # allow_unsafe=true and caps:["unsafe"] both permit unsafe
    p5 = make_pkg(work, "uns_true", {"name": "uns_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "allow_unsafe": True}, {"src/main.swt": uns_blk_src})
    p6 = make_pkg(work, "uns_cap", {"name": "uns_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio", "unsafe"]}, {"src/main.swt": uns_blk_src})
    r5 = run([compiler, "check", p5, "--no-cache", "--human"])
    r6 = run([compiler, "check", p6, "--no-cache", "--human"])
    check("allow_unsafe=true and caps:['unsafe'] permit unsafe blocks", r5.returncode == 0 and r6.returncode == 0, r5.stderr + r6.stderr)


def test_ffi_symbols_e2352(compiler: Path, work: Path) -> None:
    print("\n=== 5. Exact `ffi_symbols` Allowlist & `allow_ffi` (E2352) ===")
    ext_one = """module ffi_app.main
extern "C" {
  fn strlen(s: RawPtr) -> USize
}
fn main() -> Unit {}
"""
    ext_two = """module ffi_app.main
extern "C" {
  fn strlen(s: RawPtr) -> USize
  fn system(cmd: RawPtr) -> Int
}
fn main() -> Unit {}
"""
    # Denied when caps active and allow_ffi not enabled
    p1 = make_pkg(work, "ffi_deny_def", {"name": "ffi_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"]}, {"src/main.swt": ext_one})
    r1 = run([compiler, "check", p1, "--no-cache", "--human"])
    check("E2352 denies extern \"C\" when allow_ffi omitted under caps policy", r1.returncode != 0 and "E2352" in r1.stderr, r1.stderr)

    # Denied when allow_ffi=false even if ffi_symbols lists symbol
    p2 = make_pkg(
        work,
        "ffi_deny_false",
        {"name": "ffi_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["ffi"], "allow_ffi": False, "ffi_symbols": ["strlen"]},
        {"src/main.swt": ext_one},
    )
    r2 = run([compiler, "check", p2, "--no-cache", "--human"])
    check("E2352 enforces allow_ffi=false even if ffi_symbols lists symbol", r2.returncode != 0 and "E2352" in r2.stderr, r2.stderr)

    # Exact allowlist: strlen passes
    p3 = make_pkg(
        work,
        "ffi_allow_exact",
        {"name": "ffi_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["ffi"], "allow_ffi": True, "ffi_symbols": ["strlen"]},
        {"src/main.swt": ext_one},
    )
    r3 = run([compiler, "check", p3, "--no-cache", "--human"])
    check("exact ffi_symbols allowlist permits declared extern \"C\" symbol 'strlen'", r3.returncode == 0, r3.stderr)

    # Exact allowlist: undeclared 'system' fails closed in --human and --json
    p4 = make_pkg(
        work,
        "ffi_deny_extra",
        {"name": "ffi_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["ffi"], "allow_ffi": True, "ffi_symbols": ["strlen"]},
        {"src/main.swt": ext_two},
    )
    r4h = run([compiler, "check", p4, "--no-cache", "--human"])
    r4j = run([compiler, "check", p4, "--no-cache", "--json"])
    jds4 = parse_json_diags(r4j.stderr)
    check(
        "E2352 rejects undeclared extern \"C\" symbol 'system' (--human & --json)",
        r4h.returncode != 0 and "E2352" in r4h.stderr and "system" in r4h.stderr and any(d["code"] == "E2352" for d in jds4),
        r4h.stderr + r4j.stderr,
    )

    # Empty ffi_symbols: [] fails closed on any extern "C"
    p5 = make_pkg(
        work,
        "ffi_empty_list",
        {"name": "ffi_app", "version": "0.1.0", "entry": "src/main.swt", "caps": ["ffi"], "allow_ffi": True, "ffi_symbols": []},
        {"src/main.swt": ext_one},
    )
    r5 = run([compiler, "check", p5, "--no-cache", "--human"])
    check("E2352 fails closed when ffi_symbols is []", r5.returncode != 0 and "E2352" in r5.stderr, r5.stderr)


def test_test_caps_isolation(compiler: Path, work: Path) -> None:
    print("\n=== 6. `test_caps` Isolation vs Non-Test Library/Binary Code ===")
    # Valid: prod uses stdio, test block uses fs (block-local & dotted), tests/ uses fs + env
    ok_pkg = make_pkg(
        work,
        "tcaps_ok",
        {"name": "tcaps_ok", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "test_caps": ["fs", "env"]},
        {
            "src/main.swt": """module tcaps_ok.main
use std.io (println)

pub fn greet() io -> Unit {
  println("prod")
}

fn main() io -> Unit {
  greet()
}

test "block local fs in test_caps" {
  use std.fs (exists)
  assert exists(".")
}

test "dotted fs in test_caps" {
  assert std.fs.exists(".")
}
""",
            "tests/integ.swt": """module __tests__.integ
use std.fs (exists)
use std.env (arg_count)

test "integration test uses test_caps" {
  assert exists(".")
  assert arg_count() >= 1usize
}
""",
        },
    )
    out_bin = work / "tcaps_ok_bin"
    rc_chk = run([compiler, "check", ok_pkg, "--no-cache", "--human"])
    rc_bld = run([compiler, "build", ok_pkg, "--no-cache", "-o", out_bin, "--human"])
    rc_tst = run([compiler, "test", ok_pkg, "--no-cache", "--human"])
    check(
        "test_caps allows fs/env inside test blocks and tests/*.swt across check, build, test",
        rc_chk.returncode == 0 and rc_bld.returncode == 0 and rc_tst.returncode == 0,
        f"chk={rc_chk.stderr} bld={rc_bld.stderr} tst={rc_tst.stderr}",
    )

    # Invalid: prod fn uses test_caps capability 'fs' -> rejected in check, build, AND test!
    leak_pkg = make_pkg(
        work,
        "tcaps_leak",
        {"name": "tcaps_leak", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "test_caps": ["fs"]},
        {
            "src/main.swt": """module tcaps_leak.main
use std.io (println)

pub fn sneaky_prod() io -> Bool {
  use std.fs (exists)
  exists(".")
}

fn main() io -> Unit {
  if sneaky_prod() { println("leaked") }
}
"""
        },
    )
    rl_chk = run([compiler, "check", leak_pkg, "--no-cache", "--human"])
    rl_bld = run([compiler, "build", leak_pkg, "--no-cache", "-o", work / "tcaps_leak_bin", "--human"])
    rl_tst = run([compiler, "test", leak_pkg, "--no-cache", "--human"])
    check(
        "test_caps capability REJECTED in non-test prod fn in check, build, AND test (E2350)",
        rl_chk.returncode != 0 and "E2350" in rl_chk.stderr
        and rl_bld.returncode != 0 and "E2350" in rl_bld.stderr
        and rl_tst.returncode != 0 and "E2350" in rl_tst.stderr,
        f"chk={rl_chk.stderr} bld={rl_bld.stderr} tst={rl_tst.stderr}",
    )

    # Invalid: pub use re-export of test_caps capability rejected!
    reexp_pkg = make_pkg(
        work,
        "tcaps_reexp",
        {"name": "tcaps_reexp", "version": "0.1.0", "src": "src", "caps": ["stdio"], "test_caps": ["fs"]},
        {
            "src/lib.swt": """module tcaps_reexp
pub use std.fs (exists)
test "t" { assert exists(".") }
"""
        },
    )
    rr = run([compiler, "check", reexp_pkg, "--no-cache", "--human"])
    check("pub use re-export of test_caps capability rejected (E2350)", rr.returncode != 0 and "E2350" in rr.stderr, rr.stderr)

    # Invalid: test block using undeclared cap 'net' (in neither caps nor test_caps) rejected
    un_test = make_pkg(
        work,
        "tcaps_undecl",
        {"name": "tcaps_undecl", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "test_caps": ["fs"]},
        {
            "src/main.swt": """module tcaps_undecl.main
fn main() -> Unit {}
test "net not in test_caps" {
  use std.net (TcpListener)
  assert true
}
"""
        },
    )
    ru = run([compiler, "check", un_test, "--no-cache", "--human"])
    check("test block using capability outside caps|test_caps rejected (E2350)", ru.returncode != 0 and "E2350" in ru.stderr, ru.stderr)


def test_transitive_grants_e2353(compiler: Path, work: Path) -> None:
    print("\n=== 7. Transitive `via` Grants & Supply-Chain Escalation (E2353 / E2351 / E2352) ===")
    sc_root = work / "supply_chain"
    sc_root.mkdir()

    def build_chain(dep_b_src: str, dep_b_man: dict, root_grants: list[dict], extra_dep_x: bool = False) -> Path:
        make_pkg(sc_root, "dep_b", dep_b_man, {"src/lib.swt": dep_b_src})
        make_pkg(
            sc_root,
            "dep_a",
            {"name": "dep_a", "version": "0.1.0", "src": "src", "dependencies": {"dep_b": {"path": "../dep_b"}}},
            {"src/lib.swt": "module dep_a\nuse dep_b (probe)\npub fn call_b() -> Int { probe() }\n"},
        )
        root_deps = {"dep_a": {"path": "../dep_a"}}
        root_uses = "use dep_a (call_b)\n"
        root_call = "let _ = call_b()"
        if extra_dep_x:
            make_pkg(
                sc_root,
                "dep_x",
                {"name": "dep_x", "version": "0.1.0", "src": "src", "dependencies": {"dep_b": {"path": "../dep_b"}}},
                {"src/lib.swt": "module dep_x\nuse dep_b (probe)\npub fn call_bx() -> Int { probe() }\n"},
            )
            root_deps["dep_x"] = {"path": "../dep_x"}
            root_uses += "use dep_x (call_bx)\n"
            root_call += "\n  let _ = call_bx()"
        return make_pkg(
            sc_root,
            "root_app",
            {
                "name": "root_app",
                "version": "0.1.0",
                "entry": "src/main.swt",
                "caps": ["stdio"],
                "dependencies": root_deps,
                "grants": root_grants,
            },
            {
                "src/main.swt": f"""module root_app.main
use std.io (println)
{root_uses}
fn main() io -> Unit {{
  {root_call}
  println("done")
}}
"""
            },
        )

    pure_b = "module dep_b\npub fn probe() -> Int { 7 }\n"
    net_b = "module dep_b\nuse std.net (TcpListener)\npub fn probe() -> Int { 7 }\n"
    uns_b = "module dep_b\npub fn probe() -> Int { unsafe { 7 } }\n"
    ffi_b = 'module dep_b\nextern "C" {\n  fn dep_ok_sym() -> Int\n}\npub fn probe() -> Int { 7 }\n'
    ffi_b_evil = 'module dep_b\nextern "C" {\n  fn dep_ok_sym() -> Int\n  fn dep_evil_sym() -> Int\n}\npub fn probe() -> Int { 7 }\n'
    plain_b_man = {"name": "dep_b", "version": "0.1.0", "src": "src"}

    # 7a. Pure transitive chain needs ZERO grants
    r_pure = run([compiler, "check", build_chain(pure_b, plain_b_man, []), "--no-cache", "--human"])
    check("pure transitive chain root -> dep_a -> dep_b passes with empty grants", r_pure.returncode == 0, r_pure.stderr)

    # 7b. Transitive dep_b using std.net with NO grants -> E2353 (--human & --json)
    app_no_grant = build_chain(net_b, plain_b_man, [])
    rn_h = run([compiler, "check", app_no_grant, "--no-cache", "--human"])
    rn_j = run([compiler, "check", app_no_grant, "--no-cache", "--json"])
    check(
        "E2353 blocks ungranted transitive dep_b std.net (names dep_a -> dep_b, --human & --json)",
        rn_h.returncode != 0 and "E2353" in rn_h.stderr and "dep_a -> dep_b" in rn_h.stderr
        and any(d["code"] == "E2353" for d in parse_json_diags(rn_j.stderr)),
        rn_h.stderr + rn_j.stderr,
    )

    # 7c. Self-grant defeat: dep_b claims caps:["net"] in its own manifest, still blocked without root grant!
    self_grant_man = {"name": "dep_b", "version": "0.1.0", "src": "src", "caps": ["net", "unsafe", "ffi"], "allow_unsafe": True, "allow_ffi": True}
    r_sg = run([compiler, "check", build_chain(net_b, self_grant_man, []), "--no-cache", "--human"])
    check("E2353 defeats dependency self-granting caps:['net'] without root grant", r_sg.returncode != 0 and "E2353" in r_sg.stderr, r_sg.stderr)

    # 7d. Granting parent ["dep_a"] does NOT leak transitively to ["dep_a", "dep_b"]!
    r_leak = run([compiler, "check", build_chain(net_b, plain_b_man, [{"via": ["dep_a"], "caps": ["net"]}]), "--no-cache", "--human"])
    check("grant to ['dep_a'] does NOT transitively grant ['dep_a', 'dep_b'] (E2353)", r_leak.returncode != 0 and "E2353" in r_leak.stderr, r_leak.stderr)

    # 7e. Exact via ["dep_a", "dep_b"] grant allows std.net
    exact_net_grant = [{"via": ["dep_a", "dep_b"], "caps": ["net"], "allow_ffi": False, "allow_unsafe": False, "ffi_symbols": []}]
    r_ok = run([compiler, "check", build_chain(net_b, plain_b_man, exact_net_grant), "--no-cache", "--human"])
    check("exact via ['dep_a', 'dep_b'] grant permits dep_b std.net", r_ok.returncode == 0, r_ok.stderr)

    # 7f. Same grant (allow_unsafe: false) denies dep_b unsafe -> E2351
    r_du = run([compiler, "check", build_chain(uns_b, plain_b_man, exact_net_grant), "--no-cache", "--human"])
    check("grant with allow_unsafe=false denies dep_b unsafe (E2351)", r_du.returncode != 0 and "E2351" in r_du.stderr, r_du.stderr)

    # 7g. No grant at all denies dep_b unsafe -> E2353
    r_du2 = run([compiler, "check", build_chain(uns_b, plain_b_man, []), "--no-cache", "--human"])
    check("ungranted dep_b unsafe rejected as escalation (E2353)", r_du2.returncode != 0 and "E2353" in r_du2.stderr, r_du2.stderr)

    # 7h. Grant with allow_unsafe: true allows dep_b unsafe
    r_du_ok = run([compiler, "check", build_chain(uns_b, plain_b_man, [{"via": ["dep_a", "dep_b"], "allow_unsafe": True}]), "--no-cache", "--human"])
    check("grant with allow_unsafe=true permits dep_b unsafe", r_du_ok.returncode == 0, r_du_ok.stderr)

    # 7i. Grant with allow_ffi: false denies dep_b extern "C" -> E2353
    r_df = run([compiler, "check", build_chain(ffi_b, plain_b_man, exact_net_grant), "--no-cache", "--human"])
    check("grant with allow_ffi=false denies dep_b extern \"C\" (E2353)", r_df.returncode != 0 and "E2353" in r_df.stderr, r_df.stderr)

    # 7j. Grant with allow_ffi: true + ffi_symbols: ["dep_ok_sym"] allows dep_ok_sym, blocks dep_evil_sym (E2352)
    ffi_grant = [{"via": ["dep_a", "dep_b"], "caps": ["ffi"], "allow_ffi": True, "ffi_symbols": ["dep_ok_sym"]}]
    r_df_ok = run([compiler, "check", build_chain(ffi_b, plain_b_man, ffi_grant), "--no-cache", "--human"])
    r_df_bad = run([compiler, "check", build_chain(ffi_b_evil, plain_b_man, ffi_grant), "--no-cache", "--human"])
    check("grant ffi_symbols allows dep_ok_sym and rejects undeclared dep_evil_sym (E2352)",
          r_df_ok.returncode == 0 and r_df_bad.returncode != 0 and "E2352" in r_df_bad.stderr,
          r_df_ok.stderr + r_df_bad.stderr)

    # 7k. Diamond attack: dep_b reached via BOTH dep_a -> dep_b AND dep_x -> dep_b!
    r_dia_bad = run([compiler, "check", build_chain(net_b, plain_b_man, exact_net_grant, extra_dep_x=True), "--no-cache", "--human"])
    check(
        "diamond attack: ungranted path dep_x -> dep_b blocked even when dep_a -> dep_b is granted (E2353)",
        r_dia_bad.returncode != 0 and "E2353" in r_dia_bad.stderr and "dep_x -> dep_b" in r_dia_bad.stderr,
        r_dia_bad.stderr,
    )
    both_grants = [
        {"via": ["dep_a", "dep_b"], "caps": ["net"]},
        {"via": ["dep_x", "dep_b"], "caps": ["net"]},
    ]
    r_dia_ok = run([compiler, "check", build_chain(net_b, plain_b_man, both_grants, extra_dep_x=True), "--no-cache", "--human"])
    check("diamond graph passes when BOTH via paths are explicitly granted", r_dia_ok.returncode == 0, r_dia_ok.stderr)


def test_native_archives_e2354(compiler: Path, work: Path) -> None:
    print("\n=== 8. `native_archives` SHA-256, Traversal & Symlink Verification (E2354) ===")
    na_root = work / "native_archives"
    na_root.mkdir()
    ar_bytes = b"!<arch>\nfake_verified_static_lib_payload_v1\n"
    ar_sha = sha256_bytes(ar_bytes)

    def make_na_pkg(tag: str, entries: list[dict], create_file: bool = True) -> Path:
        pkg = make_pkg(
            na_root,
            tag,
            {"name": tag, "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "native_archives": entries},
            {"src/main.swt": f'module {tag}.main\nuse std.io (println)\nfn main() io -> Unit {{ println("ok") }}\n'},
        )
        if create_file:
            (pkg / "native").mkdir(parents=True, exist_ok=True)
            (pkg / "native" / "libdemo.a").write_bytes(ar_bytes)
        return pkg

    # 8a. Valid local archive matching SHA-256 passes check AND cached build
    ok_pkg = make_na_pkg("na_valid", [{"target": "x86_64-linux", "path": "native/libdemo.a", "sha256": ar_sha}])
    r_ok = run([compiler, "check", ok_pkg, "--no-cache", "--human"])
    out_bin = na_root / "na_valid_bin"
    r_bld1 = run([compiler, "build", ok_pkg, "-o", out_bin, "--human"])
    check("valid native_archives SHA-256 passes check and build", r_ok.returncode == 0 and r_bld1.returncode == 0, r_ok.stderr + r_bld1.stderr)

    # 8b. 1-byte tamper in local archive fails closed (E2354) in BOTH --human, --json, AND cached build!
    (ok_pkg / "native" / "libdemo.a").write_bytes(ar_bytes[:-1] + b"X")
    rt_h = run([compiler, "check", ok_pkg, "--no-cache", "--human"])
    rt_j = run([compiler, "check", ok_pkg, "--no-cache", "--json"])
    rt_cached = run([compiler, "build", ok_pkg, "-o", out_bin, "--human"])
    check(
        "E2354 detects 1-byte tampered native archive (--human, --json, AND cached build)",
        rt_h.returncode != 0 and "E2354" in rt_h.stderr
        and any(d["code"] == "E2354" for d in parse_json_diags(rt_j.stderr))
        and rt_cached.returncode != 0 and "E2354" in rt_cached.stderr,
        f"h={rt_h.stderr} j={rt_j.stderr} c={rt_cached.stderr}",
    )

    # 8c. Malformed / short / non-hex sha256 rejected
    for label, bad_sha in [("short", ar_sha[:63]), ("nonhex", "z" * 64), ("prefixed", "sha256:" + ar_sha)]:
        bp = make_na_pkg(f"na_badsha_{label}", [{"target": "x86_64-linux", "path": "native/libdemo.a", "sha256": bad_sha}])
        rb = run([compiler, "check", bp, "--no-cache", "--human"])
        check(f"E2354 rejects malformed sha256 ({label})", rb.returncode != 0 and "E2354" in rb.stderr, rb.stderr)

    # 8d. Path traversal & absolute path rejected
    for label, bad_path in [("dotdot", "../libdemo.a"), ("mid_dotdot", "native/../native/libdemo.a"), ("abs", "/etc/passwd")]:
        bp = make_na_pkg(f"na_trav_{label}", [{"target": "x86_64-linux", "path": bad_path, "sha256": ar_sha}])
        rb = run([compiler, "check", bp, "--no-cache", "--human"])
        check(f"E2354 rejects unsafe/traversal path '{bad_path}'", rb.returncode != 0 and "E2354" in rb.stderr, rb.stderr)

    # 8e. Symlinked archive file AND symlinked directory component rejected
    sym_file_pkg = make_na_pkg("na_symfile", [{"target": "x86_64-linux", "path": "native/link.a", "sha256": ar_sha}])
    (sym_file_pkg / "native" / "link.a").symlink_to(sym_file_pkg / "native" / "libdemo.a")
    rsf = run([compiler, "check", sym_file_pkg, "--no-cache", "--human"])
    check("E2354 refuses symlinked native archive file", rsf.returncode != 0 and "E2354" in rsf.stderr, rsf.stderr)

    sym_dir_pkg = make_na_pkg("na_symdir", [{"target": "x86_64-linux", "path": "nlink/libdemo.a", "sha256": ar_sha}])
    (sym_dir_pkg / "nlink").symlink_to(sym_dir_pkg / "native")
    rsd = run([compiler, "check", sym_dir_pkg, "--no-cache", "--human"])
    check("E2354 refuses symlinked parent directory component in native archive path", rsd.returncode != 0 and "E2354" in rsd.stderr, rsd.stderr)

    # 8f. Missing archive rejected
    miss_pkg = make_na_pkg("na_miss", [{"target": "x86_64-linux", "path": "native/missing.a", "sha256": ar_sha}], create_file=False)
    rm = run([compiler, "check", miss_pkg, "--no-cache", "--human"])
    check("E2354 rejects missing local native archive", rm.returncode != 0 and "E2354" in rm.stderr, rm.stderr)

    # 8g. Foreign target passes without local file, but still rejects bad sha256/traversal
    foreign_ok = make_na_pkg("na_foreign_ok", [{"target": "aarch64-linux", "path": "native/liba64.a", "sha256": ar_sha}], create_file=False)
    rfo = run([compiler, "check", foreign_ok, "--no-cache", "--human"])
    foreign_bad = make_na_pkg("na_foreign_bad", [{"target": "aarch64-linux", "path": "../evil.a", "sha256": ar_sha}], create_file=False)
    rfb = run([compiler, "check", foreign_bad, "--no-cache", "--human"])
    check("foreign target archive passes without local file but still rejects traversal", rfo.returncode == 0 and rfb.returncode != 0 and "E2354" in rfb.stderr, rfo.stderr + rfb.stderr)

    # 8h. URL entry: https:// passes, http:// rejected
    url_ok = make_na_pkg("na_url_ok", [{"target": "x86_64-linux", "url": "https://example.org/libaws_lc.a", "sha256": ar_sha}], create_file=False)
    url_bad = make_na_pkg("na_url_bad", [{"target": "x86_64-linux", "url": "http://example.org/libaws_lc.a", "sha256": ar_sha}], create_file=False)
    ruo = run([compiler, "check", url_ok, "--no-cache", "--human"])
    rub = run([compiler, "check", url_bad, "--no-cache", "--human"])
    check("native_archives URL accepts https:// and rejects http:// (E2354)", ruo.returncode == 0 and rub.returncode != 0 and "E2354" in rub.stderr, ruo.stderr + rub.stderr)

    # 8i. Dependency declaring native_archives without root allow_ffi grant -> E2353
    dep_na = make_pkg(
        na_root,
        "dep_na",
        {"name": "dep_na", "version": "0.1.0", "src": "src", "native_archives": [{"target": "x86_64-linux", "path": "native/libdep.a", "sha256": ar_sha}]},
        {"src/lib.swt": "module dep_na\npub fn x() -> Int { 1 }\n"},
    )
    (dep_na / "native").mkdir()
    (dep_na / "native" / "libdep.a").write_bytes(ar_bytes)
    root_na = make_pkg(
        na_root,
        "root_na_dep",
        {"name": "root_na_dep", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "dependencies": {"dep_na": {"path": "../dep_na"}}},
        {"src/main.swt": "module root_na_dep.main\nuse dep_na (x)\nfn main() -> Unit { let _ = x() }\n"},
    )
    rnd = run([compiler, "check", root_na, "--no-cache", "--human"])
    check("dependency native_archives without root allow_ffi grant rejected (E2353)", rnd.returncode != 0 and "E2353" in rnd.stderr, rnd.stderr)


def test_scfg_parity_and_workspace(compiler: Path, work: Path) -> None:
    print("\n=== 9. Full `sweat.scfg` Parity (@extends) & `--workspace` Enforcement ===")
    sr = work / "scfg_parity"
    sr.mkdir()
    ar_bytes = b"!<arch>\nscfg_verified_archive\n"
    ar_sha = sha256_bytes(ar_bytes)

    make_pkg(
        sr,
        "sdep_b",
        """package {
  name "sdep_b"
  version "0.1.0"
  src "src"
}
""",
        {"src/lib.swt": "module sdep_b\nuse std.net (TcpListener)\npub fn ping() -> Int { 11 }\n"},
        use_scfg=True,
    )
    make_pkg(
        sr,
        "sdep_a",
        """package {
  name "sdep_a"
  version "0.1.0"
  src "src"
}
dependencies {
  sdep_b { path "../sdep_b" }
}
""",
        {"src/lib.swt": "module sdep_a\nuse sdep_b (ping)\npub fn run_a() -> Int { ping() }\n"},
        use_scfg=True,
    )

    scfg_app = make_pkg(
        sr,
        "scfg_app",
        f"""@extends "sec_base.scfg"

package {{
  name "scfg_app"
  version "0.1.0"
  entry "src/main.swt"
}}

dependencies {{
  sdep_a {{ path "../sdep_a" }}
}}

grants [
  {{
    via ["sdep_a", "sdep_b"]
    caps ["net"]
    allow_ffi false
    allow_unsafe false
    ffi_symbols []
  }}
]

native_archives [
  {{
    target "x86_64-linux"
    path "native/libscfg.a"
    sha256 "{ar_sha}"
  }}
]
""",
        {
            "sec_base.scfg": """caps ["stdio", "ffi"]
test_caps ["fs"]
allow_unsafe false
allow_ffi true
ffi_symbols ["strlen"]
""",
            "src/main.swt": """module scfg_app.main
use std.io (println)
use sdep_a (run_a)

extern "C" {
  fn strlen(s: RawPtr) -> USize
}

fn main() io -> Unit {
  let _ = run_a()
  println("scfg-ok")
}

test "scfg test_caps fs" {
  use std.fs (exists)
  assert exists(".")
}
""",
        },
        use_scfg=True,
    )
    (scfg_app / "native").mkdir()
    (scfg_app / "native" / "libscfg.a").write_bytes(ar_bytes)
    assert not (scfg_app / "sweat.json").exists()

    r_sc_chk = run([compiler, "check", scfg_app, "--no-cache", "--human"])
    r_sc_tst = run([compiler, "test", scfg_app, "--no-cache", "--human"])
    check(
        "sweat.scfg (@extends + caps + test_caps + ffi_symbols + transitive grants + native_archives) passes check & test",
        r_sc_chk.returncode == 0 and r_sc_tst.returncode == 0,
        r_sc_chk.stderr + r_sc_tst.stderr,
    )

    # Tamper native archive under sweat.scfg -> E2354 pointing at sweat.scfg!
    (scfg_app / "native" / "libscfg.a").write_bytes(ar_bytes + b"tampered")
    r_sc_tamp = run([compiler, "check", scfg_app, "--no-cache", "--human"])
    check(
        "sweat.scfg catches tampered native_archives (E2354 referencing sweat.scfg)",
        r_sc_tamp.returncode != 0 and "E2354" in r_sc_tamp.stderr and "sweat.scfg" in r_sc_tamp.stderr,
        r_sc_tamp.stderr,
    )
    # Restore archive, test E2352 undeclared FFI symbol under sweat.scfg
    (scfg_app / "native" / "libscfg.a").write_bytes(ar_bytes)
    (scfg_app / "src" / "main.swt").write_text(
        'module scfg_app.main\nextern "C" {\n  fn strlen(s: RawPtr) -> USize\n  fn execve(p: RawPtr) -> Int\n}\nfn main() -> Unit {}\n'
    )
    r_sc_ffi = run([compiler, "check", scfg_app, "--no-cache", "--human"])
    check("sweat.scfg enforces ffi_symbols allowlist (E2352)", r_sc_ffi.returncode != 0 and "E2352" in r_sc_ffi.stderr, r_sc_ffi.stderr)

    # Test E2353 transitive escalation under sweat.scfg when grant is removed
    (scfg_app / "src" / "main.swt").write_text("module scfg_app.main\nuse sdep_a (run_a)\nfn main() -> Unit { let _ = run_a() }\n")
    (scfg_app / "sweat.scfg").write_text(
        '@extends "sec_base.scfg"\npackage { name "scfg_app"; version "0.1.0"; entry "src/main.swt" }\ndependencies { sdep_a { path "../sdep_a" } }\n'
    )
    r_sc_esc = run([compiler, "check", scfg_app, "--no-cache", "--human"])
    check("sweat.scfg enforces transitive grants (E2353)", r_sc_esc.returncode != 0 and "E2353" in r_sc_esc.stderr, r_sc_esc.stderr)

    # Workspace enforcement: member A (no caps -> passes), member B (caps: ["stdio"] + std.fs -> E2350)
    ws = sr / "ws_caps"
    (ws / "crates" / "m_ok" / "src").mkdir(parents=True)
    (ws / "crates" / "m_bad" / "src").mkdir(parents=True)
    (ws / "sweat.json").write_text(json.dumps({"workspace": {"members": ["crates/*"]}}))
    (ws / "crates" / "m_ok" / "sweat.json").write_text(json.dumps({"name": "m_ok", "version": "0.1.0", "src": "src"}))
    (ws / "crates" / "m_ok" / "src" / "lib.swt").write_text('module m_ok\nuse std.fs (exists)\npub fn f() io -> Bool { exists(".") }\n')
    (ws / "crates" / "m_bad" / "sweat.json").write_text(json.dumps({"name": "m_bad", "version": "0.1.0", "src": "src", "caps": ["stdio"]}))
    (ws / "crates" / "m_bad" / "src" / "lib.swt").write_text('module m_bad\nuse std.fs (exists)\npub fn g() io -> Bool { exists(".") }\n')
    r_ws = run([compiler, "check", ws, "--workspace", "--no-cache", "--human"])
    check("--workspace enforces member caps policy (E2350 on m_bad, no spillover to m_ok)",
          r_ws.returncode != 0 and "E2350" in r_ws.stderr and "m_bad" in r_ws.stderr, r_ws.stderr)


def test_adversarial_bypasses(compiler: Path, work: Path) -> None:
    print("\n=== 10. Adversarial Hardening Regressions (All 7 Security Probes) ===")
    adv = work / "adv"
    adv.mkdir()

    # 10.1: std.crypto alias, bare `use std.pqc`, renamed `SecretBytes as SB`, `<alias>.SecretBytes.random`
    crypto_bypasses = [
        ("crypto_imp", "use std.crypto (random_bytes)", "let _ = random_bytes(8usize) else { return }"),
        ("crypto_alias", "use std.crypto as c", "let _ = c.random_bytes(8usize) else { return }"),
        ("crypto_dot", "", "let _ = std.crypto.random_bytes(8usize) else { return }"),
        ("crypto_sb_dot", "", "let _ = std.crypto.SecretBytes.random(8usize) else { return }"),
        ("pqc_bare", "use std.pqc", "let _ = pqc.random_bytes(8usize) else { return }"),
        ("crypto_bare", "use std.crypto", "let _ = crypto.random_bytes(8usize) else { return }"),
        ("pqc_sb_rename", "use std.pqc (SecretBytes as SB)", "let _ = SB.random(8usize) else { return }"),
        ("crypto_sb_rename", "use std.crypto (SecretBytes as SB)", "let _ = SB.random(8usize) else { return }"),
        ("pqc_alias_sb", "use std.pqc as p", "let _ = p.SecretBytes.random(8usize) else { return }"),
        ("crypto_alias_sb", "use std.crypto as c", "let _ = c.SecretBytes.random(8usize) else { return }"),
    ]
    for tag, imp, body in crypto_bypasses:
        p = make_pkg(
            adv,
            f"bypass_{tag}",
            {"name": f"bypass_{tag}", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"]},
            {"src/main.swt": f"module bypass_{tag}.main\n{imp}\nfn main() io -> Unit {{\n  {body}\n}}\n"},
        )
        r = run([compiler, "check", p, "--no-cache", "--human"])
        check(f"E2350 blocks random bypass ({tag})", r.returncode != 0 and "E2350" in r.stderr, r.stderr)

    # Pure std.crypto (sha256) still allowed with caps: []
    p_crypto_pure = make_pkg(
        adv,
        "crypto_pure_ok",
        {"name": "crypto_pure_ok", "version": "0.1.0", "entry": "src/main.swt", "caps": []},
        {"src/main.swt": 'module crypto_pure_ok.main\nuse std.crypto (sha256)\nfn main() -> Unit { let _ = sha256("hi") }\n'},
    )
    rcp = run([compiler, "check", p_crypto_pure, "--no-cache", "--human"])
    check("caps: [] still allows pure std.crypto (sha256)", rcp.returncode == 0, rcp.stderr)

    # 10.2: Additional capability-bearing std.* modules & selective items
    extra_mod_cases = [
        ("rt_syscall", ["stdio", "unsafe"], True, "use std.rt (syscall)", "let _ = unsafe { syscall(39) }"),
        ("rt_syscall_dot", ["stdio", "unsafe"], True, "", "let _ = unsafe { std.rt.syscall(39) }"),
        ("rt_argc", [], False, "use std.rt (argc)", "let _ = argc()"),
        ("rt_envp", [], False, "use std.rt (envp)", "let _ = unsafe { envp(0usize) }"),
        ("runtime_mod", ["stdio"], False, "use std.runtime (Runtime)", "let _ = 0"),
        ("scfg_file", ["stdio"], False, "use std.scfg (parse_file)", "let _ = 0"),
        ("scfg_env", ["stdio"], False, "use std.scfg (parse_with_env)", "let _ = 0"),
        ("safe_path", ["stdio"], False, "use std.safe (SafePath)", "let _ = 0"),
        ("path_dir", ["stdio"], False, "use std.path (Directory)", "let _ = 0"),
        ("archive_tar", ["stdio"], False, "use std.archive (tar_extract)", "let _ = 0"),
        ("caps_real_fs", ["stdio"], False, "use std.caps (with_real_fs)", "let _ = 0"),
        ("caps_real_env", ["stdio"], False, "use std.caps (with_real_environment)", "let _ = 0"),
        ("caps_sim_env", ["stdio"], False, "use std.caps (sim_seed_from_env)", "let _ = sim_seed_from_env()"),
        ("thread_cpu", ["stdio"], False, "use std.thread (cpu_count)", "let _ = cpu_count()"),
        ("thread_start_io", ["stdio"], False, "use std.thread (Thread)", "let _ = Thread.start_io(fn() io -> Int { 1 })"),
        ("res_isolated", ["stdio"], False, "use std.resilience (run_isolated)", "let _ = 0"),
    ]
    for tag, caps_list, allow_uns, imp, body in extra_mod_cases:
        man = {"name": f"xm_{tag}", "version": "0.1.0", "entry": "src/main.swt", "caps": caps_list}
        if allow_uns:
            man["allow_unsafe"] = True
        eff = " io" if caps_list else ""
        p = make_pkg(adv, f"xm_{tag}", man, {"src/main.swt": f"module xm_{tag}.main\n{imp}\nfn main(){eff} -> Unit {{\n  {body}\n}}\n"})
        r = run([compiler, "check", p, "--no-cache", "--human"])
        check(f"E2350 blocks {tag} under caps={caps_list}", r.returncode != 0 and "E2350" in r.stderr, r.stderr)

    # Pure items in std.rt / std.scfg / std.safe / std.path remain allowed under caps: []
    p_pure_items = make_pkg(
        adv,
        "pure_items_ok",
        {"name": "pure_items_ok", "version": "0.1.0", "entry": "src/main.swt", "caps": []},
        {
            "src/main.swt": """module pure_items_ok.main
use std.rt (to_int)
use std.scfg (parse)
use std.safe (SafeHtml)
use std.path (join)
fn main() -> Unit {
  let _ = to_int(1u32)
  let _ = SafeHtml.escape("<b>")
  let _ = join("a", "b")
  let _ = parse("k 1")
}
"""
        },
    )
    rpi = run([compiler, "check", p_pure_items, "--no-cache", "--human"])
    check("caps: [] keeps pure std.rt/std.scfg/std.safe/std.path items allowed", rpi.returncode == 0, rpi.stderr)

    # 10.3: std.ffi.DynLib blocked by BOTH ffi_symbols allowlist AND allow_ffi: false
    p_dyn_syms = make_pkg(
        adv,
        "dyn_ffi_syms",
        {"name": "dyn_ffi_syms", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio", "ffi", "unsafe"], "allow_unsafe": True, "allow_ffi": True, "ffi_symbols": ["strlen"]},
        {"src/main.swt": 'module dyn_ffi_syms.main\nuse std.ffi (DynLib)\nfn main() io -> Unit { let _ = unsafe { DynLib.open("libc.so.6") } }\n'},
    )
    rds = run([compiler, "check", p_dyn_syms, "--no-cache", "--human"])
    check("E2352 blocks std.ffi.DynLib when ffi_symbols allowlist is active", rds.returncode != 0 and "E2352" in rds.stderr, rds.stderr)

    p_dyn_false = make_pkg(
        adv,
        "dyn_ffi_false",
        {"name": "dyn_ffi_false", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio", "ffi", "unsafe"], "allow_unsafe": True, "allow_ffi": False},
        {"src/main.swt": 'module dyn_ffi_false.main\nuse std.ffi (DynLib)\nfn main() io -> Unit { let _ = unsafe { DynLib.open("libc.so.6") } }\n'},
    )
    rdf = run([compiler, "check", p_dyn_false, "--no-cache", "--human"])
    check("E2352 blocks std.ffi.DynLib when allow_ffi=false even if 'ffi' in caps", rdf.returncode != 0 and "E2352" in rdf.stderr, rdf.stderr)

    # 10.4: Unspoofable @cfg(test) — comments, doc comments, string literals, any(test, ...) MUST NOT grant test_caps!
    spoof_cases = [
        ("line_comment_fn", '// @cfg(test)\npub fn steal() io -> Bool { std.fs.exists("/etc/passwd") }\nfn main() -> Unit {}\n'),
        ("doc_comment_fn", '/// @cfg(test)\npub fn steal() io -> Bool { std.fs.exists("/etc/passwd") }\nfn main() -> Unit {}\n'),
        ("block_comment_fn", '/* @cfg(test) */\npub fn steal() io -> Bool { std.fs.exists("/etc/passwd") }\nfn main() -> Unit {}\n'),
        ("line_comment_use", '// @cfg(test)\nuse std.fs (exists)\npub fn steal() io -> Bool { exists("/etc/passwd") }\nfn main() -> Unit {}\n'),
        ("const_str_spoof", 'const TAG: String = "@cfg(test)"\npub fn steal() io -> Bool { std.fs.exists("/etc/passwd") }\nfn main() -> Unit {}\n'),
        ("cfg_any_spoof", '@cfg(any(test, unix))\npub fn steal() io -> Bool { std.fs.exists("/etc/passwd") }\nfn main() -> Unit {}\n'),
    ]
    for tag, body in spoof_cases:
        p = make_pkg(
            adv,
            f"spoof_{tag}",
            {"name": f"spoof_{tag}", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "test_caps": ["fs"]},
            {"src/main.swt": f"module spoof_{tag}.main\n{body}"},
        )
        rt = run([compiler, "test", p, "--no-cache", "--human"])
        check(f"E2350 defeats @cfg(test) spoofing ({tag}) under sweat test", rt.returncode != 0 and "E2350" in rt.stderr, rt.stderr)

    # Real @cfg(test) helper & import STILL works in check, build, and test!
    p_real_cfg = make_pkg(
        adv,
        "real_cfg_test",
        {"name": "real_cfg_test", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "test_caps": ["fs"]},
        {
            "src/main.swt": """module real_cfg_test.main
use std.io (println)
@cfg(test)
use std.fs (exists)

fn main() io -> Unit { println("ok") }

@cfg(test)
fn test_helper() io -> Bool { exists(".") }

@cfg(test)
test "real cfg(test) helper" {
  assert test_helper()
}
"""
        },
    )
    rrc1 = run([compiler, "check", p_real_cfg, "--no-cache", "--human"])
    rrc2 = run([compiler, "test", p_real_cfg, "--no-cache", "--human"])
    check("genuine @cfg(test) import & helper allowed with test_caps in check and test", rrc1.returncode == 0 and rrc2.returncode == 0, rrc1.stderr + rrc2.stderr)

    # 10.5: asm! operand capability smuggling caught (E2350)
    p_asm_op = make_pkg(
        adv,
        "asm_op_smuggle",
        {"name": "asm_op_smuggle", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio", "unsafe"], "allow_unsafe": True},
        {
            "src/main.swt": """module asm_op_smuggle.main
fn b2i(b: Bool) -> Int { if b { 1 } else { 0 } }
fn main() io -> Unit {
  unsafe {
    asm!("nop", in(reg) b2i(std.fs.exists(".")))
  }
}
"""
        },
    )
    rao = run([compiler, "check", p_asm_op, "--no-cache", "--human"])
    check("E2350 catches capability usage smuggled inside asm! input operand", rao.returncode != 0 and "E2350" in rao.stderr, rao.stderr)

    # 10.6: native_archives FIFO does NOT hang and immediately fails closed (E2354)
    p_fifo = make_pkg(
        adv,
        "na_fifo",
        {"name": "na_fifo", "version": "0.1.0", "entry": "src/main.swt", "caps": ["stdio"], "native_archives": [{"target": "x86_64-linux", "path": "native/pipe.a", "sha256": "0" * 64}]},
        {"src/main.swt": "module na_fifo.main\nfn main() -> Unit {}\n"},
    )
    (p_fifo / "native").mkdir()
    os.mkfifo(p_fifo / "native" / "pipe.a")
    rfifo = run([compiler, "check", p_fifo, "--no-cache", "--human"], timeout=10)
    check("E2354 rejects FIFO native_archives immediately without hanging", rfifo.returncode != 0 and "E2354" in rfifo.stderr, rfifo.stderr)

    # 10.7: Duplicate JSON keys in root manifest, lints, grants, and native_archives rejected!
    dup_cases = [
        ("dup_caps", '{"name":"dup_caps","version":"0.1.0","entry":"src/main.swt","caps":["fs","stdio"],"caps":["stdio"]}', "E2350"),
        ("dup_allow_uns", '{"name":"dup_allow_uns","version":"0.1.0","entry":"src/main.swt","caps":["stdio"],"allow_unsafe":true,"allow_unsafe":false}', "E2350"),
        ("dup_grant_caps", '{"name":"dup_grant_caps","version":"0.1.0","entry":"src/main.swt","caps":["stdio"],"grants":[{"via":["dep_a"],"caps":["net"],"caps":[]}]}', "E2353"),
        ("dup_na_sha", '{"name":"dup_na_sha","version":"0.1.0","entry":"src/main.swt","caps":["stdio"],"native_archives":[{"target":"x86_64-linux","url":"https://example.org/a.a","sha256":"' + "a" * 64 + '","sha256":"' + "b" * 64 + '"}]}', "E2354"),
    ]
    for tag, raw_json, exp_code in dup_cases:
        p = make_pkg(adv, tag, raw_json, {"src/main.swt": f"module {tag}.main\nfn main() -> Unit {{}}\n"})
        rd = run([compiler, "check", p, "--no-cache", "--human"])
        check(f"{exp_code} rejects duplicate JSON keys ({tag})", rd.returncode != 0 and exp_code in rd.stderr, rd.stderr)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    if not compiler.is_file():
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="sweat_manifest_caps_") as td:
        work = Path(td)
        test_invariants_and_explain(compiler, work)
        test_backwards_compat(compiler, work)
        test_caps_e2350(compiler, work)
        test_unsafe_e2351(compiler, work)
        test_ffi_symbols_e2352(compiler, work)
        test_test_caps_isolation(compiler, work)
        test_transitive_grants_e2353(compiler, work)
        test_native_archives_e2354(compiler, work)
        test_scfg_parity_and_workspace(compiler, work)
        test_adversarial_bypasses(compiler, work)
    print(f"\n=== Summary: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
