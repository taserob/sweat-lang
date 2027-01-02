#!/usr/bin/env python3
"""End-to-end verification suite for `--strip-syms` and `sweat-native` (x86-64 & AArch64).

Checks:
  1. `--strip-syms` opt-in symbol stripping on Linux ELF64 executables (both
     `elf_write_pie_ex` and globals-bearing `bm_elf_write_img_*` paths), while
     preserving default `--strip` invariants (`840 B` x86-64 / `792 B` AArch64
     `examples/hello` and intact `.symtab` for `nm`).
  2. `sweat-native` (x86-64 & AArch64) binary size budgets (`aarch64 <= 6.5 MiB`),
     ELF security invariants (`0 PT_INTERP`, `0 RWX`, NX `PT_GNU_STACK`,
      `0 .symtab`, `0 .strtab`, `0 .data`), and backend/tool DCE on both targets.
  3. Full developer workflows on BOTH `sweat-native` (x86-64) AND
     `sweat-native-aarch64` (under `qemu-aarch64-static`): `version`, `help`,
     `init`, `clean`, `fmt --check`, `check`, `lint`, `build --no-opt --incremental`
     (cold + still + fn-relink), `build --release --strip --strip-syms`, `run`,
     `test --incremental` (cold + still + `--filter` + `--shuffle` + `--list` +
     `--format json|junit|tap` + `--check-leaks` + failing/panic test detection),
     multi-module + path-dependency projects, core stdlib coverage, `broken/`
     error rejection, and excluded SDK-only module diagnostics (`std.sqlite`).
  4. Official `make release-native` tarball layout, `.sha256` verification, and
     self-hosting fixpoint (`stage2 == stage3` SHA-256).
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU_A64 = shutil.which("qemu-aarch64-static") or "/usr/bin/qemu-aarch64-static"
HAS_QEMU = os.path.isfile(QEMU_A64) and os.access(QEMU_A64, os.X_OK)

STAGE2 = os.path.join(REPO, "build", "sweat-stage2")
NATIVE_X64 = os.path.join(REPO, "build", "sweat-native")
NATIVE_A64 = os.path.join(REPO, "build", "sweat-native-aarch64")
NATIVE_PKG = os.path.join(REPO, "build", "sweat-native-pkg")
with open(os.path.join(REPO, "compiler", "sweat.json"), encoding="utf-8") as _vf:
    COMPILER_VERSION = json.load(_vf)["version"]
RELEASE_BASE = f"sweat-{COMPILER_VERSION}"

A64_SIZE_LIMIT = int(6.5 * 1024 * 1024)  # 6,815,744 B (6.50 MiB)
X64_SIZE_LIMIT = int(11.0 * 1024 * 1024)


def run_cmd(cmd, cwd=REPO, check=True, env=None, timeout=180):
    res = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise AssertionError(
            f"command failed ({res.returncode}): {cmd}\n"
            f"STDOUT:\n{res.stdout[:800]}\nSTDERR:\n{res.stderr[:800]}"
        )
    return res


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_elf_info(path):
    ph = run_cmd(["readelf", "-lW", path]).stdout
    sh = run_cmd(["readelf", "-SW", path]).stdout
    has_interp = "INTERP" in ph
    has_rwx = False
    nx_stack = False
    for line in ph.splitlines():
        s = line.strip()
        if s.startswith("LOAD") and "RWE" in s:
            has_rwx = True
        if s.startswith("GNU_STACK"):
            nx_stack = "RWE" not in s and "E" not in s.split()[-2]
    sections = {}
    for line in sh.splitlines():
        m = re.match(
            r"\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)",
            line,
        )
        if m:
            sections[m.group(1)] = int(m.group(2), 16)
    return {
        "has_interp": has_interp,
        "has_rwx": has_rwx,
        "nx_stack": nx_stack,
        "sections": sections,
        "size": os.path.getsize(path),
    }


def run_target_bin(path, arch, args=None):
    cmd = ([QEMU_A64, path] if arch == "aarch64" else [path]) + (args or [])
    return run_cmd(cmd)


class TasDiskSlimTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.isfile(STAGE2):
            run_cmd(["make", "bootstrap"], cwd=REPO, timeout=300)
        if not (os.path.isfile(NATIVE_X64) and os.path.isfile(NATIVE_A64)):
            run_cmd(["make", "sweat-native"], cwd=REPO, timeout=300)

    def test_01_strip_syms_flag_and_hello_invariants(self):
        """Default --strip keeps exact 840 B / 792 B hello; --strip-syms omits .symtab/.strtab."""
        with tempfile.TemporaryDirectory(prefix="sweat-ss-") as tmp:
            # 1. examples/hello default --strip vs --strip --strip-syms
            for arch, flag, exact_strip in [
                ("x86_64", [], 840),
                ("aarch64", ["--target", "aarch64"], 792),
            ]:
                if arch == "aarch64" and not HAS_QEMU:
                    continue
                out_s = os.path.join(tmp, f"hello_{arch}_s")
                out_ss = os.path.join(tmp, f"hello_{arch}_ss")
                run_cmd([STAGE2, "build", "examples/hello", "--release", "--strip", "--no-cache", "-o", out_s] + flag)
                run_cmd([STAGE2, "build", "examples/hello", "--release", "--strip", "--strip-syms", "--no-cache", "-o", out_ss] + flag)

                info_s = parse_elf_info(out_s)
                info_ss = parse_elf_info(out_ss)
                self.assertEqual(info_s["size"], exact_strip, f"{arch} default --strip hello must stay {exact_strip} B")
                self.assertIn(".symtab", info_s["sections"])

                self.assertLess(info_ss["size"], exact_strip, f"{arch} --strip-syms must shrink hello")
                self.assertNotIn(".symtab", info_ss["sections"])
                self.assertNotIn(".strtab", info_ss["sections"])
                self.assertFalse(info_ss["has_interp"])
                self.assertFalse(info_ss["has_rwx"])
                self.assertTrue(info_ss["nx_stack"])

                self.assertEqual(run_target_bin(out_s, arch).stdout.strip(), "Hello, world!")
                self.assertEqual(run_target_bin(out_ss, arch).stdout.strip(), "Hello, world!")

            # 2. Globals-bearing executable (exercises bm_elf_write_img_* + elf_strip_syms_inplace_cold)
            gsrc = os.path.join(tmp, "globals_app.swt")
            with open(gsrc, "w", encoding="utf-8") as f:
                f.write(
                    "module globals_app\n"
                    "use std.io (println)\n"
                    "var COUNTER: U64 = 0u64\n"
                    "fn bump(v: U64) -> U64 {\n"
                    "  COUNTER = COUNTER + v\n"
                    "  COUNTER\n"
                    "}\n"
                    "fn main() io -> Unit {\n"
                    "  let a = bump(19u64)\n"
                    "  let b = bump(23u64)\n"
                    "  println(String.from_u64(a + b))\n"
                    "}\n"
                )
            for arch, flag in [("x86_64", []), ("aarch64", ["--target", "aarch64"])]:
                if arch == "aarch64" and not HAS_QEMU:
                    continue
                g_s = os.path.join(tmp, f"g_{arch}_s")
                g_ss = os.path.join(tmp, f"g_{arch}_ss")
                run_cmd([STAGE2, "build", gsrc, "--release", "--strip", "--no-cache", "-o", g_s] + flag)
                run_cmd([STAGE2, "build", gsrc, "--release", "--strip", "--strip-syms", "--no-cache", "-o", g_ss] + flag)
                is_s = parse_elf_info(g_s)
                is_ss = parse_elf_info(g_ss)
                self.assertIn(".symtab", is_s["sections"])
                self.assertNotIn(".symtab", is_ss["sections"])
                self.assertNotIn(".strtab", is_ss["sections"])
                self.assertLess(is_ss["size"], is_s["size"])
                self.assertFalse(is_ss["has_interp"])
                self.assertFalse(is_ss["has_rwx"])
                self.assertTrue(is_ss["nx_stack"])
                self.assertEqual(run_target_bin(g_ss, arch).stdout.strip(), "61")

            # 3. Cache-key isolation: --strip vs --strip --strip-syms must not collide
            cdir = os.path.join(tmp, "cache")
            c_s = os.path.join(tmp, "cached_s")
            c_ss = os.path.join(tmp, "cached_ss")
            run_cmd([STAGE2, "build", "examples/hello", "--release", "--strip", "--cache-dir", cdir, "-o", c_s])
            run_cmd([STAGE2, "build", "examples/hello", "--release", "--strip", "--strip-syms", "--cache-dir", cdir, "-o", c_ss])
            self.assertIn(".symtab", parse_elf_info(c_s)["sections"])
            self.assertNotIn(".symtab", parse_elf_info(c_ss)["sections"])

    def test_02_native_binary_sizes_security_and_dce(self):
        """sweat-native binaries hit size budget, ELF security invariants, and AArch64 DCE."""
        a64 = parse_elf_info(NATIVE_A64)
        x64 = parse_elf_info(NATIVE_X64)

        self.assertLessEqual(
            a64["size"],
            A64_SIZE_LIMIT,
            f"sweat-native-aarch64 {a64['size']:,} B ({a64['size']/1048576:.3f} MiB) exceeds 6.5 MiB budget",
        )
        self.assertLessEqual(
            x64["size"],
            X64_SIZE_LIMIT,
            f"sweat-native x86-64 {x64['size']:,} B ({x64['size']/1048576:.3f} MiB) exceeds 11.0 MiB budget",
        )

        for name, info in [("aarch64", a64), ("x86_64", x64)]:
            self.assertFalse(info["has_interp"], f"{name} must be static (0 PT_INTERP)")
            self.assertFalse(info["has_rwx"], f"{name} must have 0 RWX segments")
            self.assertTrue(info["nx_stack"], f"{name} must have NX PT_GNU_STACK")
            self.assertNotIn(".symtab", info["sections"], f"{name} must have 0 .symtab")
            self.assertNotIn(".strtab", info["sections"], f"{name} must have 0 .strtab")
            self.assertEqual(info["sections"].get(".data", 0), 0, f"{name} must have 0 .data bytes")

        # Both native builds omit the other backend and the SDK-only tools.
        with tempfile.TemporaryDirectory(prefix="sweat-dce-") as tmp:
            sdk_only = [
                "12codegen_wasm", # sweatc.codegen_wasm
                "6studio",        # sweatc.studio
                "11agent_tools",  # sweatc.agent_tools
                "7pkg_doc",       # sweatc.pkg_doc
                "11stdlib_pack",  # sweatc.stdlib_pack (replaced by SWNP core_pack.bin)
                "11stdlib_data18std_data_cold_blob",  # cold source is compressed in SWNP
                "7cas_vcs11vcs_", # sweatc.cas_vcs VCS commands
            ]
            for arch, backend, other in [
                ("aarch64", "11codegen_a64", ["7codegen", "3x64", "10simd_loops"]),
                ("x86_64", "7codegen", ["11codegen_a64", "3a64", "13rt_crypto_a64"]),
            ]:
                with self.subTest(target=arch):
                    path = os.path.join(tmp, f"sweat-native-{arch}-syms")
                    run_cmd([
                        STAGE2, "build", NATIVE_PKG, "--target", arch,
                        "--release", "--strip", "--no-cache", "-o", path,
                    ])
                    symbols = run_cmd(["nm", path]).stdout
                    self.assertIn(f"_SW6sweatc{backend}", symbols)
                    for forbidden in other + sdk_only:
                        self.assertNotIn(
                            f"_SW6sweatc{forbidden}",
                            symbols,
                            f"sweat-native-{arch} unexpectedly linked sweatc.{forbidden}",
                        )

    def _run_full_compiler_workflow(self, compiler_cmd, arch):
        with tempfile.TemporaryDirectory(prefix=f"sweat-nat-{arch}-") as tmp:
            # 1. version & help
            v = run_cmd(compiler_cmd + ["--version"]).stdout
            self.assertIn(f"sweat {COMPILER_VERSION}", v)
            h = run_cmd(compiler_cmd + ["--help"]).stdout
            self.assertIn("--strip-syms", h)

            # 2. init + clean
            init_dir = os.path.join(tmp, "hello_init")
            run_cmd(compiler_cmd + ["init", init_dir])
            self.assertTrue(os.path.isfile(os.path.join(init_dir, "sweat.json")))
            self.assertTrue(os.path.isfile(os.path.join(init_dir, "src", "main.swt")))
            init_bin = os.path.join(init_dir, "build", "hello_init")
            run_cmd(compiler_cmd + ["build", ".", "--no-opt", "--incremental"], cwd=init_dir)
            self.assertTrue(os.path.isfile(init_bin))
            self.assertTrue(os.path.isdir(os.path.join(init_dir, ".sweat")))
            run_cmd(compiler_cmd + ["clean", ".", "--dry-run"], cwd=init_dir)
            self.assertTrue(os.path.isdir(os.path.join(init_dir, ".sweat")))
            run_cmd(compiler_cmd + ["clean", "."], cwd=init_dir)
            self.assertFalse(os.path.exists(os.path.join(init_dir, ".sweat")))

            # 3. examples/hello exact 840 B / 792 B with --strip AND smaller with --strip-syms
            hello_s = os.path.join(tmp, "hello_s")
            hello_ss = os.path.join(tmp, "hello_ss")
            run_cmd(compiler_cmd + ["build", "examples/hello", "--release", "--strip", "--no-cache", "-o", hello_s])
            run_cmd(compiler_cmd + ["build", "examples/hello", "--release", "--strip", "--strip-syms", "--no-cache", "-o", hello_ss])
            expected_hello = 792 if arch == "aarch64" else 840
            self.assertEqual(os.path.getsize(hello_s), expected_hello)
            self.assertLess(os.path.getsize(hello_ss), expected_hello)
            self.assertNotIn(".symtab", parse_elf_info(hello_ss)["sections"])
            self.assertEqual(run_target_bin(hello_s, arch).stdout.strip(), "Hello, world!")
            self.assertEqual(run_target_bin(hello_ss, arch).stdout.strip(), "Hello, world!")

            # 4. Multi-module project with local path dependency, stdlib modules, tests, lint, fmt
            dep_dir = os.path.join(tmp, "mylib")
            app_dir = os.path.join(tmp, "myapp")
            os.makedirs(os.path.join(dep_dir, "src"))
            os.makedirs(os.path.join(app_dir, "src"))
            os.makedirs(os.path.join(app_dir, "tests"))

            with open(os.path.join(dep_dir, "sweat.json"), "w", encoding="utf-8") as f:
                json.dump({"name": "mylib", "version": "0.1.0", "src": "src"}, f)
            with open(os.path.join(dep_dir, "src", "calc.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module mylib.calc\n\n"
                    "pub fn score(x: Int) -> Int {\n"
                    "  x * 3 + 7\n"
                    "}\n"
                )

            with open(os.path.join(app_dir, "sweat.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "name": "myapp",
                        "version": "0.1.0",
                        "src": "src",
                        "dependencies": {"mylib": {"path": "../mylib"}},
                        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
                    },
                    f,
                )
            with open(os.path.join(app_dir, "src", "helper.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module myapp.helper\n\n"
                    "use mylib.calc (score)\n"
                    "use std.collections (sort_u32s)\n"
                    "use std.json (parse_tape)\n"
                    "use std.pqc (bytes_to_hex, sha256_bytes)\n"
                    "use std.regex (Regex)\n\n"
                    "pub fn compute(n: Int) -> Int {\n"
                    "  var xs: List[U32] = [3u32, 1u32, 2u32]\n"
                    "  sort_u32s(inout xs)\n"
                    "  var m: Map[Int, Int] = Map.empty()\n"
                    "  let _ = (inout m).insert(1, score(n))\n"
                    "  let base = m.get(1).unwrap_or(0)\n"
                    "  let _ = parse_tape(\"{\\\"k\\\":1}\")\n"
                    "  let h = bytes_to_hex(sha256_bytes(\"sweat\".as_bytes()))\n"
                    "  let re = Regex.compile(\"[a-f0-9]+\")\n"
                    "  let ok = re.is_match(h)\n"
                    "  if ok && xs[0usize] == 1u32 { base } else { 0 }\n"
                    "}\n"
                )
            with open(os.path.join(app_dir, "src", "main.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module myapp.main\n\n"
                    "use myapp.helper (compute)\n"
                    "use std.env (args)\n"
                    "use std.io (println)\n\n"
                    "fn main() io -> Unit {\n"
                    "  let av = args()\n"
                    "  let extra = if av.len() > 1usize { 1 } else { 0 }\n"
                    "  println(compute(10 + extra).to_string())\n"
                    "}\n"
                )
            with open(os.path.join(app_dir, "tests", "app_test.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module tests.app_test\n\n"
                    "use myapp.helper (compute)\n\n"
                    "test \"compute_basic\" {\n"
                    "  assert(compute(10) == 37)\n"
                    "}\n\n"
                    "test \"compute_zero\" {\n"
                    "  assert(compute(0) == 7)\n"
                    "}\n\n"
                    "@ignore\n"
                    "test \"skipped_case\" {\n"
                    "  assert(false)\n"
                    "}\n"
                )

            # check, lint, fmt --check
            run_cmd(compiler_cmd + ["check", app_dir, "--forbid-unsafe", "--deny-warnings", "--strict-security", "--json"])
            run_cmd(compiler_cmd + ["lint", app_dir])
            run_cmd(compiler_cmd + ["fmt", "--check", os.path.join(app_dir, "src", "main.swt")])

            # fmt --check rejects unformatted code
            bad_fmt = os.path.join(tmp, "bad_fmt.swt")
            with open(bad_fmt, "w", encoding="utf-8") as f:
                f.write("module bad_fmt\nfn   main()  ->  Unit  {   }\n")
            r_fmt = run_cmd(compiler_cmd + ["fmt", "--check", bad_fmt], check=False)
            self.assertNotEqual(r_fmt.returncode, 0)

            # build --no-opt --incremental (cold -> still -> single-fn edit relink)
            dev_bin = os.path.join(tmp, "myapp_dev")
            run_cmd(compiler_cmd + ["build", app_dir, "--no-opt", "--incremental", "-o", dev_bin])
            self.assertEqual(run_target_bin(dev_bin, arch).stdout.strip(), "37")
            # still hit
            run_cmd(compiler_cmd + ["build", app_dir, "--no-opt", "--incremental", "-o", dev_bin])
            self.assertEqual(run_target_bin(dev_bin, arch).stdout.strip(), "37")
            # edit function body in mylib/src/calc.swt -> verify relink updates output!
            calc_p = os.path.join(dep_dir, "src", "calc.swt")
            with open(calc_p, encoding="utf-8") as cf:
                calc_orig = cf.read()
            with open(calc_p, "w", encoding="utf-8") as f:
                f.write(calc_orig.replace("x * 3 + 7", "x * 4 + 2"))
            run_cmd(compiler_cmd + ["build", app_dir, "--no-opt", "--incremental", "-o", dev_bin])
            self.assertEqual(run_target_bin(dev_bin, arch).stdout.strip(), "42")
            with open(calc_p, "w", encoding="utf-8") as f:
                f.write(calc_orig)

            # build --release --strip --strip-syms + run with forwarded args
            rel_bin = os.path.join(tmp, "myapp_rel")
            run_cmd(compiler_cmd + ["build", app_dir, "--release", "--strip", "--strip-syms", "--no-cache", "-o", rel_bin])
            rel_info = parse_elf_info(rel_bin)
            self.assertNotIn(".symtab", rel_info["sections"])
            self.assertFalse(rel_info["has_interp"])
            self.assertFalse(rel_info["has_rwx"])
            self.assertEqual(run_target_bin(rel_bin, arch).stdout.strip(), "37")
            self.assertEqual(run_target_bin(rel_bin, arch, ["arg1"]).stdout.strip(), "40")

            r_run = run_cmd(compiler_cmd + ["run", app_dir, "--no-opt", "--", "arg1"])
            self.assertEqual(r_run.stdout.strip(), "40")

            # test --incremental (cold + still + formats + filter + list + shuffle + check-leaks)
            rt1 = run_cmd(compiler_cmd + ["test", app_dir, "--no-opt", "--incremental"]).stdout
            self.assertIn("2 passed; 0 failed; 1 ignored", rt1)
            rt2 = run_cmd(compiler_cmd + ["test", app_dir, "--no-opt", "--incremental"]).stdout
            self.assertIn("2 passed; 0 failed; 1 ignored", rt2)
            rt_list = run_cmd(compiler_cmd + ["test", app_dir, "--list"]).stdout
            self.assertIn("compute_basic", rt_list)
            rt_filt = run_cmd(compiler_cmd + ["test", app_dir, "--no-opt", "--filter", "compute_zero"]).stdout
            self.assertIn("1 passed; 0 failed; 0 ignored", rt_filt)
            rt_json = run_cmd(compiler_cmd + ["test", app_dir, "--no-opt", "--format", "json"]).stdout
            parsed_j = json.loads(rt_json)
            self.assertEqual(parsed_j["passed"], 2)
            self.assertEqual(parsed_j["failed"], 0)
            self.assertEqual(parsed_j["ignored"], 1)
            rt_junit = run_cmd(compiler_cmd + ["test", app_dir, "--no-opt", "--format", "junit"]).stdout
            self.assertIn("<testsuite", rt_junit)
            rt_tap = run_cmd(compiler_cmd + ["test", app_dir, "--no-opt", "--format", "tap"]).stdout
            self.assertIn("TAP version 13", rt_tap)
            run_cmd(compiler_cmd + ["test", app_dir, "--no-opt", "--shuffle", "--check-leaks"])

            # Failing / panicking test MUST fail with non-zero exit code (not silently pass!)
            fail_src = os.path.join(tmp, "fail_test.swt")
            with open(fail_src, "w", encoding="utf-8") as f:
                f.write(
                    "module fail_test\n"
                    "test \"ok_first\" { assert(1 + 1 == 2) }\n"
                    "test \"oob_second\" {\n"
                    "  let b = Bytes.with_capacity(2)\n"
                    "  assert(b[5usize] == 0u8)\n"
                    "}\n"
                )
            rf = run_cmd(compiler_cmd + ["test", fail_src, "--no-opt", "--no-cache"], check=False)
            self.assertNotEqual(rf.returncode, 0, "panicking test must return non-zero exit code")
            self.assertIn("[PASS] ok_first", rf.stdout)
            self.assertIn("[FAIL] oob_second", rf.stdout)

            # Compile-time broken code rejection
            broken_src = os.path.join(tmp, "broken_type.swt")
            with open(broken_src, "w", encoding="utf-8") as f:
                f.write("module broken_type\nfn main() -> Unit { let x: Int = \"oops\"; let _ = x }\n")
            rb = run_cmd(compiler_cmd + ["check", broken_src, "--no-cache"], check=False)
            self.assertNotEqual(rb.returncode, 0)

            # Excluded heavy SDK module diagnostic (clean E0401, no crash)
            sdk_only = os.path.join(tmp, "need_sqlite.swt")
            with open(sdk_only, "w", encoding="utf-8") as f:
                f.write("module need_sqlite\nuse std.sqlite (Database)\nfn main() -> Unit {}\n")
            rs = run_cmd(compiler_cmd + ["check", sdk_only, "--no-cache"], check=False)
            self.assertNotEqual(rs.returncode, 0)
            self.assertIn("E0401", rs.stderr)
            self.assertIn("full Sweat SDK", rs.stderr)

    def test_03_native_x64_full_workflows(self):
        """sweat-native (x86-64) passes all developer, incremental, test, and error workflows."""
        self._run_full_compiler_workflow([NATIVE_X64], "x86_64")

    @unittest.skipUnless(HAS_QEMU, "qemu-aarch64-static not installed")
    def test_04_native_aarch64_full_workflows(self):
        """sweat-native-aarch64 (under QEMU) passes all developer, incremental, test, and error workflows."""
        self._run_full_compiler_workflow([QEMU_A64, NATIVE_A64], "aarch64")

    def test_05_release_native_tarballs_and_self_host_fixpoint(self):
        """make release-native produces verifiable tarballs, and sweat-native self-hosts (stage2 == stage3)."""
        run_cmd(["make", "release-native"], cwd=REPO, timeout=300)
        for arch, expected_bin in [
            ("x86_64", NATIVE_X64),
            ("aarch64", NATIVE_A64),
        ]:
            tgz = os.path.join(REPO, "build", f"{RELEASE_BASE}-linux-{arch}-native.tar.gz")
            sha_file = tgz + ".sha256"
            self.assertTrue(os.path.isfile(tgz), f"missing {tgz}")
            self.assertTrue(os.path.isfile(sha_file), f"missing {sha_file}")
            with open(sha_file, encoding="utf-8") as sf:
                expected_sum = sf.read().split()[0]
            self.assertEqual(sha256_file(tgz), expected_sum)
            with tarfile.open(tgz, "r:gz") as tf:
                names = set(tf.getnames())
                pfx = f"{RELEASE_BASE}-linux-{arch}-native"
                self.assertIn(f"{pfx}/bin/sweat", names)
                self.assertIn(f"{pfx}/SOURCE.sha256", names)
                self.assertIn(f"{pfx}/LICENSE", names)
                bin_bytes = tf.extractfile(f"{pfx}/bin/sweat").read()
                self.assertEqual(
                    hashlib.sha256(bin_bytes).hexdigest(),
                    sha256_file(expected_bin),
                )

        # True self-hosting fixpoint on x86-64 (stage2 == stage3 SHA-256 identical)
        with tempfile.TemporaryDirectory(prefix="sweat-selfhost-") as tmp:
            s2 = os.path.join(tmp, "sweat-native-s2")
            s3 = os.path.join(tmp, "sweat-native-s3")
            run_cmd([NATIVE_X64, "build", NATIVE_PKG, "--release", "--strip", "--strip-syms", "--no-cache", "-o", s2])
            run_cmd([s2, "build", NATIVE_PKG, "--release", "--strip", "--strip-syms", "--no-cache", "-o", s3])
            self.assertEqual(sha256_file(s2), sha256_file(s3), "x86-64 sweat-native stage2 != stage3")

    def _run_verifier_b_regressions(self, compiler_cmd, arch):
        with tempfile.TemporaryDirectory(prefix=f"sweat-reg-{arch}-") as tmp:
            # 1. --param NAME=VALUE preserved across warm incremental build relink & warm incremental test
            pdir = os.path.join(tmp, "param_pkg")
            os.makedirs(os.path.join(pdir, "src"))
            os.makedirs(os.path.join(pdir, "tests"))
            with open(os.path.join(pdir, "sweat.json"), "w", encoding="utf-8") as f:
                json.dump({"name": "param_pkg", "version": "0.1.0", "src": "src"}, f)
            lib_p = os.path.join(pdir, "src", "calc.swt")
            with open(lib_p, "w", encoding="utf-8") as f:
                f.write(
                    "module param_pkg.calc\n"
                    "pub param SCALE: Int = 1\n"
                    "pub fn calc(x: Int) -> Int {\n"
                    "  x * SCALE + 1\n"
                    "}\n"
                )
            with open(os.path.join(pdir, "src", "main.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module param_pkg.main\n"
                    "use param_pkg.calc (calc)\n"
                    "use std.io (println)\n"
                    "fn main() io -> Unit {\n"
                    "  println(calc(5).to_string())\n"
                    "}\n"
                )
            with open(os.path.join(pdir, "tests", "p_test.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module tests.p_test\n"
                    "use param_pkg.calc (calc)\n"
                    "test \"param_scale\" {\n"
                    "  assert(calc(5) == 51 || calc(5) == 52)\n"
                    "}\n"
                )
            pbin = os.path.join(tmp, "param_bin")
            run_cmd(compiler_cmd + ["build", pdir, "--no-opt", "--incremental", "--param", "SCALE=10", "-o", pbin])
            self.assertEqual(run_target_bin(pbin, arch).stdout.strip(), "51")
            run_cmd(compiler_cmd + ["test", pdir, "--no-opt", "--incremental", "--param", "SCALE=10"])
            # Edit calc.swt body -> warm incremental relink & warm incremental test MUST keep SCALE=10!
            with open(lib_p, "w", encoding="utf-8") as f:
                f.write(
                    "module param_pkg.calc\n"
                    "pub param SCALE: Int = 1\n"
                    "pub fn calc(x: Int) -> Int {\n"
                    "  x * SCALE + 2\n"
                    "}\n"
                )
            run_cmd(compiler_cmd + ["build", pdir, "--no-opt", "--incremental", "--param", "SCALE=10", "-o", pbin])
            self.assertEqual(run_target_bin(pbin, arch).stdout.strip(), "52", "warm relink dropped --param SCALE=10")
            rt_p = run_cmd(compiler_cmd + ["test", pdir, "--no-opt", "--incremental", "--param", "SCALE=10"]).stdout
            self.assertIn("1 passed; 0 failed", rt_p)

            # 2. DWARF .debug_line parity when float literal instruction size shifts on warm relink
            ddir = os.path.join(tmp, "dwarf_pkg")
            os.makedirs(os.path.join(ddir, "src"))
            with open(os.path.join(ddir, "sweat.json"), "w", encoding="utf-8") as f:
                json.dump({"name": "dwarf_pkg", "version": "0.1.0", "src": "src"}, f)
            dh_p = os.path.join(ddir, "src", "helper.swt")
            with open(dh_p, "w", encoding="utf-8") as f:
                f.write(
                    "module dwarf_pkg.helper\n"
                    "pub fn calc(x: F64) -> F64 {\n"
                    "  let a = x + 0.0\n"
                    "  let b = a + 3.14159\n"
                    "  b\n"
                    "}\n"
                )
            with open(os.path.join(ddir, "src", "main.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module dwarf_pkg.main\n"
                    "use dwarf_pkg.helper (calc)\n"
                    "use std.io (println)\n"
                    "fn main() io -> Unit {\n"
                    "  println(String.from_int(std.rt.f64_to_int(calc(1.0) * 100.0)))\n"
                    "}\n"
                )
            d_inc = os.path.join(tmp, "dwarf_inc")
            d_clean = os.path.join(tmp, "dwarf_clean")
            run_cmd(compiler_cmd + ["build", ddir, "--no-opt", "--incremental", "-o", d_inc])
            with open(dh_p, "w", encoding="utf-8") as f:
                f.write(
                    "module dwarf_pkg.helper\n"
                    "pub fn calc(x: F64) -> F64 {\n"
                    "  let a = x + 3.14159\n"
                    "  let b = a + 0.0\n"
                    "  b\n"
                    "}\n"
                )
            run_cmd(compiler_cmd + ["build", ddir, "--no-opt", "--incremental", "-o", d_inc])
            run_cmd(compiler_cmd + ["build", ddir, "--no-opt", "--no-cache", "-o", d_clean])
            self.assertEqual(run_target_bin(d_inc, arch).stdout.strip(), "414")
            dl_inc = run_cmd(["readelf", "--debug-dump=decodedline", d_inc]).stdout
            dl_clean = run_cmd(["readelf", "--debug-dump=decodedline", d_clean]).stdout
            self.assertEqual(dl_inc, dl_clean, f"{arch} warm incremental .debug_line diverged from clean build")

            # 3. --deny-ambient-io enforced on sweat-native test
            amb_src = os.path.join(tmp, "amb_test.swt")
            with open(amb_src, "w", encoding="utf-8") as f:
                f.write(
                    "module amb_test\n"
                    "use std.fs (read_to_string)\n"
                    "test \"reads_disk\" {\n"
                    "  let _ = read_to_string(\"/etc/hostname\")\n"
                    "}\n"
                )
            r_amb = run_cmd(compiler_cmd + ["test", amb_src, "--no-opt", "--no-cache", "--deny-ambient-io"], check=False)
            self.assertNotEqual(r_amb.returncode, 0, "--deny-ambient-io must reject ambient I/O in tests")
            self.assertIn("ambient", (r_amb.stderr + r_amb.stdout).lower())

            # 4. @embed_str / @embed_bytes symlink directory pinning & escape checks
            edir = os.path.join(tmp, "embed_pkg")
            os.makedirs(os.path.join(edir, "src"))
            os.makedirs(os.path.join(edir, "outside"))
            with open(os.path.join(edir, "src", "ok.txt"), "w", encoding="utf-8") as f:
                f.write("embedded-ok")
            with open(os.path.join(edir, "outside", "secret.txt"), "w", encoding="utf-8") as f:
                f.write("top-secret")
            os.symlink(os.path.join("..", "outside"), os.path.join(edir, "src", "sublink"))

            ok_emb = os.path.join(edir, "src", "ok_emb.swt")
            with open(ok_emb, "w", encoding="utf-8") as f:
                f.write(
                    "module ok_emb\n"
                    "use std.io (println)\n"
                    "fn main() io -> Unit {\n"
                    "  println(@embed_str(\"ok.txt\"))\n"
                    "}\n"
                )
            ok_bin = os.path.join(tmp, "ok_emb_bin")
            run_cmd(compiler_cmd + ["build", ok_emb, "--no-opt", "--no-cache", "-o", ok_bin])
            self.assertEqual(run_target_bin(ok_bin, arch).stdout.strip(), "embedded-ok")

            sym_emb = os.path.join(edir, "src", "sym_emb.swt")
            with open(sym_emb, "w", encoding="utf-8") as f:
                f.write(
                    "module sym_emb\n"
                    "fn main() -> Unit {\n"
                    "  let _ = @embed_str(\"sublink/secret.txt\")\n"
                    "}\n"
                )
            r_sym = run_cmd(compiler_cmd + ["check", sym_emb, "--no-cache"], check=False)
            self.assertNotEqual(r_sym.returncode, 0, "@embed_str through intermediate symlink dir must fail")
            self.assertIn("E1302", r_sym.stderr)
            self.assertIn("symlink", r_sym.stderr)

            esc_emb = os.path.join(edir, "src", "esc_emb.swt")
            with open(esc_emb, "w", encoding="utf-8") as f:
                f.write(
                    "module esc_emb\n"
                    "fn main() -> Unit {\n"
                    "  let _ = @embed_str(\"../outside/secret.txt\")\n"
                    "}\n"
                )
            r_esc = run_cmd(compiler_cmd + ["check", esc_emb, "--no-cache"], check=False)
            self.assertNotEqual(r_esc.returncode, 0, "@embed_str with '..' must fail")
            self.assertIn("E1302", r_esc.stderr)

            # 5. @cfg-pruned AST nodes do not trigger false E0401 (std.pty + user @cfg)
            pty_src = os.path.join(tmp, "use_pty.swt")
            with open(pty_src, "w", encoding="utf-8") as f:
                f.write(
                    "module use_pty\n"
                    "use std.pty (CrossPty)\n"
                    "@cfg(target_os = \"macos\")\n"
                    "use std.cocoa\n"
                    "fn take_pty(p: CrossPty) -> Int { let _ = p; 0 }\n"
                    "fn main() -> Unit {}\n"
                )
            run_cmd(compiler_cmd + ["check", pty_src, "--no-cache"])

            # Verify core_pack.bin excludes dead compress_xxh64 module
            pack_path = os.path.join(NATIVE_PKG, "src", "core_pack.bin")
            if os.path.isfile(pack_path):
                with open(pack_path, "rb") as pf:
                    self.assertNotIn(b"compress_xxh64", pf.read())

            # Unknown stdlib typo must NOT falsely claim "full Sweat SDK"
            typo_src = os.path.join(tmp, "typo_std.swt")
            with open(typo_src, "w", encoding="utf-8") as f:
                f.write("module typo_std\nuse std.no_such_mod\nfn main() -> Unit {}\n")
            r_typo = run_cmd(compiler_cmd + ["check", typo_src, "--no-cache"], check=False)
            self.assertNotEqual(r_typo.returncode, 0)
            self.assertNotIn("full Sweat SDK", r_typo.stderr)

            # 6. --verify-codegen bypasses Tier-1 build & test caches
            vc_dir = os.path.join(tmp, "vc_cache")
            vc_out = os.path.join(tmp, "vc_hello")
            env_trace = dict(os.environ, SWEAT_CACHE_TRACE="1")
            run_cmd(compiler_cmd + ["build", "examples/hello", "--no-opt", "--cache-dir", vc_dir, "-o", vc_out])
            r_hit = run_cmd(compiler_cmd + ["build", "examples/hello", "--no-opt", "--cache-dir", vc_dir, "-o", vc_out], env=env_trace)
            self.assertIn("hit", (r_hit.stderr + r_hit.stdout).lower())
            r_vc = run_cmd(compiler_cmd + ["build", "examples/hello", "--no-opt", "--cache-dir", vc_dir, "--verify-codegen", "-o", vc_out], env=env_trace)
            self.assertNotIn("hit", (r_vc.stderr + r_vc.stdout).lower(), "--verify-codegen must bypass Tier-1 build cache")

            t_vc = os.path.join(tmp, "t_vc.swt")
            with open(t_vc, "w", encoding="utf-8") as f:
                f.write("module t_vc\ntest \"ok\" { assert(2 + 2 == 4) }\n")
            run_cmd(compiler_cmd + ["test", t_vc, "--no-opt", "--incremental", "--cache-dir", vc_dir])
            r_thit = run_cmd(compiler_cmd + ["test", t_vc, "--no-opt", "--incremental", "--cache-dir", vc_dir], env=env_trace)
            self.assertIn("hit", (r_thit.stderr + r_thit.stdout).lower())
            r_tvc = run_cmd(compiler_cmd + ["test", t_vc, "--no-opt", "--incremental", "--cache-dir", vc_dir, "--verify-codegen"], env=env_trace)
            self.assertNotIn("hit", (r_tvc.stderr + r_tvc.stdout).lower(), "--verify-codegen must bypass Tier-1 test cache")

    def test_06_verifier_b_regressions(self):
        """Regression tests for all 6 #808 findings on x86-64 and AArch64."""
        self._run_verifier_b_regressions([NATIVE_X64], "x86_64")
        if HAS_QEMU:
            self._run_verifier_b_regressions([QEMU_A64, NATIVE_A64], "aarch64")

    def _run_new_stdlib_integration(self, compiler_cmd, arch):
        with tempfile.TemporaryDirectory(prefix=f"sweat-newstd-{arch}-") as tmp:
            # 1. Combined std.bigint + std.csv + std.pqc(sha256_into, sha256_32_in_place) + std.json(JsonCursor)
            src = os.path.join(tmp, "new_std.swt")
            with open(src, "w", encoding="utf-8") as f:
                f.write(
                    "module new_std\n"
                    "use std.bigint (BigInt)\n"
                    "use std.csv (parse_csv, encode_csv)\n"
                    "use std.pqc (sha256_into, sha256_32_in_place, bytes_to_hex)\n"
                    "use std.json (JsonCursor)\n"
                    "use std.io (println)\n\n"
                    "fn main() io fails String -> Unit {\n"
                    "  let a = BigInt.from_str(\"123456789012345678901234567890\")?\n"
                    "  let b = BigInt.from_str(\"987654321098765432109876543210\")?\n"
                    "  let sum = a + b\n"
                    "  assert sum.to_string() == \"1111111110111111111011111111100\"\n"
                    "  let fact20 = BigInt.factorial(20u32)\n"
                    "  assert fact20.to_string() == \"2432902008176640000\"\n"
                    "  let rows = parse_csv(\"k,v\\n\\\"a,b\\\",\\\"c\\\"\\\"d\\\"\\n\")\n"
                    "  assert rows.len() == 2usize\n"
                    "  assert rows[1usize][0usize] == \"a,b\"\n"
                    "  assert rows[1usize][1usize] == \"c\\\"d\"\n"
                    "  let enc = encode_csv(rows)\n"
                    "  let rows2 = parse_csv(enc)\n"
                    "  assert rows2.len() == 2usize && rows2[1usize][1usize] == \"c\\\"d\"\n"
                    "  var digest = [0u8; 32]\n"
                    "  sha256_into(\"sweat\".as_bytes(), inout digest)\n"
                    "  sha256_32_in_place(inout digest)\n"
                    "  var db = Bytes.with_capacity(32usize)\n"
                    "  for i in 0usize..32usize { db.push(digest[i]) }\n"
                    "  let hex = bytes_to_hex(db)\n"
                    "  assert hex.len() == 64usize\n"
                    "  var cur = JsonCursor.new(\"{\\\"n\\\":42,\\\"tag\\\":\\\"ok\\\"}\")\n"
                    "  (inout cur).enter_object()?\n"
                    "  var n_val = 0\n"
                    "  var tag_val = \"\"\n"
                    "  while (inout cur).next_field()? {\n"
                    "    if (inout cur).field_eq(\"n\") {\n"
                    "      n_val = (inout cur).read_int()?\n"
                    "    } else if (inout cur).field_eq(\"tag\") {\n"
                    "      tag_val = (inout cur).read_string()?\n"
                    "    } else {\n"
                    "      (inout cur).skip_value()?\n"
                    "    }\n"
                    "  }\n"
                    "  (inout cur).expect_eof()?\n"
                    "  assert n_val == 42 && tag_val == \"ok\"\n"
                    "  println(\"NEW_STD_OK:\" + hex.slice(0usize, 8usize))\n"
                    "}\n"
                )
            exe = os.path.join(tmp, "new_std_bin")
            run_cmd(compiler_cmd + ["build", src, "--release", "--strip", "--forbid-unsafe", "--no-cache", "-o", exe])
            out = run_target_bin(exe, arch).stdout.strip()
            expected_hex = hashlib.sha256(hashlib.sha256(b"sweat").digest()).hexdigest()[:8]
            self.assertEqual(out, f"NEW_STD_OK:{expected_hex}")

            # 2. @derive(Json) from_json WITHOUT explicit `use std.json` (auto-loaded in sweat-native!)
            dsrc = os.path.join(tmp, "derive_json.swt")
            with open(dsrc, "w", encoding="utf-8") as f:
                f.write(
                    "module derive_json\n"
                    "use std.io (println)\n\n"
                    "@derive(Eq, Json)\n"
                    "struct Item {\n"
                    "  id: Int\n"
                    "  name: String\n"
                    "}\n\n"
                    "fn main() io fails String -> Unit {\n"
                    "  let it = Item(id: 7, name: \"sweat\")\n"
                    "  let back = Item.from_json(it.to_json())?\n"
                    "  assert back == it\n"
                    "  println(\"DERIVE_JSON_OK\")\n"
                    "}\n"
                )
            dexe = os.path.join(tmp, "derive_json_bin")
            run_cmd(compiler_cmd + ["build", dsrc, "--release", "--strip", "--forbid-unsafe", "--no-cache", "-o", dexe])
            self.assertEqual(run_target_bin(dexe, arch).stdout.strip(), "DERIVE_JSON_OK")

    def test_07_native_new_stdlib_integration(self):
        """Both sweat-native (x86-64) and sweat-native-aarch64 (QEMU) include std.bigint, std.csv, sha256_32_in_place, JsonCursor & @derive(Json)."""
        self._run_new_stdlib_integration([NATIVE_X64], "x86_64")
        if HAS_QEMU:
            self._run_new_stdlib_integration([QEMU_A64, NATIVE_A64], "aarch64")

    def _run_swnp_cache_and_pure_tests(self, compiler_cmd, arch):
        with tempfile.TemporaryDirectory(prefix=f"sweat-swnp-{arch}-") as tmp:
            # Package exercising the shared io/core slicer and independent module streams.
            pdir = os.path.join(tmp, "swnp_pkg")
            os.makedirs(os.path.join(pdir, "src"))
            with open(os.path.join(pdir, "sweat.json"), "w", encoding="utf-8") as f:
                json.dump({"name": "swnp_pkg", "version": "0.1.0", "src": "src"}, f)
            with open(os.path.join(pdir, "src", "ops.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module swnp_pkg.ops\n"
                    "use std.base32 (encode)\n"
                    "use std.bigint (BigInt)\n"
                    "use std.csv (parse_csv)\n"
                    "use std.pqc (sha256_into, sha256_slice_into, sha256_32_into, sha256_32_in_place)\n\n"
                    "pub fn compute_pure() -> Int {\n"
                    "  let b = encode(\"ok\".as_bytes())\n"
                    "  let f = BigInt.factorial(8u32)\n"
                    "  let rows = parse_csv(\"x,y\\n1,2\\n\")\n"
                    "  var d1 = [0u8; 32]\n"
                    "  var d2 = [0u8; 32]\n"
                    "  let msg = \"cache-test\".as_bytes()\n"
                    "  sha256_into(msg, inout d1)\n"
                    "  sha256_slice_into(msg, 0usize, msg.len(), inout d2)\n"
                    "  var d3 = [0u8; 32]\n"
                    "  sha256_32_into(d1, inout d3)\n"
                    "  sha256_32_in_place(inout d2)\n"
                    "  if b == \"DXNG\" && f.to_string() == \"40320\" && rows.len() == 2usize && d2[0usize] == d3[0usize] { 77 } else { 0 }\n"
                    "}\n"
                    "test \"pure_ops_ok\" { assert(compute_pure() == 77) }\n"
                )
            with open(os.path.join(pdir, "src", "main.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module swnp_pkg.main\n"
                    "use swnp_pkg.ops (compute_pure)\n"
                    "use std.io (println)\n"
                    "fn main() io -> Unit {\n"
                    "  println(compute_pure().to_string())\n"
                    "}\n"
                )

            cdir = os.path.join(tmp, "swnp_cache")
            out_bin = os.path.join(tmp, "swnp_bin")
            # SWNP v5 uses embedded Zstandard streams and must not create scratch
            # swnp_* cache files (the old swnp_hot_*.bin was ~1.4 MiB).
            run_cmd(compiler_cmd + ["build", pdir, "--no-opt", "--incremental", "--cache-dir", cdir, "-o", out_bin])
            self.assertEqual(run_target_bin(out_bin, arch).stdout.strip(), "77")

            swnp_files = [f for f in os.listdir(cdir) if f.startswith("swnp_")]
            self.assertEqual(swnp_files, [], f"unexpected SWNP scratch cache files in {cdir}: {swnp_files}")

            # Warm test decodes SWNP directly AND hits Tier-1 test cache on repeat
            # (proving pure bigint/csv/sha256_*_into/in_place).
            rt1 = run_cmd(compiler_cmd + ["test", pdir, "--no-opt", "--incremental", "--cache-dir", cdir])
            self.assertIn("1 passed; 0 failed", rt1.stdout)
            env_trace = dict(os.environ, SWEAT_CACHE_TRACE="1")
            rt2 = run_cmd(compiler_cmd + ["test", pdir, "--no-opt", "--incremental", "--cache-dir", cdir], env=env_trace)
            self.assertIn("cache hit test", rt2.stderr, "bigint/csv/sha256_32_in_place must hit Tier-1 test cache")

            # Repeated cold checks still work with zero SWNP cache files, including
            # a cache directory containing only stale legacy swnp_* artifacts.
            legacy = os.path.join(tmp, "legacy_swnp_cache")
            os.makedirs(legacy)
            for tag in ("hot", "cold", "slicer"):
                with open(os.path.join(legacy, f"swnp_{tag}_0000000000000000.bin"), "wb") as lf:
                    lf.write(b"SWNCstale")
            legacy_before = sorted(os.listdir(legacy))
            run_cmd(compiler_cmd + ["check", pdir, "--cache-dir", legacy])
            self.assertEqual(sorted(os.listdir(legacy)), legacy_before, "stale legacy swnp_* cache must not be rewritten")
            swnp_files2 = [f for f in os.listdir(cdir) if f.startswith("swnp_")]
            self.assertEqual(swnp_files2, [], f"unexpected SWNP scratch cache files in {cdir}: {swnp_files2}")

            # SWEAT_CACHE_DIR env var must not create SWNP scratch files either
            env_cdir = os.path.join(tmp, "env_swnp_cache")
            run_cmd(compiler_cmd + ["check", pdir], env=dict(os.environ, SWEAT_CACHE_DIR=env_cdir))
            env_swnp = [f for f in os.listdir(env_cdir) if f.startswith("swnp_")] if os.path.isdir(env_cdir) else []
            self.assertEqual(env_swnp, [], f"unexpected SWNP scratch cache files in {env_cdir}: {env_swnp}")

            # --no-cache must NOT write SWNP cache files even when SWEAT_CACHE_DIR is set
            nocache_dir = os.path.join(tmp, "nocache_swnp")
            run_cmd(compiler_cmd + ["check", pdir, "--no-cache"], env=dict(os.environ, SWEAT_CACHE_DIR=nocache_dir))
            self.assertFalse(os.path.exists(nocache_dir))

            # 2. Ambient-IO cached ELF live-execution soundness:
            #    External file mutation MUST fail on still & warm runs, and corrupt cached ELF MUST fall back!
            adir = os.path.join(tmp, "amb_live_pkg")
            os.makedirs(os.path.join(adir, "src"))
            with open(os.path.join(adir, "sweat.json"), "w", encoding="utf-8") as f:
                json.dump({"name": "amb_live_pkg", "version": "0.1.0", "src": "src"}, f)
            tok_p = os.path.join(adir, "token.txt")
            with open(tok_p, "w", encoding="utf-8") as f:
                f.write("good_live_token")
            pure_p = os.path.join(adir, "src", "pure.swt")
            with open(pure_p, "w", encoding="utf-8") as f:
                f.write(
                    "module amb_live_pkg.pure\n"
                    "pub fn val() -> Int { 10 }\n"
                    "test \"pure_ok\" { assert(val() == 10) }\n"
                )
            with open(os.path.join(adir, "src", "disk.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module amb_live_pkg.disk\n"
                    "use std.fs (read_to_string, write_string)\n"
                    "pub fn tok() io -> String {\n"
                    "  let _ = write_string(\"side_effect.txt\", \"ran\")\n"
                    "  read_to_string(\"token.txt\") else \"\"\n"
                    "}\n"
                    "test \"disk_live\" { assert(tok() == \"good_live_token\") }\n"
                )
            with open(os.path.join(adir, "src", "main.swt"), "w", encoding="utf-8") as f:
                f.write("module amb_live_pkg.main\nuse amb_live_pkg.pure (val)\nfn main() { let _ = val() }\n")
            acdir = os.path.join(tmp, "amb_live_cache")
            acmd = compiler_cmd + ["test", ".", "--no-opt", "--incremental", "--cache-dir", acdir]
            # Cold test populates dev/a-*.elf + dev/a-*.meta
            ra1 = run_cmd(acmd, cwd=adir)
            self.assertIn("2 passed; 0 failed", ra1.stdout)
            dev_dir = os.path.join(acdir, "dev")
            amb_elfs = [f for f in os.listdir(dev_dir) if f.startswith("a-") and f.endswith(".elf")]
            self.assertEqual(len(amb_elfs), 1, f"expected 1 cached ambient ELF in {dev_dir}, got {amb_elfs}")
            # Mutate external token.txt WITHOUT touching .swt -> still run MUST fail live!
            with open(tok_p, "w", encoding="utf-8") as f:
                f.write("corrupted")
            ra_fail = run_cmd(acmd, cwd=adir, check=False)
            self.assertNotEqual(ra_fail.returncode, 0, "cached ambient test must fail live when token.txt changes")
            # Bug #1 regression (#825): body type error in pure.swt MUST report E0601 and MUST NOT execute ambient test!
            side_p = os.path.join(adir, "side_effect.txt")
            if os.path.exists(side_p):
                os.remove(side_p)
            with open(pure_p, "w", encoding="utf-8") as f:
                f.write(
                    "module amb_live_pkg.pure\n"
                    "pub fn val() -> Int { let bad: Int = \"oops\"; bad }\n"
                    "test \"pure_ok\" { assert(val() == 10) }\n"
                )
            ra_err = run_cmd(acmd, cwd=adir, check=False)
            self.assertNotEqual(ra_err.returncode, 0)
            self.assertIn("E0601", ra_err.stderr, "compile error in pure.swt must not be suppressed by failing ambient test")
            self.assertFalse(os.path.exists(side_p), "ambient test must NOT run when dirty pure.swt fails to compile")
            # Restore token.txt & edit pure.swt cleanly -> warm run executes ambient ELF live + recompiles pure only
            with open(tok_p, "w", encoding="utf-8") as f:
                f.write("good_live_token")
            with open(pure_p, "w", encoding="utf-8") as f:
                f.write(
                    "module amb_live_pkg.pure\n"
                    "pub fn val() -> Int { 20 }\n"
                    "test \"pure_ok\" { assert(val() == 20) }\n"
                )
            ra_warm = run_cmd(acmd, cwd=adir)
            self.assertIn("2 passed; 0 failed", ra_warm.stdout)
            self.assertTrue(os.path.exists(side_p), "ambient test must execute live once compile succeeds")
            # Corrupt cached ambient ELF on disk -> must cleanly fall back to recompile and pass
            amb_elf_p = os.path.join(dev_dir, amb_elfs[0])
            with open(amb_elf_p, "wb") as ef:
                ef.write(b"CORRUPT_ELF_BYTES")
            ra_heal = run_cmd(acmd, cwd=adir)
            self.assertIn("2 passed; 0 failed", ra_heal.stdout)

            # 3. Bug #2 regression (#825): default non-incremental and explicit `-j 1` execute strictly serially
            sdir = os.path.join(tmp, "serial_jobs_pkg")
            os.makedirs(os.path.join(sdir, "src"))
            with open(os.path.join(sdir, "sweat.json"), "w", encoding="utf-8") as f:
                json.dump({"name": "serial_jobs_pkg", "version": "0.1.0", "src": "src"}, f)
            with open(os.path.join(sdir, "src", "main.swt"), "w", encoding="utf-8") as f:
                f.write(
                    "module serial_jobs_pkg.main\n"
                    "use std.fs (write_string, read_to_string, remove_file)\n"
                    "fn main() {}\n"
                    "test \"serial_a\" {\n"
                    "  var i = 0\n"
                    "  while i < 50 {\n"
                    "    let _ = write_string(\"shared_j1.txt\", \"AAAA\")\n"
                    "    let s = read_to_string(\"shared_j1.txt\") else \"\"\n"
                    "    assert(s == \"AAAA\")\n"
                    "    i += 1\n"
                    "  }\n"
                    "  let _ = remove_file(\"shared_j1.txt\")\n"
                    "}\n"
                    "test \"serial_b\" {\n"
                    "  var i = 0\n"
                    "  while i < 50 {\n"
                    "    let _ = write_string(\"shared_j1.txt\", \"BBBB\")\n"
                    "    let s = read_to_string(\"shared_j1.txt\") else \"\"\n"
                    "    assert(s == \"BBBB\")\n"
                    "    i += 1\n"
                    "  }\n"
                    "  let _ = remove_file(\"shared_j1.txt\")\n"
                    "}\n"
                )
            rs_j1 = run_cmd(compiler_cmd + ["test", ".", "--no-opt", "--no-cache", "-j", "1"], cwd=sdir)
            self.assertIn("2 passed; 0 failed", rs_j1.stdout)
            rs_def = run_cmd(compiler_cmd + ["test", ".", "--no-opt", "--no-cache"], cwd=sdir)
            self.assertIn("2 passed; 0 failed", rs_def.stdout)
            rs_inc_j1 = run_cmd(compiler_cmd + ["test", ".", "--no-opt", "--incremental", "-j", "1"], cwd=sdir)
            self.assertIn("2 passed; 0 failed", rs_inc_j1.stdout)
            # Invalid -j values rejected cleanly
            self.assertNotEqual(run_cmd(compiler_cmd + ["test", ".", "-j", "0"], cwd=sdir, check=False).returncode, 0)
            self.assertNotEqual(run_cmd(compiler_cmd + ["test", ".", "--jobs=99"], cwd=sdir, check=False).returncode, 0)

    def test_08_swnp_disk_cache_and_pure_imports(self):
        """Embedded module streams support pure imports and leave legacy scratch files untouched."""
        # Validate SWNP v8 header, solid buckets, module table, indices, and standalone streams.
        with open(os.path.join(NATIVE_PKG, "src", "core_pack.bin"), "rb") as f:
            pack = f.read()
        self.assertGreaterEqual(len(pack), 48)
        (
            tag, version, count, n_bkts,
            strtab_off, strtab_len,
            cold_off, cold_zlen, cold_raw,
            idx_off, idx_zlen, idx_raw,
        ) = struct.unpack_from("<4s11I", pack)
        self.assertEqual(tag, b"SWNP")
        self.assertEqual(version, 8)
        self.assertEqual(strtab_off, 48 + n_bkts * 12 + count * 28)
        self.assertEqual(cold_off, strtab_off + strtab_len)
        self.assertEqual(idx_off, cold_off + cold_zlen)
        self.assertTrue(0 < cold_raw <= 4 * 1024 * 1024)
        self.assertTrue(0 < idx_raw <= 8 * 1024 * 1024)
        zstd = b"\x28\xb5\x2f\xfd"
        self.assertEqual(pack[cold_off:cold_off + 4], zstd)
        if idx_zlen > 0:
            self.assertEqual(pack[idx_off:idx_off + 4], zstd)
        bkt_pos = idx_off + idx_zlen
        buckets = []
        for bi in range(n_bkts):
            bz_off, bz_len, br_len = struct.unpack_from("<3I", pack, 48 + bi * 12)
            self.assertEqual(bz_off, bkt_pos)
            self.assertEqual(pack[bz_off:bz_off + 4], zstd)
            self.assertTrue(0 < br_len <= 16 * 1024 * 1024)
            buckets.append(br_len)
            bkt_pos += bz_len
        standalone_pos = bkt_pos
        mod_base = 48 + n_bkts * 12
        modules = set()
        for i in range(count):
            packed_nm, bkt_id, data_off, data_len, rlen, m_idx_off, m_idx_raw = struct.unpack_from(
                "<7I", pack, mod_base + 28 * i
            )
            nm_off = packed_nm & 0xFFFF
            nm_len = packed_nm >> 16
            self.assertTrue(0 < nm_len <= strtab_len - nm_off)
            modules.add(pack[strtab_off + nm_off:strtab_off + nm_off + nm_len])
            self.assertTrue(0 < rlen <= 8 * 1024 * 1024)
            if bkt_id == 0xFFFFFFFF:
                self.assertEqual(data_off, standalone_pos)
                self.assertEqual(pack[data_off:data_off + 4], zstd)
                standalone_pos += data_len
            else:
                self.assertLess(bkt_id, n_bkts)
                self.assertEqual(data_len, 0)
                self.assertLessEqual(data_off + rlen, buckets[bkt_id])
            if m_idx_raw > 0:
                self.assertLessEqual(m_idx_off + m_idx_raw, idx_raw)
        self.assertEqual(standalone_pos, len(pack))
        self.assertEqual(len(modules), count)
        self._run_swnp_cache_and_pure_tests([NATIVE_X64], "x86_64")
        if HAS_QEMU:
            self._run_swnp_cache_and_pure_tests([QEMU_A64, NATIVE_A64], "aarch64")

    def test_09_test_worker_isolation_and_launch_status(self):
        """Every test gets a fresh process. A failed launch cannot count as a panic."""
        with tempfile.TemporaryDirectory(prefix="sweat-workers-") as tmp:
            path = Path(tmp, "workers.swt")
            path.write_text("""module workers
use std.rt (exit)
var state: Int = 0
test "first" { assert state == 0; state = 9 }
test "second" { assert state == 0; state = 9 }
@should_panic
test "expected" { assert false }
@should_panic
test "reserved" { exit(127i32) }
@ignore
test "ignored" { assert false }
""")
            compilers = [[NATIVE_X64], [STAGE2]]
            if HAS_QEMU:
                compilers.append([QEMU_A64, NATIVE_A64])
            for cc in compilers:
                cmd = [*cc, "test", path, "--no-opt", "--no-cache", "--format", "json"]
                for options in (["-j", "1"], ["-j", "4"], ["--fail-fast"], ["--filter", "reserved"]):
                    with self.subTest(compiler=cc, options=options):
                        run = run_cmd(cmd + options, check=False)
                        self.assertEqual(run.returncode, 1, run.stderr)
                        result = json.loads(run.stdout)
                        self.assertEqual(result["passed"], 0 if "--filter" in options else 3)
                        self.assertEqual(result["failed"], 1)
                        self.assertEqual([t["name"] for t in result["tests"] if t["status"] == "fail"],
                                         ["reserved"])
                        if "-j" in options:
                            self.assertEqual(result["ignored"], 1)

            # Ignoring SIGCHLD makes wait4 return ECHILD even when the test
            # process did panic. There is no trustworthy exit status.
            for cc in (NATIVE_X64, STAGE2):
                for options in (["-j", "2"], ["--filter", "expected"], ["--fail-fast"]):
                    run = subprocess.run([cc, "test", path, "--no-cache", *options],
                                         preexec_fn=lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN),
                                         capture_output=True, text=True, timeout=15)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("wait failed", run.stderr)
                    self.assertNotIn("[PASS]", run.stdout)

            src = Path(tmp, "src")
            src.mkdir()
            Path(tmp, "sweat.json").write_text('{"name":"workers","version":"0.1.0","src":"src"}')
            (src / "main.swt").write_text('module workers.main\nfn main() {}\ntest "pure" { assert true }\n')
            (src / "ambient.swt").write_text("""module workers.ambient
use std.fs (read_to_string)
use std.rt (exit)
@should_panic
test "live" {
  let data = read_to_string("mode") else ""
  if data == "exit" { exit(127i32) }
  assert false
}
""")
            cmd = [NATIVE_X64, "test", ".", "--no-opt", "--incremental", "--cache-dir", "build/cache"]
            self.assertIn("2 passed", run_cmd(cmd, cwd=tmp).stdout)
            self.assertTrue(list(Path(tmp, "build/cache/dev").glob("a-*.elf")))
            Path(tmp, "mode").write_text("exit")
            failed = run_cmd(cmd, cwd=tmp, check=False)
            self.assertEqual(failed.returncode, 1)
            self.assertIn("[FAIL] live", failed.stdout)
            Path(tmp, "mode").write_text("panic")
            self.assertIn("2 passed", run_cmd(cmd, cwd=tmp).stdout)

    def test_11_cached_ambient_runner_integrity(self):
        """A live test can unlink the cache entry while its verified inode is in use."""
        compilers = [[NATIVE_X64]]
        if HAS_QEMU:
            compilers.append([QEMU_A64, NATIVE_A64])
        for cc in compilers:
            with self.subTest(compiler=cc), tempfile.TemporaryDirectory(prefix="sweat-ambient-") as tmp:
                root = Path(tmp)
                src = root / "src"
                src.mkdir()
                (root / "sweat.json").write_text('{"name":"live","version":"0.1.0","src":"src"}')
                (src / "main.swt").write_text("module live.main\nfn main() {}\n")
                pure = src / "math.swt"
                pure.write_text('module live.math\ntest "pure" { assert 1 + 2 == 3 }\n')
                (src / "files.swt").write_text("""module live.files
use std.fs (read_to_string, remove_file)
test "first" {
  let path = read_to_string("remove") else ""
  if path != "" { let _ = remove_file(path) }
}
test "second" {
  assert (read_to_string("mode") else "") == "ok"
}
""")
                cmd = [*cc, "test", ".", "--no-opt", "--incremental", "--cache-dir", "build/cache"]
                (root / "mode").write_text("ok")
                self.assertIn("3 passed", run_cmd(cmd, cwd=tmp).stdout)
                elf, = (root / "build/cache/dev").glob("a-*.elf")
                meta = elf.with_suffix(".meta")
                # Flipping the ignored flag of a test must invalidate the
                # manifest even though the executable itself is intact.
                contents = bytearray(meta.read_bytes())
                contents[52] ^= 2
                meta.write_bytes(contents)
                self.assertIn("3 passed", run_cmd(cmd, cwd=tmp).stdout)
                self.assertNotEqual(meta.read_bytes(), contents)
                for edit in (False, True):
                    if edit:
                        pure.write_text(pure.read_text().replace("1 + 2", "2 + 1"))
                    (root / "remove").write_text(str(elf))
                    self.assertIn("3 passed", run_cmd(cmd, cwd=tmp).stdout)
                    self.assertFalse(elf.exists())
                    (root / "remove").unlink()
                    self.assertIn("3 passed", run_cmd(cmd, cwd=tmp).stdout)
                    self.assertTrue(elf.exists())
                (root / "mode").write_text("fail")
                failed = run_cmd(cmd, cwd=tmp, check=False)
                self.assertEqual(failed.returncode, 1)
                self.assertIn("[FAIL] second", failed.stdout)

    def test_12_mixed_test_reports(self):
        """Live and replayed results must cover the suite once, even on failure."""
        compilers = [[STAGE2], [NATIVE_X64]]
        if HAS_QEMU:
            compilers.append([QEMU_A64, NATIVE_A64])
        for cc in compilers:
            with self.subTest(compiler=cc), tempfile.TemporaryDirectory(prefix="sweat-mixed-") as tmp:
                root = Path(tmp)
                src = root / "src"
                src.mkdir()
                (root / "sweat.json").write_text('{"name":"mixed","version":"0.1.0","src":"src"}')
                pure = src / "arithmetic.swt"
                pure.write_text("""module mixed.arithmetic
test "sum" { assert 3 + 4 == 7 }
test "difference" { assert 7 - 2 == 5 }
test "product" { assert 7 * 2 == 14 }
@ignore
test "skip pure" { assert false }
""")
                (src / "main.swt").write_text('module mixed.main\nfn main() {}\ntest "main" { assert true }\n')
                (src / "reader.swt").write_text(r'''module mixed.reader
use std.fs (read_to_string)
use std.io (println)
use std.rt (addr_of, int_from_ptr)
@align(64) struct Value { number: Int, text: String }
@ignore
test "skip live" { assert false }
test "read <&> \"mode\"" {
  let text = read_to_string("mode") else ""
  let (v, (x, y)) = (Value(number: 42, text: text), (5, 8))
  unsafe { assert int_from_ptr(addr_of(v)) % 64usize == 0 }
  assert v.number == x * y + 2
  if v.text == "print" { println("live output") }
  assert v.text != "fail"
}
@should_panic
test "panic" { assert false }
test "last live" { assert (read_to_string("mode") else "") != "last" }
''')
                cmd = [*cc, "test", ".", "--no-opt", "--incremental", "--cache-dir", "build/cache", "--format"]
                name = 'read <&> "mode"'
                names = ["sum", "difference", "product", "skip pure", "main", "skip live", name, "panic", "last live"]

                def check_json(mode, failed=None):
                    (root / "mode").write_text(mode)
                    run = run_cmd([*cmd, "json"], cwd=tmp, check=False)
                    self.assertEqual(run.returncode, int(failed is not None), run.stderr)
                    obj = json.loads(run.stdout)
                    self.assertCountEqual([t["name"] for t in obj["tests"]], names)
                    self.assertEqual([t["name"] for t in obj["tests"] if t["status"] == "fail"],
                                     [failed] if failed else [])
                    self.assertEqual((obj["passed"], obj["failed"], obj["ignored"]),
                                     (6, 1, 2) if failed else (7, 0, 2))

                check_json("ok")
                if cc != [STAGE2]:
                    meta, = (root / "build/cache/dev").glob("a-*.meta")
                    data = meta.read_bytes()
                    self.assertEqual(struct.unpack_from("<4sII", data), (b"SWAT", 2, 4))
                    pos = 48
                    for i, expected in enumerate(names[-4:]):
                        index, flags, size = struct.unpack_from("<III", data, pos)
                        self.assertEqual(index, i)
                        self.assertEqual(flags & 6, (2, 0, 4, 0)[i])
                        pos += 12
                        self.assertEqual(data[pos:pos + size].decode(), expected)
                        pos += size
                    self.assertEqual(pos + 32, len(data))
                check_json("fail", name)
                check_json("print")
                pure.write_text(pure.read_text().replace("3 + 4", "4 + 3"))
                check_json("last", "last live")
                check_json("ok")
                # Missing runner plus a pure edit exercises the subset-to-original
                # file map and a second emission from the same lowered program.
                if cc != [STAGE2]:
                    meta.with_suffix(".elf").unlink()
                pure.write_text(pure.read_text().replace("4 + 3", "2 + 5"))
                check_json("ok")
                check_json("fail", name)
                (root / "mode").write_text("print")
                xml = ET.fromstring(run_cmd([*cmd, "junit"], cwd=tmp).stdout)
                self.assertCountEqual([t.get("name") for t in xml.iter("testcase")], names)
                self.assertEqual(len(list(xml.iter("skipped"))), 2)
                tap = run_cmd([*cmd, "tap"], cwd=tmp).stdout.splitlines()
                self.assertEqual(tap[:2], ["TAP version 13", "1..9"])
                self.assertEqual([s.split()[1] for s in tap[2:]], list("123456789"))

    def test_10_unused_user_bodies_remain_eager(self):
        """Only embedded library code can use deferred tokenization."""
        with tempfile.TemporaryDirectory(prefix="sweat-eager-") as tmp:
            path = Path(tmp, "user.swt")
            path.write_text("""module user
use std.collections (BitSet)
fn unused(x: Int) -> Int {
var total = x
for i in 0..20 { total += i }
if total > 100 { total -= 1 }
  let bad = ~
total
}
fn main() { let b = BitSet.new(12) }
""" + "// user source\n" * 1200)
            for compiler in (STAGE2, NATIVE_X64):
                run = run_cmd([compiler, "check", path, "--no-cache", "--human"], check=False)
                self.assertEqual(run.returncode, 1)
                self.assertIn("E0009", run.stderr)
                self.assertIn("user.swt:7:13", run.stderr)


def main():
    global STAGE2, NATIVE_X64, NATIVE_A64
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=STAGE2, help="Path to full Sweat stage2 compiler")
    parser.add_argument("--native-x64", default=NATIVE_X64)
    parser.add_argument("--native-a64", default=NATIVE_A64)
    args, remaining = parser.parse_known_args()
    STAGE2 = os.path.abspath(args.compiler)
    NATIVE_X64 = os.path.abspath(args.native_x64)
    NATIVE_A64 = os.path.abspath(args.native_a64)
    unittest.main(argv=[sys.argv[0]] + remaining, verbosity=2)


if __name__ == "__main__":
    main()
