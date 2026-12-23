#!/usr/bin/env python3
"""GAP-14/GAP-26 tooling: multi-path `sweat fmt`, `fmt`/`test --help`,
`test -p <crate>` (incl. from a member package), and the human
`test result:` summary line. JSON/JUnit/TAP test output is unchanged.

Usage: python3 tests/test_fmt_multipath.py [--compiler PATH]
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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


def run(cmd, cwd=None, inp=None):
    return subprocess.run(
        [SWEAT, *cmd], cwd=cwd, input=inp,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120,
    )


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def count(text, needle):
    return text.count(needle)


SWEAT = None


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.environ.get(
        "SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2")))
    args = ap.parse_args()
    SWEAT = os.path.abspath(args.compiler)

    with tempfile.TemporaryDirectory() as td:
        # --- fixtures -------------------------------------------------
        ws = os.path.join(td, "ws")
        write(os.path.join(ws, "sweat.json"),
              json.dumps({"workspace": {"members": ["crates/core", "crates/hal"]}}))
        core = os.path.join(ws, "crates/core")
        hal = os.path.join(ws, "crates/hal")
        write(os.path.join(core, "sweat.json"),
              json.dumps({"name": "core", "version": "0.1.0", "src": "src"}))
        write(os.path.join(core, "src/lib.swt"),
              "module core\n\npub fn make_token(x: Int) -> Int {\n  x + 10\n}\n\n"
              'test "core_token" {\n  assert make_token(5) == 15\n}\n\n'
              'test "core_ok" {\n  assert make_token(1) == 11\n}\n')
        write(os.path.join(hal, "sweat.json"),
              json.dumps({"name": "hal", "version": "0.1.0", "src": "src",
                          "dependencies": {"core": {"path": "../core"}}}))
        write(os.path.join(hal, "src/lib.swt"),
              "module hal\n\nuse core (make_token)\n\n"
              "pub fn boot_score(seed: Int) -> Int {\n  make_token(seed) * 10\n}\n\n"
              'test "hal_boot_score" {\n  assert boot_score(2) == 120\n}\n')
        one = os.path.join(td, "one")
        a_swt = os.path.join(one, "a.swt")
        b_swt = os.path.join(one, "b.swt")
        write(a_swt, "module a\n\npub fn one() -> Int {\n  1\n}\n")
        write(b_swt, "module b\n\npub fn two() -> Int {\n  2;\n}\n")
        solo = os.path.join(td, "solo")
        write(os.path.join(solo, "sweat.json"),
              json.dumps({"name": "solo", "version": "0.1.0", "src": "src"}))
        write(os.path.join(solo, "src/lib.swt"),
              "module solo\n\npub fn v() -> Int {\n  7\n}\n\n"
              'test "solo_v" {\n  assert v() == 7\n}\n')
        badpkg = os.path.join(td, "badpkg")
        write(os.path.join(badpkg, "sweat.json"),
              json.dumps({"name": "badpkg", "version": "0.1.0", "src": "src"}))
        write(os.path.join(badpkg, "src/lib.swt"),
              "module badpkg\n\npub fn v() -> Int {\n  7\n}\n\n"
              'test "bad_v" {\n  assert v() == 8\n}\n')

        # --- help -----------------------------------------------------
        for cmd in (["fmt", "--help"], ["fmt", "-h"]):
            r = run(cmd)
            check(r.returncode == 0 and "Usage: sweat fmt" in r.stdout
                  and "--check" in r.stdout and "[PATH...]" in r.stdout,
                  f"{' '.join(cmd)} prints fmt help to stdout, exit 0", r.stdout + r.stderr)
        r = run(["test", "--help"])
        check(r.returncode == 0 and "Usage: sweat test" in r.stdout and "-p" in r.stdout,
              "test --help prints test help, exit 0", r.stdout + r.stderr)

        # --- fmt multi-path --check -----------------------------------
        r = run(["fmt", a_swt, b_swt, "--check", "--human"])
        check(r.returncode == 1 and count(r.stderr, "E0700") == 1 and "b.swt" in r.stderr,
              "fmt a b --check: exit 1, one E0700 for b only", r.stderr)
        r = run(["fmt", b_swt, a_swt, "--check", "--json"])
        check(r.returncode == 1 and count(r.stderr, '"E0700"') == 1,
              "fmt b a --check --json: exit 1, one JSON E0700", r.stderr)
        r = run(["fmt", a_swt, a_swt, "--check"])
        check(r.returncode == 0 and r.stderr == "",
              "fmt repeated canonical target is processed once, exit 0", r.stderr)
        r = run(["fmt", b_swt, b_swt, "--check", "--human"])
        check(r.returncode == 1 and count(r.stderr, "E0700") == 1,
              "fmt repeated bad target reports E0700 once", r.stderr)
        r = run(["fmt", "--check", "--human", "--", a_swt, b_swt])
        check(r.returncode == 1 and count(r.stderr, "E0700") == 1,
              "fmt --check -- a b: flags before -- still work", r.stderr)
        r = run(["fmt", "--", "--check"])
        check(r.returncode == 2 and "could not read" in r.stderr,
              "fmt -- --check treats --check as a path, exit 2", r.stderr)

        # --- fmt multi-path write / diff / workspace ------------------
        b2 = os.path.join(td, "b2.swt")
        shutil.copyfile(b_swt, b2)
        r = run(["fmt", a_swt, b2])
        check(r.returncode == 0 and run(["fmt", b2, "--check"]).returncode == 0,
              "fmt a b (write) formats every target", r.stderr)
        r = run(["fmt", a_swt, b_swt, "--diff"])
        check(r.returncode == 1 and "--- a/" in r.stdout and "b.swt" in r.stdout,
              "fmt a b --diff prints diff, exit 1", r.stdout + r.stderr)
        ws_bad = os.path.join(td, "ws_bad")
        shutil.copytree(ws, ws_bad)
        hal_bad = os.path.join(ws_bad, "crates/hal/src/lib.swt")
        with open(hal_bad, encoding="utf-8") as f:
            src = f.read()
        write(hal_bad, src.replace("make_token(seed) * 10\n", "make_token(seed) * 10;\n"))
        r = run(["fmt", "--workspace", ws, ws_bad, "--check", "--human"])
        check(r.returncode == 1 and "hal" in r.stderr and "E0700" in r.stderr,
              "fmt --workspace ws ws_bad --check checks both roots", r.stderr)
        r = run(["fmt", ws, b_swt, "--check", "--human"])
        check(r.returncode == 1 and count(r.stderr, "E0700") == 1,
              "fmt <ws-root> b --check treats ws root as workspace, exit 1 for b", r.stderr)

        # --- fmt errors -----------------------------------------------
        r = run(["fmt", a_swt, os.path.join(one, "nope.swt"), "--check"])
        check(r.returncode == 2 and "could not read" in r.stderr,
              "fmt with missing target exits 2", r.stderr)
        r = run(["fmt", a_swt, b_swt, "--stdout"])
        check(r.returncode == 2 and "--stdout" in r.stderr,
              "fmt --stdout with multiple PATHs exits 2", r.stderr)
        r = run(["fmt", "--stdin", a_swt], inp="module x\n")
        check(r.returncode == 2 and "--stdin" in r.stderr,
              "fmt --stdin with a file argument exits 2", r.stderr)
        r = run(["fmt", a_swt, "--bogus"])
        check(r.returncode == 2 and "unknown flag" in r.stderr,
              "fmt unknown flag exits 2", r.stderr)
        r = run(["fmt", a_swt, b_swt, "-p", "core", "--check"])
        check(r.returncode == 2 and "multiple PATH" in r.stderr,
              "fmt -p with multiple PATHs exits 2", r.stderr)

        # --- fmt -p ----------------------------------------------------
        r = run(["fmt", ws, "-p", "core", "--check"])
        check(r.returncode == 0, "fmt <ws> -p core --check exits 0", r.stderr)
        r = run(["fmt", os.path.join(ws_bad, "crates/core"), "-p", "hal",
                 "--check", "--human"])
        check(r.returncode == 1 and count(r.stderr, "E0700") == 1 and "hal" in r.stderr,
              "fmt <member> -p hal formats only hal in the enclosing workspace", r.stderr)

        # --- stdin unchanged ------------------------------------------
        r = run(["fmt", "--stdin"], inp="module a\n\npub fn one() -> Int {\n  1\n}\n")
        check(r.returncode == 0 and r.stdout.startswith("module a"),
              "fmt --stdin still formats stdin", r.stdout + r.stderr)

        # --- test -p + human summary ----------------------------------
        r = run(["test", core, "--human"])
        check(r.returncode == 0 and "core_token" in r.stdout
              and "test result: 2 passed; 0 failed; 0 ignored\n" in r.stdout,
              "test <pkg> --human ends with result summary", r.stdout + r.stderr)
        r = run(["test", core, "--json"])
        obj = json.loads(r.stdout.strip().splitlines()[-1])
        check(r.returncode == 0 and obj.get("kind") == "test_summary"
              and obj.get("passed") == 2 and "test result: 2 passed" not in r.stdout,
              "test --json unchanged (no human summary line)", r.stdout + r.stderr)
        r = run(["test", ws, "-p", "core", "--human"])
        check(r.returncode == 0 and "core_token" in r.stdout
              and "hal_boot_score" not in r.stdout
              and "test result: 2 passed; 0 failed; 0 ignored\n" in r.stdout,
              "test <ws> -p core runs only core, with summary", r.stdout + r.stderr)
        r = run(["test", core, "-p", "hal", "--human"])
        check(r.returncode == 0 and "hal_boot_score" in r.stdout
              and "core_token" not in r.stdout
              and "test result: 1 passed; 0 failed; 0 ignored\n" in r.stdout,
              "test <member> -p hal selects enclosing workspace", r.stdout + r.stderr)
        r = run(["test", solo, "-p", "solo", "--human"])
        check(r.returncode == 2 and "requires --workspace" in r.stderr,
              "test -p outside any workspace exits 2 instead of ignoring -p", r.stderr)
        r = run(["test", ws, "-p", "nope", "--human"])
        check(r.returncode == 2 and "unknown workspace package" in r.stderr,
              "test -p unknown package exits 2", r.stderr)
        r = run(["test", ws, "-p"])
        check(r.returncode == 2 and "requires a package name" in r.stderr,
              "test -p without a value exits 2", r.stderr)
        r = run(["test", ws, "--package=", "--human"])
        check(r.returncode == 2 and "requires a package name" in r.stderr,
              "test --package= (empty) exits 2", r.stderr)
        r = run(["test", ws, "--workspace", "--human"])
        check(r.returncode == 0 and "test result: 3 passed; 0 failed; 0 ignored\n" in r.stdout,
              "test --workspace --human aggregates all members", r.stdout + r.stderr)
        r = run(["test", core, "--human", "--filter", "core_token"])
        check(r.returncode == 0 and 'test result (filter "core_token")' in r.stdout
              and "test result: 1 passed; 0 failed; 0 ignored\n" in r.stdout,
              "test --filter keeps filter line and adds result summary", r.stdout + r.stderr)
        r = run(["test", badpkg, "--human"])
        check(r.returncode == 1 and "test result: 0 passed; 1 failed; 0 ignored\n" in r.stdout,
              "failing test exits 1 with failed summary", r.stdout + r.stderr)
        r = run(["test", "--human", "--", core])
        check(r.returncode == 0 and "test result: 2 passed" in r.stdout,
              "test --human -- <pkg> treats following arg as target", r.stdout + r.stderr)
        r = run(["test", "--", core, "--human"])
        check(r.returncode == 2 and "unexpected argument" in r.stderr,
              "test -- <pkg> --human treats --human as extra argument, exit 2", r.stderr)

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
