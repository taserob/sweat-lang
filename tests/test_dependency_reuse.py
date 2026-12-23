#!/usr/bin/env python3
"""Dependency-resolution reuse regressions (GAP-29).

The compiler memoizes each distinct dependency directory's Merkle SHA-512
within one resolve instead of re-hashing transitive closures per edge.
These tests pin the semantics that reuse must not change:

- sweat.lock contents match an independent Python Merkle recomputation
- leaf/intermediate/extra-file tampering still fails with E1502 and the
  exact expected/actual hashes (per-edge lock verification, even on
  cache-hit edges with different parent lockfiles)
- a manifest-less dependency first hashed under one alias (via a
  feature-disabled optional dep) and then visited under another name
  resolves its package name for the visiting caller, not the cached alias
- dep paths with more than 256 components resolve (normalize_path_str
  must not truncate)
- cyclic deps, symlinked dep trees, and missing deps keep their errors

Built binaries are produced but never executed.
"""

import argparse
import hashlib
import json
import os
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
    env = dict(os.environ)
    env.pop("SWEAT_ALLOW_OUTSIDE_WORKSPACE", None)
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def pkg(root, name, code, deps=None, fname="lib.swt", manifest=True):
    d = os.path.join(root, name)
    if manifest:
        man = {"name": name, "version": "0.1.0", "src": "src"}
        if deps:
            man["dependencies"] = deps
        write(os.path.join(d, "sweat.json"), json.dumps(man, indent=2) + "\n")
    write(os.path.join(d, "src", fname), code)
    return d


def merkle_sha512(dep_dir):
    """Independent recomputation of the dependency Merkle hash."""
    src_rel = "src"
    deps = {}
    man_p = os.path.join(dep_dir, "sweat.json")
    if os.path.isfile(man_p):
        man = json.load(open(man_p))
        src_rel = man.get("src") or "src"
        deps = man.get("dependencies") or {}
    src_root = os.path.join(dep_dir, src_rel)
    if not os.path.isdir(src_root):
        src_root = dep_dir
    files = []
    for r, _, fns in os.walk(src_root):
        for fn in fns:
            if fn.endswith(".swt"):
                full = os.path.join(r, fn)
                rel = os.path.relpath(full, src_root).replace(os.sep, "/")
                files.append((rel, full))
    files.sort(key=lambda x: x[0])
    acc = ""
    for rel, full in files:
        with open(full, "rb") as f:
            acc += f"{rel}:{hashlib.sha512(f.read()).hexdigest()}\n"
    for name in sorted(deps):
        v = deps[name]
        path = v.get("path") if isinstance(v, dict) else v
        if path:
            sub = merkle_sha512(os.path.normpath(os.path.join(dep_dir, path)))
            acc += f"dep:{name}:{sub}\n"
    return hashlib.sha512(acc.encode("utf-8")).hexdigest()


LIBD = "module libd\npub fn val() -> Int {\n  7\n}\n"
LIBB = "module libb\nuse libd (val)\npub fn getb() -> Int {\n  val() + 1\n}\n"
LIBC = "module libc\nuse libd (val)\npub fn getc() -> Int {\n  val() + 2\n}\n"
APP = "use libb (getb)\nuse libc (getc)\nfn main() {\n  assert getb() + getc() == 17\n}\n"


def build_diamond(root):
    pkg(root, "libd", LIBD)
    pkg(root, "libb", LIBB, {"libd": {"path": "../libd"}})
    pkg(root, "libc", LIBC, {"libd": {"path": "../libd"}})
    pkg(root, "app", APP, {"libb": {"path": "../libb"}, "libc": {"path": "../libc"}}, fname="main.swt")
    return (os.path.join(root, "libd"), os.path.join(root, "libb"),
            os.path.join(root, "libc"), os.path.join(root, "app"))


def test_diamond_lock_tamper(td):
    print("\n=== diamond deps: lock contents, tamper matrix ===")
    libd, libb, _libc, app = build_diamond(td)
    r_lock = run_cmd([SWEAT, "lock", app])
    lock = json.load(open(os.path.join(app, "sweat.lock")))
    check(
        r_lock.returncode == 0
        and lock["dependencies"]["libb"]["sha512"] == merkle_sha512(libb)
        and lock["dependencies"]["libc"]["sha512"] == merkle_sha512(os.path.join(td, "libc")),
        "sweat.lock pins diamond deps with Merkle hashes (incl. transitive dep:libd)",
        f"rc={r_lock.returncode} err={r_lock.stderr} lock={lock.get('dependencies')}",
    )
    r_chk = run_cmd([SWEAT, "check", app])
    binp = os.path.join(td, "app_bin")
    r_bld = run_cmd([SWEAT, "build", app, "-o", binp])
    check(r_chk.returncode == 0 and r_bld.returncode == 0 and os.path.isfile(binp) and os.path.getsize(binp) > 0,
          "diamond app checks and builds", f"chk={r_chk.stderr} bld={r_bld.stderr}")
    exp_b = merkle_sha512(libb)

    # Leaf tamper (libd is transitive for app, direct for libb/libc).
    write(os.path.join(libd, "src", "lib.swt"), "module libd\npub fn val() -> Int {\n  999\n}\n")
    r = run_cmd([SWEAT, "check", app])
    check(r.returncode != 0 and "E1502" in r.stderr and exp_b in r.stderr and merkle_sha512(libb) in r.stderr,
          "leaf tamper fails E1502 with recomputed expected/actual hashes", r.stderr)
    write(os.path.join(libd, "src", "lib.swt"), LIBD)

    # Injected extra file in leaf.
    write(os.path.join(libd, "src", "extra.swt"), "module libd.extra\npub fn nope() -> Int {\n  0\n}\n")
    r = run_cmd([SWEAT, "check", app])
    check(r.returncode != 0 and "E1502" in r.stderr, "injected extra .swt in dep fails E1502", r.stderr)
    os.remove(os.path.join(libd, "src", "extra.swt"))

    # Intermediate tamper (libb direct file).
    write(os.path.join(libb, "src", "lib.swt"), "module libb\nuse libd (val)\npub fn getb() -> Int {\n  val() + 1000\n}\n")
    r = run_cmd([SWEAT, "check", app])
    check(r.returncode != 0 and "E1502" in r.stderr and exp_b in r.stderr and merkle_sha512(libb) in r.stderr,
          "intermediate dep tamper fails E1502 with recomputed hashes", r.stderr)
    write(os.path.join(libb, "src", "lib.swt"), LIBB)
    r = run_cmd([SWEAT, "check", app])
    check(r.returncode == 0, "restored diamond checks clean again", r.stderr)


def test_differing_locks(td):
    print("\n=== differing parent lockfiles on a cache-hit edge ===")
    libd, libb, libc, app = build_diamond(td)
    # libb pins libd correctly; libc's lock is then corrupted. The libd
    # hash is computed while processing libb and reused (cache hit) for
    # libc's edge -- the per-edge lock comparison must still run and fail.
    check(run_cmd([SWEAT, "lock", libb]).returncode == 0, "libb lock generates")
    check(run_cmd([SWEAT, "lock", libc]).returncode == 0, "libc lock generates")
    wrong = "0" * 128
    lock_c_path = os.path.join(libc, "sweat.lock")
    lock_c = json.load(open(lock_c_path))
    lock_c["dependencies"]["libd"]["sha512"] = wrong
    write(lock_c_path, json.dumps(lock_c, indent=2) + "\n")
    r = run_cmd([SWEAT, "check", app])
    check(r.returncode != 0 and "E1502" in r.stderr and "libd" in r.stderr and wrong in r.stderr
          and merkle_sha512(libd) in r.stderr,
          "wrong parent lock pin fails E1502 on cache-hit edge (libd via libc)", r.stderr)
    lock_c["dependencies"]["libd"]["sha512"] = merkle_sha512(libd)
    write(lock_c_path, json.dumps(lock_c, indent=2) + "\n")
    r = run_cmd([SWEAT, "check", app])
    check(r.returncode == 0, "corrected parent lock passes again", r.stderr)

    # An unlocked path may have visited a directory first. A later
    # locked path must still hash the sources before checking its pin.
    os.remove(os.path.join(libb, "sweat.lock"))
    write(os.path.join(libd, "src", "lib.swt"), LIBD + "// modified\n")
    r = run_cmd([SWEAT, "check", app, "--no-cache"])
    check(r.returncode == 1 and "E1502" in r.stderr and merkle_sha512(libd) in r.stderr
          and lock_c["dependencies"]["libd"]["sha512"] in r.stderr,
          "locked edge upgrades a validation-only visit and detects changed contents", r.stderr)
    write(os.path.join(libd, "src", "lib.swt"), LIBD)
    lock_c["dependencies"]["libd"]["sha512"] = ""
    write(lock_c_path, json.dumps(lock_c) + "\n")
    r = run_cmd([SWEAT, "check", app, "--no-cache"])
    check(r.returncode == 1 and "E1502" in r.stderr, "empty pin cannot match an unhashed visit", r.stderr)


def test_alias_manifestless(td):
    print("\n=== manifest-less dep under two names (alias) ===")
    # shared has no sweat.json: its package name falls back to the dep key.
    # libp depends on it as optional "foo" (feature not enabled, so the
    # ws_collect edge is skipped) -- but hashing libp still recurses into
    # shared as "foo" and populates the reuse cache. App then visits
    # shared as "bar"; the correct module name is "bar", not cached "foo".
    pkg(td, "shared", "module bar\npub fn val() -> Int {\n  7\n}\n", manifest=False)
    pkg(td, "libp", "module libp\npub fn p() -> Int {\n  1\n}\n",
        {"foo": {"path": "../shared", "optional": True}})
    app = pkg(td, "app", "use libp (p)\nuse bar (val)\nfn main() {\n  assert p() + val() == 8\n}\n",
              {"libp": {"path": "../libp"}, "bar": {"path": "../shared"}}, fname="main.swt")
    r = run_cmd([SWEAT, "check", app])
    check(r.returncode == 0, "manifest-less alias resolves package name for visiting caller", r.stderr)


def test_deep_path(td):
    print("\n=== dep path with >256 components (normalize must not truncate) ===")
    deep = td
    for _ in range(300):
        deep = os.path.join(deep, "d")
    pkg(deep, "libdeep", "module libdeep\npub fn val() -> Int {\n  9\n}\n")
    rel = "../" + "/".join(["d"] * 300) + "/libdeep"
    app = pkg(td, "appdeep", "use libdeep (val)\nfn main() {\n  assert val() == 9\n}\n",
              {"libdeep": {"path": rel}}, fname="main.swt")
    r = run_cmd([SWEAT, "lock", app])
    ok_lock = False
    lock_p = os.path.join(app, "sweat.lock")
    if r.returncode == 0 and os.path.isfile(lock_p):
        lock = json.load(open(lock_p))
        ok_lock = lock["dependencies"]["libdeep"]["sha512"] == merkle_sha512(os.path.join(deep, "libdeep"))
    check(r.returncode == 0 and ok_lock, "300-component dep path locks with correct hash", r.stderr)
    r = run_cmd([SWEAT, "check", app])
    check(r.returncode == 0, "300-component dep path checks clean", r.stderr)


def test_cycle_symlink_missing(td):
    print("\n=== cycle / symlink / missing dep guards ===")
    pkg(td, "libx", "module libx\nuse liby (vy)\npub fn vx() -> Int {\n  vy()\n}\n", {"liby": {"path": "../liby"}})
    pkg(td, "liby", "module liby\nuse libx (vx)\npub fn vy() -> Int {\n  vx()\n}\n", {"libx": {"path": "../libx"}})
    capp = pkg(td, "capp", "use libx (vx)\nfn main() {\n  assert vx() == 1\n}\n", {"libx": {"path": "../libx"}}, fname="main.swt")
    r = run_cmd([SWEAT, "check", capp])
    check(r.returncode != 0 and "cyclic dependency detected" in r.stderr and "E1502" in r.stderr,
          "cyclic deps still detected before cache reuse", r.stderr)

    pkg(td, "libsr", "module libsr\npub fn vs() -> Int {\n  3\n}\n")
    write(os.path.join(td, "outside.swt"), "module outside\npub fn vo() -> Int {\n  4\n}\n")
    os.symlink(os.path.join(td, "outside.swt"), os.path.join(td, "libsr", "src", "link.swt"))
    sapp = pkg(td, "sapp", "use libsr (vs)\nfn main() {\n  assert vs() == 3\n}\n", {"libsr": {"path": "../libsr"}}, fname="main.swt")
    r = run_cmd([SWEAT, "check", sapp])
    check(r.returncode != 0 and "rejected symlink in dependency directory" in r.stderr,
          "symlinked dep tree still rejected", r.stderr)

    mapp = pkg(td, "mapp", "fn main() {\n  assert true\n}\n", {"ghost": {"path": "../ghost"}}, fname="main.swt")
    r = run_cmd([SWEAT, "check", mapp])
    check(r.returncode != 0 and "E1502" in r.stderr and "ghost" in r.stderr,
          "missing dep still fails E1502", r.stderr)


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_SWEAT)
    args = ap.parse_args()
    SWEAT = os.path.abspath(args.compiler)
    with tempfile.TemporaryDirectory() as td:
        for name, fn in [
            ("diamond", test_diamond_lock_tamper),
            ("locks", test_differing_locks),
            ("alias", test_alias_manifestless),
            ("deep", test_deep_path),
            ("guards", test_cycle_symlink_missing),
        ]:
            sub = os.path.join(td, name)
            os.makedirs(sub)
            fn(sub)
    print(f"\ndependency-reuse: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
