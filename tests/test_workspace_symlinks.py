#!/usr/bin/env python3
"""GAP-29 regression: opt-in `--allow-symlink-root` for workspace members.

Default rejects every symlinked workspace member. The flag (repeatable,
absolute, Linux only, build|check|lint|test|bench|fmt|lock) trusts only
final-component member/dep directory symlinks whose kernel-canonical
target lies inside a listed root. No sweat.json key / env var grants trust.

Run with SWEAT_BIN=<stage2> (defaults to build/sweat-stage2 or ./stage2).
"""
import json, os, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAND = os.environ.get("SWEAT_BIN") or next(
    (p for p in (os.path.join(ROOT, "build", "sweat-stage2"), os.path.join(ROOT, "stage2")) if os.path.exists(p)),
    os.path.join(ROOT, "build", "sweat-stage2"))
PASS = FAIL = 0

def check(cond, name, detail=""):
    global PASS, FAIL
    if cond: PASS += 1; print(f"  [PASS] {name}")
    else: FAIL += 1; print(f"  [FAIL] {name} :: {str(detail)[:300]}")

def w(p, t):
    os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(t)

def lib(p, name, expr="1", fn="f"):
    w(os.path.join(p, "sweat.json"), json.dumps({"name": name, "src": "src"}))
    w(os.path.join(p, "src", "lib.swt"), f"module {name}\npub fn {fn}() -> Int {{ {expr} }}\n")

def ws(root, members):
    w(os.path.join(root, "sweat.json"), json.dumps({"workspace": {"members": members}}))

def run(args, cwd=None, env_extra=None):
    env = {k: v for k, v in os.environ.items() if k != "SWEAT_ALLOW_SYMLINK_ROOT"}
    env.update(env_extra or {})
    nc = ["--no-cache"] if args and args[0] in ("build", "check", "lint", "test", "bench") and "--simulate" not in args else []
    return subprocess.run([CAND] + args[:1] + nc + args[1:], capture_output=True, text=True, env=env, cwd=cwd, timeout=120)

def main():
    base = tempfile.mkdtemp(prefix="gap29-")
    try:
        # --- literal member: default / wrong root / right root / bad roots
        d = os.path.join(base, "lit"); real = os.path.join(d, "real")
        lib(os.path.join(real, "b"), "blib", "7")
        w(os.path.join(real, "b/src/lib.swt"), "module blib\npub fn f() -> Int { 7 }\ntest \"bx\" { assert f() == 7 }\n")
        lib(os.path.join(d, "ws/crates/a"), "alib")
        w(os.path.join(d, "ws/crates/a/sweat.json"), json.dumps({"name": "alib", "dependencies": {"blib": {"workspace": True}}}))
        w(os.path.join(d, "ws/crates/a/src/lib.swt"), "module alib\nuse blib (f)\npub fn g() -> Int { f() }\n")
        os.makedirs(os.path.join(d, "ws/crates"), exist_ok=True); os.symlink(os.path.join(real, "b"), os.path.join(d, "ws/crates/b"))
        ws(os.path.join(d, "ws"), ["crates/a", "crates/b"]); wsr = os.path.join(d, "ws")
        r = run(["check", wsr, "--workspace"]); check(r.returncode != 0 and "rejected symlink workspace member" in r.stderr, "default rejects literal symlink member", r.stderr)
        r = run(["check", wsr, "--workspace"], env_extra={"SWEAT_ALLOW_SYMLINK_ROOT": real}); check(r.returncode != 0, "env var grants no trust", r.stderr)
        r = run(["check", wsr, "--workspace", "--allow-symlink-root", os.path.join(d, "ws")]); check(r.returncode != 0, "wrong root rejects", r.stderr)
        r = run(["check", wsr, "--workspace", f"--allow-symlink-root={real}"]); check(r.returncode == 0, "right root (=form) allows", r.stderr)
        for root, frag in [("/", "must not be `/`"), ("//", "must not be `/`"), (os.path.join(d, "missing"), "unresolvable"), ("/proc/self/fd", "magic"), ("/dev", "magic")]:
            r = run(["check", wsr, "--workspace", "--allow-symlink-root", root]); check(r.returncode == 2 and frag in r.stderr, f"bad root {root} rejected", r.stderr)
        r = run(["check", ".", "--workspace", "--allow-symlink-root", "../real"], cwd=wsr); check(r.returncode == 2 and "absolute" in r.stderr, "relative root rejected", r.stderr)
        r = run(["check", wsr, "--workspace", "--allow-symlink-root", real + "/../real"]); check(r.returncode == 0, "root spelling with .. canonicalizes", r.stderr)
        # prefix-boundary sibling
        evil = os.path.join(d, "real-evil"); lib(os.path.join(evil, "b"), "blib", "7")
        os.symlink(os.path.join(evil, "b"), os.path.join(d, "ws/crates/bevil")); ws(wsr, ["crates/a", "crates/bevil"])
        r = run(["check", wsr, "--workspace", "--allow-symlink-root", real]); check(r.returncode != 0, "sibling <root>-evil does not qualify", r.stderr)
        os.remove(os.path.join(d, "ws/crates/bevil")); ws(wsr, ["crates/a", "crates/b"])

        # --- direct package: identical handling for path spellings
        bp = os.path.join(d, "ws/crates/b")
        for label, path in [("plain", bp), ("trailing-slash", bp + "/"), ("dot", bp + "/."), ("src/..", bp + "/src/..")]:
            r = run(["check", path]); check(r.returncode != 0 and r.returncode != 0 and "symlink" in r.stderr, f"direct default rejects ({label})", r.stderr)
            r = run(["check", path, "--allow-symlink-root", os.path.join(d, "ws")]); check(r.returncode != 0, f"direct wrong root rejects ({label})", r.stderr)
            r = run(["check", path, "--allow-symlink-root", real]); check(r.returncode == 0, f"direct right root allows ({label})", r.stderr)
            r = run(["lock", path]); check(r.returncode != 0, f"lock direct default rejects ({label})", r.stderr)
        os.symlink(os.path.join(real, "b"), os.path.join(d, "linkpkg"))
        r = run(["check", os.path.join(d, "linkpkg"), "--allow-symlink-root", real]); check(r.returncode != 0, "standalone symlinked pkg rejected even under opt-in", r.stderr)
        bad = "module blib\npub fn  f() -> Int {\n        7\n}\n"; w(os.path.join(real, "b/src/lib.swt"), bad)
        r = run(["fmt", bp + "/"]); check(r.returncode == 2 and open(os.path.join(real, "b/src/lib.swt")).read() == bad, "fmt direct trailing-slash rejected, untouched", r.stderr)
        w(os.path.join(real, "b/src/lib.swt"), "module blib\npub fn f() -> Int { 7 }\ntest \"bx\" { assert f() == 7 }\n")

        # --- path dep to symlinked member == workspace dep; nested transitive
        d2 = os.path.join(base, "pathdep"); real2 = os.path.join(d2, "real"); lib(os.path.join(real2, "b"), "blib", "7")
        w(os.path.join(d2, "ws/crates/a/sweat.json"), json.dumps({"name": "alib", "dependencies": {"blib": {"path": "../b"}}}))
        w(os.path.join(d2, "ws/crates/a/src/lib.swt"), "module alib\nuse blib (f)\npub fn g() -> Int { f() }\n")
        os.makedirs(os.path.join(d2, "ws/crates"), exist_ok=True); os.symlink(os.path.join(real2, "b"), os.path.join(d2, "ws/crates/b")); ws(os.path.join(d2, "ws"), ["crates/a", "crates/b"])
        r = run(["check", os.path.join(d2, "ws"), "--workspace", "--allow-symlink-root", real2]); check(r.returncode == 0, "path dep ../b (symlink member) opt-in allows", r.stderr)
        r = run(["lock", os.path.join(d2, "ws"), "--workspace", "--allow-symlink-root", real2]); check(r.returncode == 0, "workspace lock path-dep symlink member", r.stderr)
        # nested: a -> real/b (path) -> ws/crates/c (symlink member, path)
        d3 = os.path.join(base, "nested"); lib(os.path.join(d3, "ws/crates/a"), "alib"); lib(os.path.join(d3, "real/b"), "blib"); lib(os.path.join(d3, "real/c"), "clib", "2")
        w(os.path.join(d3, "ws/crates/a/sweat.json"), json.dumps({"name": "alib", "dependencies": {"blib": {"path": "../../../real/b"}}}))
        w(os.path.join(d3, "ws/crates/a/src/lib.swt"), "module alib\nuse blib (h)\npub fn g() -> Int { h() }\n")
        w(os.path.join(d3, "real/b/sweat.json"), json.dumps({"name": "blib", "dependencies": {"clib": {"path": "../../ws/crates/c"}}}))
        w(os.path.join(d3, "real/b/src/lib.swt"), "module blib\nuse clib (f)\npub fn h() -> Int { f() }\n")
        os.makedirs(os.path.join(d3, "ws/crates"), exist_ok=True); os.symlink(os.path.join(d3, "real/c"), os.path.join(d3, "ws/crates/c")); ws(os.path.join(d3, "ws"), ["crates/a", "crates/c"])
        r = run(["check", os.path.join(d3, "ws/crates/a"), "--allow-symlink-root", os.path.join(d3, "real")]); check(r.returncode == 0, "nested transitive symlink dep opt-in allows", r.stderr)
        r = run(["check", os.path.join(d3, "ws/crates/a"), "--allow-symlink-root", os.path.join(d3, "ws")]); check(r.returncode != 0, "nested transitive symlink dep wrong root rejects", r.stderr)

        # --- inner symlinks fail closed even in an allowlisted member
        d4 = os.path.join(base, "inner"); lib(os.path.join(d4, "ws/crates/m"), "mlib")
        w(os.path.join(d4, "evil.swt"), "module mlib.x\npub fn h() -> Int { 3 }\n"); os.symlink(os.path.join(d4, "evil.swt"), os.path.join(d4, "ws/crates/m/src/link.swt")); ws(os.path.join(d4, "ws"), ["crates/m"])
        r = run(["check", os.path.join(d4, "ws"), "--workspace"]); check(r.returncode != 0 and "symlinked source path" in r.stderr, "src-internal file symlink rejected", r.stderr)
        os.remove(os.path.join(d4, "ws/crates/m/src/link.swt"))
        w(os.path.join(d4, "evil/t.swt"), "module mlib.t\ntest \"evil\" { assert true }\n"); os.symlink(os.path.join(d4, "evil"), os.path.join(d4, "ws/crates/m/tests"))
        r = run(["test", os.path.join(d4, "ws"), "--workspace"]); check(r.returncode != 0 and "symlinked `tests`" in r.stderr, "symlinked tests dir rejected (no silent drop)", r.stderr)

        # --- intermediate symlink components in path dependencies
        d5 = os.path.join(base, "depinter"); lib(os.path.join(d5, "realdeps/b"), "blib", "7")
        w(os.path.join(d5, "app/sweat.json"), json.dumps({"name": "app", "src": "src", "dependencies": {"blib": {"path": "../linkdir/b"}}}))
        w(os.path.join(d5, "app/src/lib.swt"), "module app\nuse blib (f)\npub fn g() -> Int { f() }\n")
        os.symlink(os.path.join(d5, "realdeps"), os.path.join(d5, "linkdir"))
        r = run(["check", os.path.join(d5, "app")]); check(r.returncode != 0 and "rejected symlinked dependency path" in r.stderr, "intermediate dep link default rejects", r.stderr)
        r = run(["check", os.path.join(d5, "app"), "--allow-symlink-root", os.path.join(d5, "app")]); check(r.returncode != 0, "intermediate dep link wrong root rejects", r.stderr)
        r = run(["check", os.path.join(d5, "app"), "--allow-symlink-root", os.path.join(d5, "realdeps")]); check(r.returncode == 0, "intermediate dep link right root allows", r.stderr)
        r = run(["lock", os.path.join(d5, "app")]); check(r.returncode != 0 and "rejected symlinked dependency path" in r.stderr, "lock intermediate dep link default rejects", r.stderr)
        # legitimate real sibling dep (no link components) still passes, also under an unrelated root
        d6 = os.path.join(base, "deplegit"); lib(os.path.join(d6, "b"), "blib", "7")
        w(os.path.join(d6, "app/sweat.json"), json.dumps({"name": "app", "src": "src", "dependencies": {"blib": {"path": "../b"}}}))
        w(os.path.join(d6, "app/src/lib.swt"), "module app\nuse blib (f)\npub fn g() -> Int { f() }\n")
        r = run(["check", os.path.join(d6, "app")]); check(r.returncode == 0, "legitimate real ../b dep passes", r.stderr)
        r = run(["check", os.path.join(d6, "app"), "--allow-symlink-root", d5]); check(r.returncode == 0, "legitimate real ../b dep passes under unrelated root", r.stderr)

        # --- unsupported commands reject the flag explicitly
        for args, frag in [(["run", wsr, "--allow-symlink-root", real], "not supported"), (["fix", wsr, "--allow-symlink-root", real], "not supported for command `fix`"),
                           (["test", "--simulate", wsr, "--allow-symlink-root", real], "not supported"), (["test", wsr, "--doc", "--allow-symlink-root", real], "not supported with `test --doc`"),
                           (["fmt", "--stdin", "--allow-symlink-root", real], "not supported with `fmt --stdin`")]:
            r = run(args); check(r.returncode == 2 and frag in r.stderr, f"unsupported: {' '.join(args[:2])}", r.stderr)
        print(f"\nPASS={PASS} FAIL={FAIL}")
        return 1 if FAIL else 0
    finally:
        shutil.rmtree(base, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())
