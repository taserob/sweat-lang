#!/usr/bin/env python3
"""sweat-tools tests: list/status/link/unlink safety semantics.

Builds apps/sweat-tools with --compiler (default build/sweat-stage2),
fabricates a fake SDK bin dir (sgrep/sfd/sjq/scat/sb3sum/sloc shell
stubs), and verifies: list (human + JSON), status states, link --all,
link TOOL, --mode sweat vs --mode shadow, --dry-run touches nothing,
collision refusal without --force, --force replacement, unlink
refusing regular files and foreign symlinks, broken-link detection,
and error exit codes (1 operational, 2 usage). Linux-oriented
(symlinks); skipped on non-POSIX platforms. Stdlib only.
"""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ["sgrep", "sfd", "sjq", "scat", "sb3sum", "sloc"]
SHADOW = {"sgrep": ["rg", "grep"], "sfd": ["fd"], "sjq": ["jq"],
          "scat": ["cat"], "sb3sum": ["b3sum"], "sloc": []}


def run(args, expected=0, env=None):
    p = subprocess.run(args, capture_output=True, timeout=120, env=env)
    assert p.returncode == expected, (args, p.returncode, p.stdout, p.stderr)
    return p


def make_bin(scratch):
    bindir = scratch / "bin"
    bindir.mkdir()
    for t in TOOLS:
        f = bindir / t
        f.write_text(f"#!/bin/sh\necho {t}-stub\n")
        f.chmod(0o755)
    return bindir


def st(exe, *args, bindir, prefix, expected=0, env=None):
    return run([str(exe)] + list(args) +
               ["--bin-dir", str(bindir), "--prefix", str(prefix)],
               expected=expected, env=env)


def status_map(exe, bindir, prefix, shadow=False):
    args = [str(exe), "status", "--json", "--bin-dir", str(bindir),
            "--prefix", str(prefix)]
    if shadow:
        args.append("--mode")
        args.append("shadow")
    d = json.loads(run(args).stdout.decode())
    out = {}
    for t in d["tools"]:
        for link in t["links"]:
            out[link["name"]] = link
    return d, out


def check_list(exe, bindir, prefix):
    out = run([str(exe), "list", "--bin-dir", str(bindir)]).stdout.decode()
    for t in TOOLS:
        assert t in out, out
    assert "6 tool(s) available" in out, out
    d = json.loads(run([str(exe), "list", "--json", "--bin-dir", str(bindir)]).stdout.decode())
    assert set(d) == {"bin_dir", "mode", "tools"}, d.keys()
    assert d["mode"] == "sweat"
    by_name = {t["tool"]: t for t in d["tools"]}
    for t in TOOLS:
        assert by_name[t]["available"] is True, by_name[t]
        assert by_name[t]["path"].endswith("/" + t), by_name[t]
    assert by_name["sgrep"]["aliases"] == ["rg", "grep"], by_name["sgrep"]
    assert by_name["sdu"]["available"] is False, by_name["sdu"]
    print("list passed")


def check_link_status_unlink(exe, bindir, prefix):
    # Dry-run first: plans, creates nothing (not even the prefix dir).
    new_prefix = prefix / "deep" / "links"
    p = st(exe, "link", "--all", "--dry-run", bindir=bindir, prefix=new_prefix)
    assert b"would link" in p.stdout, p.stdout
    assert not new_prefix.exists()
    # Real link --all in sweat mode.
    st(exe, "link", "--all", bindir=bindir, prefix=prefix)
    for t in TOOLS:
        link = prefix / t
        assert link.is_symlink(), link
        assert os.readlink(link) == str(bindir / t), (link, os.readlink(link))
    d, states = status_map(exe, bindir, prefix)
    assert d["mode"] == "sweat"
    for t in TOOLS:
        assert states[t]["state"] == "linked", states[t]
        assert states[t]["target"] == str(bindir / t), states[t]
    assert states["sdu"]["state"] == "unlinked", states["sdu"]
    # Idempotent relink.
    p = st(exe, "link", "sgrep", bindir=bindir, prefix=prefix)
    assert b"already linked" in p.stdout, p.stdout
    # Shadow mode adds conventional names without removing sweat names.
    st(exe, "link", "--mode", "shadow", "--all", bindir=bindir, prefix=prefix)
    for tool, aliases in SHADOW.items():
        for a in aliases:
            assert (prefix / a).is_symlink(), a
            assert os.readlink(prefix / a) == str(bindir / tool), a
    _, states = status_map(exe, bindir, prefix, shadow=True)
    assert states["jq"]["state"] == "linked", states["jq"]
    assert states["rg"]["state"] == "linked", states["rg"]
    # Unlink one sweat-mode and one shadow name (via alias resolution).
    st(exe, "unlink", "sgrep", bindir=bindir, prefix=prefix)
    assert not (prefix / "sgrep").exists()
    assert (prefix / "rg").is_symlink()  # shadow link untouched by sweat unlink
    st(exe, "unlink", "--mode", "shadow", "jq", bindir=bindir, prefix=prefix)
    assert not (prefix / "jq").exists()
    # Unlink --all (sweat mode) removes the rest; absent is fine.
    st(exe, "unlink", "--all", bindir=bindir, prefix=prefix)
    for t in TOOLS:
        assert not (prefix / t).exists(), t
    print("link/status/unlink passed")


def check_collisions(exe, bindir, prefix):
    prefix = prefix.parent / "collide-prefix"
    prefix.mkdir(parents=True, exist_ok=True)
    # Regular file occupying a shadow name: refuse without --force.
    (prefix / "jq").write_text("SYSTEM JQ\n")
    p = st(exe, "link", "--mode", "shadow", "sjq", bindir=bindir, prefix=prefix, expected=1)
    assert b"collision" in p.stderr, p.stderr
    assert (prefix / "jq").read_text() == "SYSTEM JQ\n"
    # Foreign symlink: refuse without --force.
    os.symlink("/usr/bin/wc", prefix / "fd")
    p = st(exe, "link", "--mode", "shadow", "sfd", bindir=bindir, prefix=prefix, expected=1)
    assert b"collision" in p.stderr, p.stderr
    assert os.readlink(prefix / "fd") == "/usr/bin/wc"
    # Status reports occupied/foreign.
    _, states = status_map(exe, bindir, prefix, shadow=True)
    assert states["jq"]["state"] == "occupied", states["jq"]
    assert states["fd"]["state"] == "foreign", states["fd"]
    # --force replaces both.
    st(exe, "link", "--mode", "shadow", "--force", "sjq", "sfd",
       bindir=bindir, prefix=prefix)
    assert os.readlink(prefix / "jq") == str(bindir / "sjq")
    assert os.readlink(prefix / "fd") == str(bindir / "sfd")
    # Broken sweat link: status says broken; unlink still removes it
    # (it textually points into bin-dir).
    os.symlink(str(bindir / "sdu"), prefix / "sdu")
    _, states = status_map(exe, bindir, prefix)
    assert states["sdu"]["state"] == "broken", states["sdu"]
    st(exe, "unlink", "sdu", bindir=bindir, prefix=prefix)
    assert not (prefix / "sdu").is_symlink()
    print("collision/force checks passed")


def check_unlink_refusals(exe, bindir, prefix):
    prefix = prefix.parent / "refuse-prefix"
    prefix.mkdir(parents=True, exist_ok=True)
    (prefix / "scat").write_text("keepme\n")
    os.symlink("/usr/bin/wc", prefix / "sfd")
    p = st(exe, "unlink", "scat", bindir=bindir, prefix=prefix, expected=1)
    assert b"refusing" in p.stderr, p.stderr
    assert (prefix / "scat").read_text() == "keepme\n"
    p = st(exe, "unlink", "sfd", bindir=bindir, prefix=prefix, expected=1)
    assert b"foreign" in p.stderr, p.stderr
    assert os.readlink(prefix / "sfd") == "/usr/bin/wc"
    # Dry-run unlink of a real sweat link touches nothing.
    st(exe, "link", "sgrep", bindir=bindir, prefix=prefix)
    p = st(exe, "unlink", "--dry-run", "sgrep", bindir=bindir, prefix=prefix)
    assert b"would unlink" in p.stdout, p.stdout
    assert (prefix / "sgrep").is_symlink()
    print("unlink refusal checks passed")


def check_errors_and_defaults(exe, bindir, prefix, scratch):
    run([str(exe), "--version"], expected=0)
    assert run([str(exe), "--version"]).stdout.decode().strip() == "sweat-tools 0.1.0"
    assert b"Usage: sweat-tools" in run([str(exe), "--help"]).stdout
    run([str(exe)], expected=2)
    run([str(exe), "bogus"], expected=2)
    run([str(exe), "list", "--bogus"], expected=2)
    run([str(exe), "link"], expected=2)  # no tools, no --all
    run([str(exe), "link", "nosuchtool", "--bin-dir", str(bindir),
         "--prefix", str(prefix)], expected=1)
    run([str(exe), "link", "sdu", "--bin-dir", str(bindir),
         "--prefix", str(prefix)], expected=1)  # known but unavailable
    run([str(exe), "status", "--mode", "bogus"], expected=2)
    # Default prefix via HOME.
    home = scratch / "home"
    home.mkdir()
    env = dict(os.environ)
    env["HOME"] = str(home)
    p = run([str(exe), "link", "sgrep", "--bin-dir", str(bindir)], env=env)
    assert (home / ".local" / "bin" / "sgrep").is_symlink(), p.stdout
    print("error/default checks passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    if os.name != "posix":
        print("SKIP sweat-tools tests: POSIX symlinks required")
        return
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-tools-test-", dir=ROOT / "build") as tmp:
        scratch = Path(tmp)
        exe = scratch / "sweat-tools"
        p = run([str(compiler), "build", str(ROOT / "apps" / "sweat-tools"),
                 "--release", "--strip", "--no-cache", "--human", "-o", str(exe)])
        bindir = make_bin(scratch)
        prefix = scratch / "prefix"
        prefix.mkdir()
        check_list(exe, bindir, prefix)
        check_link_status_unlink(exe, bindir, prefix)
        check_collisions(exe, bindir, prefix)
        check_unlink_refusals(exe, bindir, prefix)
        check_errors_and_defaults(exe, bindir, prefix, scratch)
    print("SWEAT_TOOLS_TESTS_OK")


if __name__ == "__main__":
    main()
