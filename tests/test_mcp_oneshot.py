#!/usr/bin/env python3
"""
Fast standalone regression for the Sweat MCP one-shot CLI:

    sweat-mcp --call TOOL [JSON|-]

The same ``check_oneshot`` scenarios also run inside the full
``tests/test_agent_mcp.py`` suite; this entry point lets a developer
exercise only the ``--call`` surface (exit statuses 0/1/2, inline vs
stdin JSON, and the 65536-byte / 8 MiB / 65536-node limits) without the
dictionary recipe and workflow suites.

Scratch binaries can be selected with SWEAT_MCP_BIN and SWEAT_BIN
(absolute paths); SWEAT_DOCS_DIR is honoured when set. Defaults are
``build/sweat-mcp`` and ``build/sweat-stage2`` in this checkout.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_agent_mcp as suite  # noqa: E402


def edit_env(root):
    env = dict(os.environ, SWEAT_BIN=str(suite.SWEAT), SWEAT_MCP_ROOT=str(root),
               SWEAT_DOCS_DIR=str(suite.DOCS_ROOT))
    for key in ("SWEAT_MCP_EXEC", "SWEAT_MCP_READ_ONLY"):
        env.pop(key, None)
    return env


def apply(root, request, prefix=()):
    return subprocess.run([*prefix, suite.MCP, "--call", "sweat_edit", "-"],
                          cwd=root, env=edit_env(root), capture_output=True, text=True,
                          input=json.dumps(request), timeout=60)


def check_writers(root, modes):
    target = root / "race.swt"
    text = "// padding\n" * 50000 + "fn marker() -> Int { 42 }\n"
    target.write_text(text)
    target.chmod(0o640)
    inode = target.stat().st_ino
    rev = hashlib.sha256(text.encode()).hexdigest()
    results = [text.replace("42", str(i)) for i in range(len(modes))]
    stop = threading.Event()
    errors = []

    def observe():
        while not stop.is_set():
            try:
                data = target.read_text()
            except OSError as e:
                errors.append(e)
                return
            if data != text and data not in results:
                errors.append("partial publication")
                return

    def submit(i):
        request = dict(path="race.swt", apply=True, compact=True)
        if modes[i] == "fragment":
            request.update(expected="42", replacement=str(i), revision=rev)
        else:
            request.update(expected=text, replacement=results[i])
        return apply(root, request)

    reader = threading.Thread(target=observe)
    reader.start()
    try:
        with ThreadPoolExecutor(len(modes)) as pool:
            runs = list(pool.map(submit, range(len(modes))))
    finally:
        stop.set()
        reader.join(10)
    winners = [i for i, p in enumerate(runs) if p.returncode == 0]
    ok = len(winners) == 1 and all(
        p.returncode == 1 and "changed" in p.stdout for i, p in enumerate(runs) if i not in winners)
    if ok:
        win = winners[0]
        response = json.loads(runs[win].stdout)
        expected = hashlib.sha256(results[win].encode()).hexdigest() if modes[win] == "fragment" else None
        ok = (response["applied"] and response["changed"] and response.get("revision") == expected
              and target.read_text() == results[win] and target.stat().st_ino != inode
              and stat.S_IMODE(target.stat().st_mode) == 0o640 and list(root.iterdir()) == [target])
    suite.check(f"single complete, mode-preserving apply among {modes}", ok and not errors,
                str((errors, [(p.returncode, p.stdout[:120]) for p in runs])))


def check_long_lived(root):
    target = root / "race.swt"
    text = "fn f() { /* aaa */ }\n"
    target.write_text(text)
    req = dict(path=target.name, expected="aaa", replacement="bbb",
               revision=hashlib.sha256(text.encode()).hexdigest(), apply=True, compact=True)
    with subprocess.Popen([suite.MCP], cwd=root, env=edit_env(root), stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as server:
        def edit(**overrides):
            return suite.mcp_tool(server, "sweat_edit", **dict(req, **overrides))["isError"]

        ino = target.stat().st_ino
        ok = (edit(revision="stale") and edit(expected="aa") and not edit(replacement="aaa")
              and not edit(apply=False) and target.stat().st_ino == ino and target.read_text() == text)
        suite.check("failed, unchanged and preview edits release the lock and preserve the inode", ok)
        interim = text.replace("aaa", "outside")
        target.write_text(interim)
        suite.check("outside write is preserved until a fresh apply",
                    edit() and target.read_text() == interim and
                    not edit(expected="outside", revision=hashlib.sha256(interim.encode()).hexdigest())
                    and target.read_text() == text.replace("aaa", "bbb"))


def check_publication(root):
    # Delay the first fsync in a disposable client. IN_CREATE gives the test
    # a deterministic opportunity to change the namespace before revalidation.
    text = "fn f() -> Int { 123 }\n"
    req = dict(path="pkg/race.swt", expected="123", replacement="456",
               revision=hashlib.sha256(text.encode()).hexdigest(), apply=True, compact=True)
    pkg = root / "pkg"
    source = pkg / "race.swt"
    pkg.mkdir()
    libc = ctypes.CDLL(None)
    for change in ("content", "replacement", "temporary", "parent"):
        source.write_text(text)
        events = libc.inotify_init1(os.O_CLOEXEC)
        assert events >= 0
        try:
            assert libc.inotify_add_watch(events, os.fsencode(pkg), 0x100) >= 0  # IN_CREATE
            prefix = ["strace", "-qq", "-o", root / "trace", "-e", "inject=fsync:delay_exit=400ms:when=1"]
            with ThreadPoolExecutor(1) as pool:
                future = pool.submit(apply, root, req, prefix)
                assert select.select([events], [], [], 10)[0], "temporary file not created"
                assert b".sweat-mcp-tmp-" in os.read(events, 4096)
                if change == "parent":
                    pkg.rename(root / "moved")
                    pkg.mkdir()
                if change == "temporary":
                    # The server may clean up only its own inode, including
                    # on a failed publication. Leave the new owner alone.
                    tmp = next(pkg.glob(".sweat-mcp-tmp-*"))
                    other = root / "other"
                    other.write_text("external")
                    other.replace(tmp)
                elif change == "replacement":
                    other = root / "other"
                    other.write_text("external")
                    other.replace(source)
                else:
                    source.write_text("external")
                run = future.result()
        finally:
            os.close(events)
        if change == "temporary":
            suite.check("changed temporary name preserves both the external file and source",
                        run.returncode == 1 and "temporary source file changed" in run.stdout
                        and source.read_text() == text and tmp.read_text() == "external", run.stdout[:150])
            tmp.unlink()
            continue
        if change == "parent":
            moved = root / "moved" / source.name
            ok = run.returncode == 0 and moved.read_text() == text.replace("123", "456")
        else:
            ok = run.returncode == 1 and "revision changed" in run.stdout
        suite.check(f"concurrent {change} change cannot redirect or overwrite an edit",
                    ok and source.read_text() == "external" and not list(root.rglob(".sweat-mcp-tmp-*")),
                    str(run)[:300])
    for call, published in (("fsync:when=1", False), ("renameat:when=1", False), ("fsync:when=2", True)):
        source.write_text(text)
        syscall, when = call.split(":")
        run = apply(root, req, ["strace", "-qq", "-o", root / "trace", "-e",
                                f"inject={syscall}:error=EIO:{when}"])
        expected = text.replace("123", "456") if published else text
        suite.check(f"edit reports failure at {call} with correct publication state",
                    run.returncode == 1 and ("already applied" in run.stdout) == published
                    and source.read_text() == expected and list(pkg.iterdir()) == [source]
                    and "(INJECTED)" in (root / "trace").read_text(), run.stdout[:150])


def main() -> int:
    print("=== Sweat MCP one-shot (--call) Test Suite ===")
    suite.check_oneshot(os.environ.copy())
    if sys.platform.startswith("linux"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for modes in (["fragment"] * 4, ["whole"] * 2, ["fragment", "whole"]):
                check_writers(root, modes)
            check_long_lived(root)
            if shutil.which("strace"):
                check_publication(root)
    print(f"\nResult: {suite.passed}/{suite.passed + suite.failed} passed, {suite.failed} failed")
    return 0 if suite.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
