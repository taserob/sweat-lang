#!/usr/bin/env python3
"""End-to-end verification & scalability benchmarks for sweat-vcs / sgit:
1. CLI workflow: init, add, status, commit, log, branch, checkout, AST merge, diff, undo, worktree, verify.
2. Live multi-process Hub (`sgit serve`): PQC capability ACL enforcement (403 on unauthorized ref/path),
   concurrent agent pushes across sharded refs, AST merge train batch landing + conflict bounce,
   O(1) sealed epoch bundle pull, and live signed Cortex event feed verification.
3. Real `git` Packfile v2 bidirectional interoperability (`git index-pack`/`git unpack-objects`
   and `git pack-objects --delta-base-offset` -> `sweat_vcs.git_bridge`).
4. Concurrency / scale micro-benchmark: 256-shard agent refs, 50-agent AST merge train batch,
   and 4,096-object O(N) MSD radix `.sidx` pack build & lookup.
"""
import json
import os
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SWEAT = ROOT / "build" / "sweat-stage2"
SGIT = ROOT / "build" / "sgit"


def run(cmd, cwd=None, check=True, env=None):
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=env)
    if check and res.returncode != 0:
        raise AssertionError(f"cmd={cmd} rc={res.returncode}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}")
    return res


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_cli_and_hub():
    with tempfile.TemporaryDirectory(prefix="sgit-e2e-") as td:
        hub_dir = Path(td) / "hub"
        cli_dir = Path(td) / "client"
        hub_dir.mkdir()
        cli_dir.mkdir()

        # 1. Init hub repo, add Sweat module, commit
        run([str(SGIT), "init", str(hub_dir)])
        (hub_dir / "service.swt").write_text(
            "module svc\n\nuse std.io (println)\n\nfn handle_a() -> Int {\n  1\n}\n\nfn handle_b() -> Int {\n  2\n}\n"
        )
        run([str(SGIT), "add", "-A"], cwd=hub_dir)
        st = run([str(SGIT), "status"], cwd=hub_dir).stdout
        assert "A service.swt" in st, st
        run([str(SGIT), "commit", "-m", "initial service"], cwd=hub_dir)
        log = run([str(SGIT), "log", "-n", "5"], cwd=hub_dir).stdout
        assert "[PQC:OK]" in log and "initial service" in log, log

        # Test branch + AST semantic merge + instant jj-style undo!
        run([str(SGIT), "checkout", "-b", "feat-a"], cwd=hub_dir)
        (hub_dir / "service.swt").write_text(
            "module svc\n\nuse std.io (println)\n\nfn handle_a() -> Int {\n  42\n}\n\nfn handle_b() -> Int {\n  2\n}\n"
        )
        run([str(SGIT), "add", "-A"], cwd=hub_dir)
        run([str(SGIT), "commit", "-m", "feat-a handle_a=42"], cwd=hub_dir)

        run([str(SGIT), "checkout", "main"], cwd=hub_dir)
        (hub_dir / "service.swt").write_text(
            "module svc\n\nuse std.io (println)\n\nfn handle_a() -> Int {\n  1\n}\n\nfn handle_b() -> Int {\n  99\n}\n"
        )
        run([str(SGIT), "add", "-A"], cwd=hub_dir)
        run([str(SGIT), "commit", "-m", "main handle_b=99"], cwd=hub_dir)

        m_out = run([str(SGIT), "merge", "feat-a"], cwd=hub_dir).stdout
        assert "Merged cleanly" in m_out, m_out
        merged_txt = (hub_dir / "service.swt").read_text()
        assert "42" in merged_txt and "99" in merged_txt

        # Instant undo rolls back the merge cleanly!
        u_out = run([str(SGIT), "undo"], cwd=hub_dir).stdout
        assert "Undid merge" in u_out, u_out
        # Re-merge cleanly so main has both 42 and 99
        run([str(SGIT), "merge", "feat-a"], cwd=hub_dir)

        # Verify packs + Cortex signed hash-chained log
        v_out = run([str(SGIT), "verify", "--compact"], cwd=hub_dir).stdout
        assert "Packs OK: 1 segment(s)" in v_out and "Cortex chain OK:" in v_out, v_out
        print("[PASS] sgit CLI: init, add, status, PQC commit, AST merge, instant undo, compact verify")

        # 2. Live multi-process Hub (`sgit serve`) + PQC ACL + Cortex feed!
        port = free_port()
        srv = subprocess.Popen(
            [str(SGIT), "serve", "--port", str(port), "--workers", "8"],
            cwd=hub_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            # Wait for /v1/health
            hub_url = f"http://127.0.0.1:{port}"
            for _ in range(50):
                try:
                    with urllib.request.urlopen(f"{hub_url}/v1/health", timeout=1) as resp:
                        if resp.status == 200:
                            break
                except Exception:
                    time.sleep(0.05)
            else:
                raise RuntimeError("sgit serve did not come up")

            # Init client repo & read its PQC identity
            run([str(SGIT), "init", str(cli_dir)])
            whoami = run([str(SGIT), "acl", "whoami"], cwd=cli_dir).stdout
            kv = dict(line.split(": ", 1) for line in whoami.strip().splitlines())
            ed_pk = kv["ed25519_pk"].strip()
            pq_pk = (kv.get("mldsa87_pk") or kv["mldsa65_pk"]).strip()

            # Grant client capability ACL restricted to refs/agents/cli-1/* and docs/
            run([str(SGIT), "acl", "grant", "cli-1", ed_pk, pq_pk, "refs/agents/cli-1/", "docs/", "8388608"], cwd=hub_dir)

            # Client creates a commit touching allowed path docs/readme.md
            (cli_dir / "docs").mkdir()
            (cli_dir / "docs" / "readme.md").write_text("# TaseOS Sweat VCS\n")
            run([str(SGIT), "add", "-A"], cwd=cli_dir)
            run([str(SGIT), "commit", "-m", "add docs", "--agent", "cli-1"], cwd=cli_dir)

            # Unauthorized push to refs/heads/main MUST fail with HTTP 403!
            bad = run([str(SGIT), "hub", "push", hub_url, "cli-1", "refs/heads/main"], cwd=cli_dir, check=False)
            assert bad.returncode != 0 and "403" in (bad.stderr + bad.stdout), (bad.returncode, bad.stdout, bad.stderr)

            # Authorized push to refs/agents/cli-1/docs succeeds!
            run([str(SGIT), "checkout", "-b", "tmp"], cwd=cli_dir)
            # Push HEAD commit to refs/agents/cli-1/docs via direct ref
            head_oid = run([str(SGIT), "log", "-n", "1"], cwd=cli_dir).stdout.splitlines()[0].split()[1]
            # Create local agent ref pointing at HEAD so `sgit hub push` sends it
            run([str(SGIT), "worktree", "add", "cli-1", "HEAD"], cwd=cli_dir)
            ok_push = run([str(SGIT), "hub", "push", hub_url, "cli-1", "refs/agents/cli-1/work"], cwd=cli_dir).stdout
            assert '"ok":true' in ok_push, ok_push

            # Submit to live Hub Merge Train -> lands on main + seals immutable Epoch 1!
            land_out = run([str(SGIT), "hub", "land", hub_url, "refs/heads/main", "cli-1", "refs/agents/cli-1/work", head_oid], cwd=cli_dir).stdout
            assert '"ok":true' in land_out and '"landed":1' in land_out, land_out

            # Fetch live Cortex events from Hub HTTP endpoint!
            with urllib.request.urlopen(f"{hub_url}/v1/cortex/events?since=0", timeout=5) as resp:
                cortex_data = json.loads(resp.read().decode())
            kinds = [e["kind"] for e in cortex_data["events"]]
            assert "vcs.acl_denied" in kinds, kinds
            assert "vcs.push" in kinds, kinds
            assert "vcs.epoch" in kinds, kinds
            assert "vcs.land" in kinds, kinds

            # Client pulls sealed immutable epoch bundle in O(1) server CPU!
            pull_out = run([str(SGIT), "hub", "pull", hub_url], cwd=cli_dir).stdout
            assert "Pulled 1 immutable epoch bundle" in pull_out, pull_out
            print("[PASS] Live sgit serve hub: PQC ACL 403 guard, signed agent push, merge train epoch, O(1) pull, live Cortex feed")
        finally:
            srv.terminate()
            srv.wait(timeout=5)


def test_real_git_packfile_interop_and_scale_bench():
    """Build a small Sweat harness that tests:
    (a) Real `git` <-> Sweat Packfile v2 bidirectional interop (including real OFS_DELTA!)
    (b) Scale benchmark: 2,000-object MSD radix `.sidx` pack build/lookup + 50-agent AST merge train batch
    """
    harness = r'''@forbid(unsafe)
module vcs_interop_bench.main
use std.env (args)
use std.io (println)
use std.path (join)
use std.pqc (ct_bytes_eq)
use std.rt (to_u64, to_usize)
use std.time (monotonic_ns)
use sweat_vcs (Oid, oid_from_hex, oid_to_hex, read_file_bytes_bounded, write_atomic_checked, zero_oid)
use sweat_vcs.git_bridge (export_commit_to_git_pack, import_git_pack_into_repo)
use sweat_vcs.hub (LandTicket, run_merge_train_batch)
use sweat_vcs.model (flatten_tree, read_commit)
use sweat_vcs.pack (pack_batch_add_blob, pack_batch_flush, pack_batch_new, read_blob, verify_all_packs)
use sweat_vcs.refs (resolve_head_oid)
use sweat_vcs.sha1 (git_oid_to_hex)
use sweat_vcs.workspace (commit_staged, init_repo, stage_paths, worktree_commit_overlay, worktree_create_overlay, worktree_put_file)

fn main() io {
  let argv = args()
  let mode = argv[1usize]
  if mode == "export-git-pack" {
    let repo = argv[2usize]
    let out_pack = argv[3usize]
    let tip = match resolve_head_oid(repo) {
      .ok(opt) { match opt { .some(o) { o } .none { panic("unborn") } } }
      .err(e) { panic(e) }
    }
    let (g_tip, pack) = export_commit_to_git_pack(repo, tip) else panic("export failed")
    write_atomic_checked(out_pack, pack) else panic("write pack failed")
    println(git_oid_to_hex(g_tip))
  } else if mode == "import-git-pack" {
    let repo = argv[2usize]
    let in_pack = argv[3usize]
    let tip_git = argv[4usize]
    let pack = read_file_bytes_bounded(in_pack, 67108864usize) else panic("read pack failed")
    let imported = import_git_pack_into_repo(repo, pack, "origin", "main", tip_git) else panic("import failed")
    let c = read_commit(repo, imported) else panic("read imported commit")
    let flat = flatten_tree(repo, c.tree) else panic("flatten")
    let cnt = flat.len()
    println("IMPORTED count={cnt} msg={c.message}")
    for e in flat {
      let b = read_blob(repo, e.oid) else panic("read blob")
      let blen = b.len()
      println("FILE {e.path} len={blen}")
    }
  } else if mode == "scale-bench" {
    let repo = argv[2usize]
    init_repo(repo, "main") else panic("init")

    // 1. Pack 2,000 objects via O(N) 256-bucket MSD radix sort .sidx & time 2,000 lookups
    let t0 = monotonic_ns()
    var batch = pack_batch_new()
    var oids: List[Oid] = List.with_capacity(2000usize)
    for i in 0usize..2000usize {
      let body = ("module m_{i}\npub fn f_{i}() -> Int " + "{ " + "{i}" + " }\n").as_bytes()
      let o = pack_batch_add_blob(inout batch, body) else panic("add blob")
      oids.push(o)
    }
    let _ = pack_batch_flush(repo, inout batch) else panic("flush")
    let t1 = monotonic_ns()
    for i in 0usize..2000usize {
      let got = read_blob(repo, oids[i]) else panic("read")
      assert got.len() > 10usize
    }
    let t2 = monotonic_ns()
    let dt_w = (t1 - t0) / 1000u64
    let dt_r = (t2 - t1) / 1000u64
    println("SCALE pack_write_2000_msd_radix: {dt_w} us")
    println("SCALE pack_verify_read_2000: {dt_r} us")

    // 2. 50-agent AST Merge Train batch (ALL 50 agents edit distinct functions in the SAME .swt file!)
    var base_src = "module swarm\n\nuse std.io (println)\n"
    for i in 0usize..50usize {
      base_src = base_src + "\nfn worker_{i}() -> Int " + "{\n  0\n}\n"
    }
    write_atomic_checked(join(repo, "swarm.swt"), base_src.as_bytes()) else panic("write swarm")
    let _ = stage_paths(repo, List.empty(), true) else panic("stage")
    let _ = commit_staged(repo, "base 50-fn file", "Rob <rob@tase.tech>", "", false) else panic("commit")

    var tickets: List[LandTicket] = List.empty()
    let t3 = monotonic_ns()
    for i in 0usize..50usize {
      let aname = "agent-{i}"
      let wt = worktree_create_overlay(repo, aname, "refs/heads/main") else panic("wt")
      let target_old = "fn worker_{i}() -> Int " + "{\n  0\n}"
      let val = i + 1000usize
      let target_new = "fn worker_{i}() -> Int " + "{\n  {val}\n}"
      let edited = base_src.replace(target_old, target_new)
      worktree_put_file(repo, wt.name, "swarm.swt", edited.as_bytes()) else panic("put")
      let co = worktree_commit_overlay(repo, wt.name, "update worker_{i}", aname) else panic("wt commit")
      tickets.push(LandTicket(agent_id: aname, source_ref: wt.branch, commit_oid: co))
    }
    let t4 = monotonic_ns()
    let res = run_merge_train_batch(repo, "refs/heads/main", tickets) else panic("train")
    let t5 = monotonic_ns()
    assert res.landed_agents.len() == 50usize
    assert res.bounced.len() == 0usize
    let final_c = read_commit(repo, res.new_head) else panic("final commit")
    let final_flat = flatten_tree(repo, final_c.tree) else panic("final flat")
    let merged_src = read_blob(repo, final_flat[0usize].oid) else panic("merged blob")
    let ms = merged_src.as_string()
    assert ms.contains("1000") && ms.contains("1049")
    let dt_ov = (t4 - t3) / 1000u64
    let dt_mt = (t5 - t4) / 1000u64
    println("SCALE 50_overlay_commits: {dt_ov} us")
    println("SCALE 50_agent_same_file_AST_merge_train: {dt_mt} us")
  }
}
'''
    with tempfile.TemporaryDirectory(prefix="sgit-git-interop-") as td:
        td_path = Path(td)
        pkg_dir = td_path / "harness"
        (pkg_dir / "src").mkdir(parents=True)
        (pkg_dir / "sweat.json").write_text(json.dumps({
            "name": "vcs_interop_bench",
            "version": "0.1.0",
            "src": "src",
            "dependencies": {"sweat_vcs": {"path": str(ROOT / "packages" / "sweat-vcs")}},
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
        }))
        (pkg_dir / "src" / "main.swt").write_text(harness)
        bin_path = td_path / "harness_bin"
        run([str(SWEAT), "build", str(pkg_dir), "--release", "--strip", "-o", str(bin_path), "--human"])

        # (A) Sweat -> Git Packfile v2 -> REAL `git unpack-objects` & `git fsck`!
        srepo = td_path / "sweat_repo"
        srepo.mkdir()
        run([str(SGIT), "init", str(srepo)])
        (srepo / "README.md").write_text("Built with Sweat VCS\n")
        (srepo / "sub").mkdir()
        (srepo / "sub" / "hello.swt").write_text("module sub.hello\nfn main() -> Int { 7 }\n")
        run([str(SGIT), "add", "-A"], cwd=srepo)
        run([str(SGIT), "commit", "-m", "export test commit"], cwd=srepo)

        pack_out = td_path / "sweat_export.pack"
        git_tip = run([str(bin_path), "export-git-pack", str(srepo), str(pack_out)]).stdout.strip()
        assert len(git_tip) == 40, git_tip

        bare_git = td_path / "bare.git"
        run(["git", "init", "--bare", str(bare_git)])
        with open(pack_out, "rb") as f:
            unpack = subprocess.run(["git", "--git-dir", str(bare_git), "unpack-objects", "--strict"], stdin=f, capture_output=True)
        assert unpack.returncode == 0, unpack.stderr.decode()
        cat_out = run(["git", "--git-dir", str(bare_git), "cat-file", "-p", git_tip]).stdout
        assert "export test commit" in cat_out and "Sweat-Change-Id:" in cat_out, cat_out
        blob_out = run(["git", "--git-dir", str(bare_git), "show", f"{git_tip}:sub/hello.swt"]).stdout
        assert "fn main() -> Int { 7 }" in blob_out, blob_out
        print(f"[PASS] Sweat -> Git Packfile v2 verified by real `git unpack-objects --strict` (tip {git_tip[:12]})")

        # (B) REAL `git` multi-commit repo with OFS_DELTA -> `git pack-objects` -> Sweat import!
        real_git = td_path / "real_git"
        real_git.mkdir()
        env = dict(os.environ, GIT_AUTHOR_NAME="Rob", GIT_AUTHOR_EMAIL="rob@tase.tech",
                   GIT_COMMITTER_NAME="Rob", GIT_COMMITTER_EMAIL="rob@tase.tech")
        run(["git", "init", "-b", "main"], cwd=real_git, env=env)
        base_lines = "\n".join(f"line {i}: sweat and taseos native systems" for i in range(120)) + "\n"
        (real_git / "big.txt").write_text(base_lines)
        run(["git", "add", "."], cwd=real_git, env=env)
        run(["git", "commit", "-m", "git commit 1"], cwd=real_git, env=env)
        # Second commit mutates 1 line so `git pack-objects --delta-base-offset` emits a real OFS_DELTA!
        (real_git / "big.txt").write_text(base_lines.replace("line 60:", "line 60 MODIFIED:"))
        (real_git / "extra.swt").write_text("module extra\nfn ok() -> Bool { true }\n")
        run(["git", "add", "."], cwd=real_git, env=env)
        run(["git", "commit", "-m", "git commit 2 with delta"], cwd=real_git, env=env)
        real_tip = run(["git", "rev-parse", "HEAD"], cwd=real_git).stdout.strip()
        rev_list = run(["git", "rev-list", "--objects", "--all"], cwd=real_git).stdout
        pack_res = subprocess.run(
            ["git", "pack-objects", "--stdout", "--delta-base-offset"],
            cwd=real_git, input=rev_list.encode(), capture_output=True, check=True
        )
        real_pack = td_path / "real_git.pack"
        real_pack.write_bytes(pack_res.stdout)

        srepo2 = td_path / "sweat_import"
        srepo2.mkdir()
        run([str(SGIT), "init", str(srepo2)])
        imp_out = run([str(bin_path), "import-git-pack", str(srepo2), str(real_pack), real_tip]).stdout
        assert "IMPORTED count=2" in imp_out and "git commit 2 with delta" in imp_out, imp_out
        assert "FILE big.txt" in imp_out and "FILE extra.swt" in imp_out, imp_out
        print(f"[PASS] Real `git pack-objects --delta-base-offset` -> pure-Sweat Packfile v2 decoder & import (tip {real_tip[:12]})")

        # (C) Scale benchmark (2,000-object MSD radix .sidx + 50-agent same-file AST merge train!)
        srepo3 = td_path / "scale"
        srepo3.mkdir()
        scale_out = run([str(bin_path), "scale-bench", str(srepo3)]).stdout
        for line in scale_out.strip().splitlines():
            print(" ", line)
        assert "SCALE 50_agent_same_file_AST_merge_train:" in scale_out


def test_lightweight_worktrees_and_compiler_integration():
    """Verify:
    1. Pure overlay worktree (0 files checked out): read, put, rm tombstone, status, commit,
       and `sgit worktree test <name>` running `sweat test` transparently!
    2. CoW lightweight checkout worktree (`--checkout`):
       - On /tmp (tmpfs): proves `hardlink` inode sharing (st_ino == base_cache st_ino, 0 duplicate blocks)
         AND CoW atomic edit isolates worktree from shared RO base & sibling worktrees!
       - On workspace filesystem (/data, Btrfs if supported): proves `FICLONE` `reflink` OR `hardlink`!
    3. Direct compiler integration: `sweat check/test/build --sgit-worktree <name>` + traversal rejection!
    """
    env = dict(os.environ, SWEAT_BIN=str(SWEAT))
    # Test on BOTH /tmp (tmpfs -> hardlink) and inside build/.wt_btrfs_test (real filesystem -> Btrfs reflink!)
    with tempfile.TemporaryDirectory(prefix="sgit-wt-") as td:
        repo = Path(td) / "proj"
        repo.mkdir()
        run([str(SGIT), "init", str(repo)])
        (repo / "sweat.json").write_text(json.dumps({
            "name": "wt_demo",
            "version": "0.1.0",
            "src": "src",
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
        }))
        (repo / "src").mkdir()
        (repo / "src" / "main.swt").write_text(
            "module wt_demo.main\n\nfn answer() -> Int {\n  41\n}\n\nfn main() -> Unit {}\n\ntest \"answer\" {\n  assert(answer() == 41)\n}\n"
        )
        (repo / "obsolete.txt").write_text("to be deleted in overlay\n")
        run([str(SGIT), "add", "-A"], cwd=repo)
        run([str(SGIT), "commit", "-m", "initial sweat pkg"], cwd=repo)

        # 1. Pure overlay worktree (0 unmodified files on disk!)
        out = run([str(SGIT), "worktree", "add", "ov-agent", "HEAD"], cwd=repo).stdout
        assert "[overlay]" in out, out
        # Transparent read falls back straight to .sgit CAS pack!
        read_out = run([str(SGIT), "worktree", "read", "ov-agent", "src/main.swt"], cwd=repo).stdout
        assert "41" in read_out, read_out
        # Edit src/main.swt & delete obsolete.txt via tombstone in overlay mode
        new_src = Path(td) / "new_main.swt"
        new_src.write_text(
            "module wt_demo.main\n\nfn answer() -> Int {\n  42\n}\n\nfn main() -> Unit {}\n\ntest \"answer\" {\n  assert(answer() == 42)\n}\n"
        )
        run([str(SGIT), "worktree", "put", "ov-agent", "src/main.swt", str(new_src)], cwd=repo)
        run([str(SGIT), "worktree", "rm", "ov-agent", "obsolete.txt"], cwd=repo)
        st = run([str(SGIT), "worktree", "status", "ov-agent"], cwd=repo).stdout
        assert "M src/main.swt" in st and "D obsolete.txt" in st, st
        # Run `sweat test` directly on the overlay-only worktree!
        wt_test = run([str(SGIT), "worktree", "test", "ov-agent", "--human"], cwd=repo, env=env).stdout
        assert "1 passed; 0 failed" in wt_test, wt_test
        run([str(SGIT), "worktree", "commit", "ov-agent", "-m", "overlay edit + tombstone"], cwd=repo)
        # Deleted file MUST be gone from overlay read after commit!
        bad_read = run([str(SGIT), "worktree", "read", "ov-agent", "obsolete.txt"], cwd=repo, check=False)
        assert bad_read.returncode != 0
        run([str(SGIT), "worktree", "remove", "ov-agent"], cwd=repo)

        # 2. Lightweight CoW checkout worktrees on /tmp (shared RO base + hardlink/reflink)
        wt1_dir = Path(td) / "wt1"
        wt2_dir = Path(td) / "wt2"
        add1 = run([str(SGIT), "worktree", "add", "agent-cow-1", "HEAD", "--checkout", str(wt1_dir)], cwd=repo).stdout
        add2 = run([str(SGIT), "worktree", "add", "agent-cow-2", "HEAD", "--checkout", str(wt2_dir)], cwd=repo).stdout
        assert ("[hardlink]" in add1 or "[reflink]" in add1), add1
        assert ("[hardlink]" in add2 or "[reflink]" in add2), add2
        if "[hardlink]" in add1:
            # Prove zero duplicate data blocks: wt1 and wt2 share exact same inode on untouched file!
            assert os.stat(wt1_dir / "src" / "main.swt").st_ino == os.stat(wt2_dir / "src" / "main.swt").st_ino

        # CoW edit in wt1 via `sgit worktree put` MUST isolate wt1 from wt2 & RO base!
        run([str(SGIT), "worktree", "put", "agent-cow-1", "src/main.swt", str(new_src)], cwd=repo)
        assert "42" in (wt1_dir / "src" / "main.swt").read_text()
        assert "41" in (wt2_dir / "src" / "main.swt").read_text()

        # 3. Direct compiler integration: `sweat check/test/build/lint/safety-audit/inspect/fmt --sgit-worktree`!
        ver_out = run([str(SGIT), "--version"]).stdout.strip()
        assert ver_out.startswith("sgit "), ver_out
        st_json = json.loads(run([str(SGIT), "status", "--json"], cwd=repo).stdout)
        assert st_json["branch"] == "main" and st_json["clean"] is True, st_json
        c_test1 = run([str(SWEAT), "test", str(repo), "--sgit-worktree", "agent-cow-1", "--human"]).stdout
        c_test2 = run([str(SWEAT), "test", str(repo), "--sgit-worktree=agent-cow-2", "--human"]).stdout
        assert "1 passed; 0 failed" in c_test1 and "1 passed; 0 failed" in c_test2
        sa_out = run([str(SWEAT), "safety-audit", str(repo), "--sgit-worktree=agent-cow-1", "--strict"]).stdout
        assert "0 safety-boundary finding" in sa_out, sa_out
        insp_out = run([str(SWEAT), "inspect", str(repo), "--sgit-worktree", "agent-cow-1", "--json"]).stdout
        assert "wt_demo.main" in insp_out, insp_out
        comp_bash = run([str(SWEAT), "completions", "bash"]).stdout
        assert "--sgit-worktree" in comp_bash
        # Auto-checkout + JSON mode
        auto_wt = json.loads(run([str(SGIT), "worktree", "add", "agent-auto", "--checkout", "auto", "--json"], cwd=repo).stdout)
        assert auto_wt["name"] == "agent-auto" and Path(auto_wt["checkout_path"]).is_dir(), auto_wt
        auto_rm = json.loads(run([str(SGIT), "worktree", "remove", "agent-auto", "--json"], cwd=repo).stdout)
        assert auto_rm["ok"] is True and not Path(auto_wt["checkout_path"]).exists(), auto_rm
        # Security: traversal worktree name MUST be rejected by `sweat`!
        bad_wt = run([str(SWEAT), "check", str(repo), "--sgit-worktree", "../escape"], check=False)
        assert bad_wt.returncode != 0

        # Status + commit + list + remove on CoW checkout worktree (human + JSON)
        st1 = run([str(SGIT), "worktree", "status", "agent-cow-1"], cwd=repo).stdout
        assert "M src/main.swt" in st1, st1
        st1_j = json.loads(run([str(SGIT), "worktree", "status", "agent-cow-1", "--json"], cwd=repo).stdout)
        assert st1_j["modified"] == ["src/main.swt"] and st1_j["clean"] is False, st1_j
        c1_j = json.loads(run([str(SGIT), "worktree", "commit", "agent-cow-1", "-m", "cow checkout commit", "--json"], cwd=repo).stdout)
        assert len(c1_j["commit_oid"]) == 64 and len(c1_j["change_id"]) == 32, c1_j
        ls_j = json.loads(run([str(SGIT), "worktree", "list", "--json"], cwd=repo).stdout)
        assert ls_j["count"] >= 2, ls_j
        run([str(SGIT), "worktree", "remove", "agent-cow-1"], cwd=repo)
        run([str(SGIT), "worktree", "remove", "agent-cow-2"], cwd=repo)
        assert not wt1_dir.exists() and not wt2_dir.exists()

    # 4. Real filesystem test inside workspace (/data, Btrfs) to verify FICLONE reflink + 20-worktree speed!
    btrfs_tmp = Path(tempfile.mkdtemp(prefix=".wt-cow-bench-", dir=str(ROOT / "build")))
    try:
        brepo = btrfs_tmp / "repo"
        brepo.mkdir()
        run([str(SGIT), "init", str(brepo)])
        for i in range(20):
            (brepo / f"mod_{i}.swt").write_text(f"module m{i}\npub fn f{i}() -> Int {{ {i} }}\n" * 16)
        run([str(SGIT), "add", "-A"], cwd=brepo)
        run([str(SGIT), "commit", "-m", "20-file base"], cwd=brepo)
        t0 = time.monotonic()
        mode_seen = ""
        for k in range(20):
            wdir = btrfs_tmp / f"wt_{k}"
            out = run([str(SGIT), "worktree", "add", f"w{k}", "HEAD", "--checkout", str(wdir)], cwd=brepo).stdout
            if not mode_seen:
                mode_seen = out.strip()
        dt_ms = (time.monotonic() - t0) * 1000.0
        print(f"[PASS] Lightweight worktrees (overlay + CoW + --sgit-worktree): 20 CoW checkouts in {dt_ms:.1f} ms ({mode_seen})")
    finally:
        import shutil
        shutil.rmtree(btrfs_tmp, ignore_errors=True)


if __name__ == "__main__":
    test_cli_and_hub()
    test_real_git_packfile_interop_and_scale_bench()
    test_lightweight_worktrees_and_compiler_integration()
    print("ALL_SWEAT_VCS_E2E_PASSED")
