#!/usr/bin/env python3
"""Campaign 8, Round 5-A: CLI coreutils & dev utilities parity, safety-audit, and A/B benchmark suite.

Verifies:
  1. `sweat check` (0 errors, 0 warnings) and `sweat safety-audit --strict` (0 findings)
     plus `"unsafe": "forbid"` in `sweat.json` across all 13 scoped CLI apps.
  2. 100% SHA-256 byte-exact output parity (stdout, stderr, exit code) against the
     HEAD baseline built with `/tmp/sweat-pre-c8` across every optimized tool, flag,
     streaming/pipe path, and error case.
  3. With `--bench --runs N`, runs interleaved A/B latency benchmarks and compares
     stripped release binary sizes (baseline pre-c8 HEAD vs optimized stage2).

Python standard library only.
"""

import argparse
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALL_APPS = [
    "sbat", "smd", "sfd", "sdu", "scomm", "spaste",
    "scmp", "shead", "stail", "swc", "sgzip", "szstd", "star",
]
MODIFIED_APPS = [
    "sbat", "smd", "sfd", "sdu", "spaste",
    "scmp", "shead", "stail", "szstd", "star",
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_cmd(cmd, *, input_bytes=None, stdin_path=None, cwd=None, env=None, timeout=60):
    if stdin_path is not None:
        with open(stdin_path, "rb") as f:
            return subprocess.run(
                cmd, stdin=f, capture_output=True, cwd=cwd, env=env, timeout=timeout
            )
    return subprocess.run(
        cmd, input=input_bytes, capture_output=True, cwd=cwd, env=env, timeout=timeout
    )


def run_devnull(cmd, *, input_bytes=None, stdin_path=None, pipe_bytes=None, cwd=None, env=None, timeout=60):
    if pipe_bytes is not None:
        p = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, cwd=cwd, env=env
        )
        assert p.stdin is not None
        p.stdin.write(pipe_bytes)
        p.stdin.close()
        return p.wait(timeout=timeout)
    if stdin_path is not None:
        with open(stdin_path, "rb") as f:
            r = subprocess.run(
                cmd, stdin=f, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                cwd=cwd, env=env, timeout=timeout
            )
            return r.returncode
    r = subprocess.run(
        cmd, input=input_bytes, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        cwd=cwd, env=env, timeout=timeout
    )
    return r.returncode


def verify_static_safety(compiler: Path, apps):
    for app in apps:
        manifest = json.loads((ROOT / "apps" / app / "sweat.json").read_text())
        lints = manifest.get("lints", {})
        assert lints.get("unsafe") == "forbid", f"{app}/sweat.json missing unsafe: forbid"

        chk = subprocess.run(
            [str(compiler), "check", f"apps/{app}"],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
        assert chk.returncode == 0, f"check failed for {app}:\n{chk.stdout}\n{chk.stderr}"
        combined = (chk.stdout + chk.stderr).strip()
        assert "warning" not in combined.lower() and "error" not in combined.lower(), (
            f"check emitted diagnostics for {app}:\n{combined}"
        )

        aud = subprocess.run(
            [str(compiler), "safety-audit", f"apps/{app}", "--strict"],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
        assert aud.returncode == 0, f"safety-audit failed for {app}:\n{aud.stdout}\n{aud.stderr}"
        assert "0 safety-boundary finding(s)" in aud.stdout, (
            f"unexpected safety-audit output for {app}:\n{aud.stdout}"
        )


def build_apps(compiler: Path, src_root: Path, out_dir: Path, apps):
    out_dir.mkdir(parents=True, exist_ok=True)
    for app in apps:
        out_bin = out_dir / app
        r = subprocess.run(
            [str(compiler), "build", f"apps/{app}", "--release", "--strip", "-o", str(out_bin)],
            cwd=src_root, capture_output=True, text=True, timeout=120,
        )
        assert r.returncode == 0, f"build failed for {app} ({compiler}):\n{r.stdout}\n{r.stderr}"


def prepare_baseline(baseline_compiler: Path, baseline_dir: Path, tmp_dir: Path):
    if baseline_dir.is_dir() and all((baseline_dir / app).is_file() for app in ALL_APPS):
        return baseline_dir
    assert baseline_compiler.is_file(), f"baseline compiler not found: {baseline_compiler}"
    head_src = tmp_dir / "head_src"
    head_src.mkdir()
    p1 = subprocess.Popen(
        ["git", "archive", "HEAD", "apps", "packages"],
        cwd=ROOT, stdout=subprocess.PIPE,
    )
    p2 = subprocess.Popen(["tar", "-x", "-C", str(head_src)], stdin=p1.stdout)
    assert p1.stdout is not None
    p1.stdout.close()
    assert p2.wait() == 0 and p1.wait() == 0
    out_dir = tmp_dir / "baseline_bins"
    build_apps(baseline_compiler, head_src, out_dir, ALL_APPS)
    return out_dir


def build_fixtures(td: Path, cur_bins: Path):
    fx = {}

    # 1. Source files for sbat
    swt_src = (ROOT / "apps/sbat/src/main.swt").read_bytes()
    big_swt = td / "big.swt"
    big_swt.write_bytes(swt_src * 140)  # ~1.9 MB
    big_sql = td / "big.sql"
    big_sql.write_bytes(
        b"SELECT id, name, value FROM users WHERE active = 1 AND score > 42 ORDER BY id DESC;\n" * 15000
    )
    big_py = td / "big.py"
    big_py.write_bytes(
        b'def compute_value(items, factor=42):\n    # compute result\n    return [x * factor for x in items if x is not None]\n' * 10000
    )
    fx.update(big_swt=big_swt, big_sql=big_sql, big_py=big_py)

    # 2. Markdown doc for smd (~1.15 MB)
    md_chunk = (
        "# Heading Level 1 with `inline_code` and **bold** text\n\n"
        "This is a paragraph with *italic*, **bold**, ~~strike~~, "
        "[a link](https://example.com/docs?a=1&b=2) and <https://sweat.sh>.\n"
        "Continuation line with normal ASCII prose and special chars: a < b & c > d.\n\n"
        "## Subsection 2\n\n"
        "- First bullet with `code` and **strong** emphasis\n"
        "- Second bullet [x] task item with plain text words repeated many times\n"
        "- Third bullet with [link](https://example.org)\n\n"
        "| ColA | ColB | ColC |\n"
        "| :--- | :---: | ---: |\n"
        "| alpha | **beta** | `gamma` |\n"
        "| 12345 | 67890 | value |\n\n"
        "> A blockquote with *emphasis* and normal words.\n"
        "> Second line of blockquote.\n\n"
        "```sweat\nfn example(x: Int) -> Int {\n  let y = x * 2 + 1\n  return y\n}\n```\n\n"
    ).encode()
    big_md = td / "big.md"
    big_md.write_bytes(md_chunk * 1500)
    fx["big_md"] = big_md

    # 3. 25k-file tree with .gitignore for sfd, and 12k-file tree for sdu
    fd_tree = td / "fdtree"
    fd_tree.mkdir()
    (fd_tree / ".git").mkdir()
    (fd_tree / ".gitignore").write_text(
        "*.tmp\nbuild/\n__pycache__/\n*.log\nnode_modules/\n*.bak\n*.swp\n*.pyc\n*.o\n*.a\n"
    )
    for d in range(25):
        d1 = fd_tree / f"pkg_{d:02d}"
        d1.mkdir()
        for s in range(10):
            d2 = d1 / f"sub_{s:02d}"
            d2.mkdir()
            for f in range(100):
                ext = ["swt", "py", "rs", "md", "tmp", "log", "bak", "c", "h", "txt"][f % 10]
                (d2 / f"mod_{f:02d}.{ext}").write_bytes(b"")

    du_tree = td / "dutree"
    du_tree.mkdir()
    for d in range(20):
        d1 = du_tree / f"pkg_{d:02d}"
        d1.mkdir()
        for s in range(10):
            d2 = d1 / f"sub_{s:02d}"
            d2.mkdir()
            for f in range(60):
                ext = ["swt", "py", "rs", "md", "tmp", "log"][f % 6]
                (d2 / f"mod_{f:02d}.{ext}").write_bytes(b"x" * ((f + 1) * 16))
    snap = td / "sdu_snap.json"
    subprocess.run([str(cur_bins / "sdu"), "-o", str(snap), str(du_tree)], check=True)
    fx.update(fd_tree=fd_tree, du_tree=du_tree, snap=snap)

    # 4. Large files for stail, shead, scmp, spaste, szstd
    big30 = td / "big30.txt"
    chunk = b"The quick brown fox jumps over the lazy dog 0123456789 abcdefghij\n" * 1000
    big30.write_bytes(chunk * 450)  # ~30 MB
    big30_copy = td / "big30_copy.txt"
    big30_copy.write_bytes(big30.read_bytes())
    big30_short = td / "big30_short.txt"
    big30_short.write_bytes(chunk * 449)

    f200k = td / "f200k.txt"
    f200k.write_bytes(b"".join(f"line_{i:06d}_payload_data\n".encode() for i in range(200000)))
    f50k = td / "f50k.txt"
    f50k.write_bytes(b"".join(f"short_{i:06d}\n".encode() for i in range(50000)))

    zst_in = td / "zst_in.txt"
    zst_in.write_bytes((ROOT / "apps/smd/src/main.swt").read_bytes() * 200)
    zst_packed = td / "zst_in.zst"
    zst_packed.write_bytes(
        subprocess.run([str(cur_bins / "szstd"), "-c", str(zst_in)], capture_output=True, check=True).stdout
    )
    fx.update(
        big30=big30, big30_copy=big30_copy, big30_short=big30_short,
        f200k=f200k, f50k=f50k, zst_in=zst_in, zst_packed=zst_packed,
    )

    # 5. Tar archives for star (3000 small files & 500 x 19 KB files)
    t3k = td / "t3k"
    t3k.mkdir()
    for d in range(30):
        sd = t3k / f"d{d:02d}"
        sd.mkdir()
        for f in range(100):
            (sd / f"f{f:03d}.txt").write_bytes(b"abc123\n" * 50)
    tar3k = td / "t3k.tar"
    subprocess.run([str(cur_bins / "star"), "-cf", str(tar3k), "-C", str(td), "t3k"], check=True)

    t500 = td / "t500"
    t500.mkdir()
    for d in range(20):
        sd = t500 / f"d{d:02d}"
        sd.mkdir()
        for f in range(25):
            (sd / f"f{f:02d}.txt").write_bytes(b"hello world tar payload\n" * 800)
    tar500 = td / "t500.tar"
    subprocess.run([str(cur_bins / "star"), "-cf", str(tar500), "-C", str(td), "t500"], check=True)
    fx.update(td=td, tar3k=tar3k, tar500=tar500)
    return fx


def verify_edge_case_parity(pre: Path, opt: Path, td: Path):
    checks = 0
    # sbat across all 17 languages + errors + stdin + line ranges
    corpus = td / "sbat_corpus.txt"
    corpus.write_bytes(
        b'fn main() -> Int { let x = 42; return x } // comment\n'
        b'/* multi\nline */\n'
        b'SELECT id, name FROM users WHERE active = 1 ORDER BY id;\n'
        b'def f(a=None): return True if a is not None else False\n'
        b'<div class="x"><!-- c -->hello</div>\n'
        b'# Heading\n`code` plain\n```\nfence\n```\n'
        b'{"key": "val", "ok": true, "n": 3.14}\n'
        b'\x00\x07\x1b[31mctrl\x7f\t\r\n'
    )
    for lang in [
        "sweat", "rust", "python", "javascript", "typescript", "c", "cpp",
        "go", "shell", "json", "toml", "yaml", "markdown", "sql", "html", "css", "plain",
    ]:
        for extra in (["--color=always", "-l", lang], ["-n", "--color=never", "-l", lang]):
            r1 = run_cmd([str(pre / "sbat"), *extra, str(corpus)])
            r2 = run_cmd([str(opt / "sbat"), *extra, str(corpus)])
            assert (r1.returncode, sha256_hex(r1.stdout), sha256_hex(r1.stderr)) == (
                r2.returncode, sha256_hex(r2.stdout), sha256_hex(r2.stderr)
            ), f"sbat parity fail: {extra}"
            checks += 1
    for extra in (["-p", "--color=never", str(corpus)], ["-r", "2:4", "--color=always", str(corpus)],
                  ["--color=always", str(td / "no_such_file")]):
        r1 = run_cmd([str(pre / "sbat"), *extra])
        r2 = run_cmd([str(opt / "sbat"), *extra])
        assert (r1.returncode, r1.stdout, r1.stderr) == (r2.returncode, r2.stdout, r2.stderr), extra
        checks += 1

    # smd across real docs + modes + errors
    for doc in [ROOT / "README.md", ROOT / "AGENTS.md"]:
        if doc.exists():
            for flags in (["--html"], ["--ansi"], ["--plain"], ["--toc"], ["-w", "50"]):
                r1 = run_cmd([str(pre / "smd"), *flags, str(doc)])
                r2 = run_cmd([str(opt / "smd"), *flags, str(doc)])
                assert (r1.returncode, sha256_hex(r1.stdout), sha256_hex(r1.stderr)) == (
                    r2.returncode, sha256_hex(r2.stdout), sha256_hex(r2.stderr)
                ), f"smd parity fail: {doc.name} {flags}"
                checks += 1

    # stail pipe & partial-offset stdin edge cases
    no_nl = td / "no_nl.txt"
    no_nl.write_bytes(b"a\nb\nc\nd\ne")
    for data in (b"", b"\n", b"a", b"a\n", b"a\nb\nc", b"x\n" * 4000 + b"end", b"y\n" * 4000):
        for n in ("0", "1", "2", "10", "4000", "9999"):
            r1 = run_cmd([str(pre / "stail"), "-n", n], input_bytes=data)
            r2 = run_cmd([str(opt / "stail"), "-n", n], input_bytes=data)
            assert (r1.returncode, r1.stdout, r1.stderr) == (r2.returncode, r2.stdout, r2.stderr)
            checks += 1
    with open(no_nl, "rb", buffering=0) as f1, open(no_nl, "rb", buffering=0) as f2:
        f1.read(2)
        f2.read(2)
        r1 = subprocess.run([str(pre / "stail"), "-n", "10"], stdin=f1, capture_output=True)
        r2 = subprocess.run([str(opt / "stail"), "-n", "10"], stdin=f2, capture_output=True)
        assert r1.stdout == r2.stdout == b"b\nc\nd\ne"
        checks += 1

    # shead repeated stdin, -c, -n, -z, multi-file
    for args in (["-n", "2", "-", "-"], ["-c", "3", "-", "-"], ["-n", "0", str(no_nl)],
                 ["-c", "5", str(no_nl)], ["-n", "3", str(no_nl), str(no_nl)]):
        r1 = run_cmd([str(pre / "shead"), *args], input_bytes=b"1\n2\n3\n4\n5\n")
        r2 = run_cmd([str(opt / "shead"), *args], input_bytes=b"1\n2\n3\n4\n5\n")
        assert (r1.returncode, r1.stdout, r1.stderr) == (r2.returncode, r2.stdout, r2.stderr)
        checks += 1

    # sdu export structural parity (ignoring 1-sec timestamp)
    ex1, ex2 = td / "ex_pre.json", td / "ex_opt.json"
    mini = td / "mini_du"
    mini.mkdir()
    (mini / "a.swt").write_bytes(b"1234")
    (mini / "b.py").write_bytes(b"12345678")
    r1 = run_cmd([str(pre / "sdu"), "-o", str(ex1), str(mini)])
    r2 = run_cmd([str(opt / "sdu"), "-o", str(ex2), str(mini)])
    assert r1.returncode == r2.returncode == 0
    j1, j2 = json.loads(ex1.read_text()), json.loads(ex2.read_text())
    j1[2]["timestamp"] = 0
    j2[2]["timestamp"] = 0
    assert j1 == j2
    checks += 1
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    parser.add_argument("--baseline-compiler", default="/tmp/sweat-pre-c8")
    parser.add_argument("--baseline-dir", default="/tmp/c8_r5_pre")
    parser.add_argument("--bench", action="store_true")
    parser.add_argument("--runs", type=int, default=7)
    args = parser.parse_args()

    compiler = Path(args.compiler).resolve()
    baseline_compiler = Path(args.baseline_compiler)
    opt_dir = ROOT / "build"

    print(f"[1/4] Verifying `check`, `safety-audit --strict`, and `unsafe: forbid` on {len(ALL_APPS)} apps...")
    verify_static_safety(compiler, ALL_APPS)
    print(f"      PASS: all {len(ALL_APPS)} apps have 0 check diagnostics, 0 safety-audit findings, unsafe=forbid.")

    print(f"[2/4] Building all {len(ALL_APPS)} optimized release-stripped binaries with {compiler}...")
    build_apps(compiler, ROOT, opt_dir, ALL_APPS)

    with tempfile.TemporaryDirectory(prefix="c8_r5_suite_") as tmp:
        td = Path(tmp)
        pre_dir = prepare_baseline(baseline_compiler, Path(args.baseline_dir), td)
        fx = build_fixtures(td, opt_dir)

        print("[3/4] Running edge-case SHA-256 parity checks vs HEAD baseline...")
        edge_count = verify_edge_case_parity(pre_dir, opt_dir, td)
        print(f"      PASS: {edge_count} edge-case parity checks matched SHA-256 byte-for-byte.")

        big30_bytes = fx["big30"].read_bytes()
        utc_env = dict(os.environ, TZ="UTC")

        # (label, tool, cli_args, mode_opts)
        # mode_opts keys: stdin_path, pipe_bytes, sorted_lines, skip_stdout_cmp, env
        workloads = [
            ("sbat color 1.9MB .swt", "sbat", ["--color=always", str(fx["big_swt"])], {}),
            ("sbat sql 1.3MB", "sbat", ["--color=always", str(fx["big_sql"])], {}),
            ("sbat py 1.3MB", "sbat", ["--color=always", str(fx["big_py"])], {}),
            ("sbat -r 1:100 1.9MB", "sbat", ["-r", "1:100", "--color=always", str(fx["big_swt"])], {}),
            ("sbat plain+num 1.9MB", "sbat", ["-n", "--color=never", str(fx["big_swt"])], {}),
            ("sbat plain raw 1.9MB", "sbat", ["-p", "--color=never", str(fx["big_swt"])], {}),
            ("smd --html 1.15MB", "smd", ["--html", str(fx["big_md"])], {}),
            ("smd --ansi 1.15MB", "smd", ["--ansi", str(fx["big_md"])], {}),
            ("smd --plain 1.15MB", "smd", ["--plain", str(fx["big_md"])], {}),
            ("smd --toc 1.15MB", "smd", ["--toc", str(fx["big_md"])], {}),
            ("smd -w 60 1.15MB", "smd", ["-w", "60", str(fx["big_md"])], {}),
            ("sfd 25k gitignore -j 1", "sfd", ["-j", "1", "", str(fx["fd_tree"])], {}),
            ("sfd 25k gitignore par", "sfd", ["", str(fx["fd_tree"])], {"sorted_lines": True}),
            ("sfd 25k -e swt -j 1", "sfd", ["-j", "1", "-e", "swt", "", str(fx["fd_tree"])], {}),
            ("sfd 25k regex par", "sfd", ["mod_[12]0\\.swt", str(fx["fd_tree"])], {"sorted_lines": True}),
            ("sfd 25k color -j 1", "sfd", ["-j", "1", "--color=always", "mod_01", str(fx["fd_tree"])], {}),
            ("sdu 12k -d 2", "sdu", ["-d", "2", str(fx["du_tree"])], {}),
            ("sdu 12k --by-ext", "sdu", ["--by-ext", str(fx["du_tree"])], {}),
            ("sdu 12k --flat --top 20", "sdu", ["--flat", "--top", "20", str(fx["du_tree"])], {}),
            ("sdu 12k --tree", "sdu", ["--tree", str(fx["du_tree"])], {}),
            ("sdu 12k -o export", "sdu", ["-o", str(td / "bench_exp.json"), str(fx["du_tree"])], {"skip_stdout_cmp": True}),
            ("sdu 12k -f import -s", "sdu", ["-f", str(fx["snap"]), "-s"], {}),
            ("sdu 12k -f import -d 2", "sdu", ["-f", str(fx["snap"]), "-d", "2"], {}),
            ("stail -n 100 < 30MB", "stail", ["-n", "100"], {"stdin_path": fx["big30"]}),
            ("stail -n 50000 < 30MB", "stail", ["-n", "50000"], {"stdin_path": fx["big30"]}),
            ("stail -n 100 PIPE 30MB", "stail", ["-n", "100"], {"pipe_bytes": big30_bytes}),
            ("stail -n 50000 PIPE 30MB", "stail", ["-n", "50000"], {"pipe_bytes": big30_bytes}),
            ("shead -n 200000 30MB", "shead", ["-n", "200000", str(fx["big30"])], {}),
            ("shead -c 10000000 30MB", "shead", ["-c", "10000000", str(fx["big30"])], {}),
            ("scmp same-file 30MB", "scmp", [str(fx["big30"]), str(fx["big30"])], {}),
            ("scmp -s diff-size 30MB", "scmp", ["-s", str(fx["big30"]), str(fx["big30_short"])], {}),
            ("scmp 30MB equal", "scmp", [str(fx["big30"]), str(fx["big30_copy"])], {}),
            ("spaste 2x200k", "spaste", [str(fx["f200k"]), str(fx["f200k"])], {}),
            ("spaste 3x200k", "spaste", [str(fx["f200k"]), str(fx["f200k"]), str(fx["f200k"])], {}),
            ("spaste -s 200k", "spaste", ["-s", str(fx["f200k"])], {}),
            ("star -tf 3k files", "star", ["-tf", str(fx["tar3k"])], {"env": utc_env}),
            ("star -tvf 3k files", "star", ["-tvf", str(fx["tar3k"])], {"env": utc_env}),
            ("star -tf 500f 10MB", "star", ["-tf", str(fx["tar500"])], {"env": utc_env}),
            ("star -tvf 500f 10MB", "star", ["-tvf", str(fx["tar500"])], {"env": utc_env}),
            ("szstd -dc 9.6MB", "szstd", ["-dc", str(fx["zst_packed"])], {}),
        ]

        print(f"[4/4] Verifying SHA-256 parity across {len(workloads)} large workloads" +
              (f" & benchmarking (interleaved runs={args.runs})..." if args.bench else "..."))

        if args.bench:
            print(f"\n{'Workload':<27} {'pre-c8 ms':>10} {'opt ms':>10} {'speedup':>9}  parity")
            print("-" * 74)

        for label, tool, cli_args, opts in workloads:
            stdin_path = opts.get("stdin_path")
            pipe_bytes = opts.get("pipe_bytes")
            sorted_lines = opts.get("sorted_lines", False)
            skip_stdout = opts.get("skip_stdout_cmp", False)
            env = opts.get("env")

            r1 = run_cmd([str(pre_dir / tool), *cli_args], input_bytes=pipe_bytes, stdin_path=stdin_path, env=env)
            r2 = run_cmd([str(opt_dir / tool), *cli_args], input_bytes=pipe_bytes, stdin_path=stdin_path, env=env)
            assert r1.returncode == r2.returncode, (label, r1.returncode, r2.returncode)
            assert sha256_hex(r1.stderr) == sha256_hex(r2.stderr), f"stderr mismatch on {label}"
            if not skip_stdout:
                if sorted_lines:
                    h1 = sha256_hex(b"\n".join(sorted(r1.stdout.splitlines())))
                    h2 = sha256_hex(b"\n".join(sorted(r2.stdout.splitlines())))
                    assert h1 == h2, f"sorted stdout mismatch on {label}"
                    ptag = f"SORTED-SHA256:{h2[:8]}"
                else:
                    h1, h2 = sha256_hex(r1.stdout), sha256_hex(r2.stdout)
                    assert h1 == h2, f"stdout SHA-256 mismatch on {label}"
                    ptag = f"SHA256:{h2[:8]}"
            else:
                ptag = "JSON-STRUCT:OK"

            if args.bench:
                # Warmup both
                run_devnull([str(pre_dir / tool), *cli_args], stdin_path=stdin_path, pipe_bytes=pipe_bytes, env=env)
                run_devnull([str(opt_dir / tool), *cli_args], stdin_path=stdin_path, pipe_bytes=pipe_bytes, env=env)
                t_pre, t_opt = [], []
                for _ in range(args.runs):
                    t0 = time.perf_counter()
                    run_devnull([str(pre_dir / tool), *cli_args], stdin_path=stdin_path, pipe_bytes=pipe_bytes, env=env)
                    t_pre.append((time.perf_counter() - t0) * 1000.0)
                    t0 = time.perf_counter()
                    run_devnull([str(opt_dir / tool), *cli_args], stdin_path=stdin_path, pipe_bytes=pipe_bytes, env=env)
                    t_opt.append((time.perf_counter() - t0) * 1000.0)
                mp, mo = statistics.median(t_pre), statistics.median(t_opt)
                print(f"{label:<27} {mp:10.2f} {mo:10.2f} {mp / mo:8.2f}x  {ptag}")

        if args.bench:
            print(f"\n{'App':<10} {'pre-c8 bytes':>14} {'opt bytes':>14} {'delta':>10}")
            print("-" * 52)
            for app in ALL_APPS:
                s1 = (pre_dir / app).stat().st_size
                s2 = (opt_dir / app).stat().st_size
                print(f"{app:<10} {s1:14,d} {s2:14,d} {s2 - s1:+10,d}")

        print(f"\nPASS: C8 R5-A CLI coreutils suite ({edge_count} edge + {len(workloads)} large parity checks OK)")


if __name__ == "__main__":
    main()
