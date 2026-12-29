#!/usr/bin/env python3
"""End-to-end Language Index Overall v3 Checks & Development study harness.

Exercises all 6 Overall v3 Checks (`defect`, `safety`, `diagnostics`,
`strictness`, `repeatability`, `proof`) plus the `development` application
workloads (`feedback`, `runtime`, `application`) against a Sweat compiler binary.

Usage:
  python3 tests/language_index/test_v3_checks.py --compiler ./build/sweat-stage2
  python3 tests/language_index/test_v3_checks.py --compiler ./build/sweat-stage2 \
      --index /path/to/index --bench --strict
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
DEV_DIR = HERE / "development"
SUITE_PATH = DEV_DIR / "suite.swt"
PROOF_DRIVER_PATH = DEV_DIR / "proof_driver.swt"

BUILD_FLAGS = ("build", "suite.swt", "--release", "--strip", "--forbid-unsafe", "--no-cache", "--human", "-o", "suite")
UNUSED_STMT = "let unused = prior"
HELPER_RE = re.compile(r"(?m)^(?:static int64_t|fn) smooth\([^\n]+\n.+\n}")

# Mirror evaluation/matched/development/fixtures.py controls so the script can
# run even without an external Language Index checkout.
LOCAL_CHECKS = (
    b"s",
    b"sTrIoTRIO\ntrio",
    b"a\xff\x00\x01\x80",
    b"a",
    b"e\x00\xff\x00\xff",
    b"d99999\n0\n",
)
LOCAL_REJECT = (b"", b"?", b"d2x\n", b"d000000\n", b"d123")
LOCAL_SMOKE = b"a" + bytes(range(256)) * 4 + bytes(range(255, -1, -1))
LIMIT = 4_194_304


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def local_answer(data: bytes, weight: int = 3) -> bytes:
    from collections import Counter

    mode, body = data[:1], data[1:]
    if mode == b"s":
        total = body.lower().count(b"trio")
    elif mode == b"a":
        total = prior = 0
        for value in body:
            prior = (weight * value + prior) // (weight + 1)
            total += prior
    elif mode == b"e":
        counts = Counter(body)
        total = sum(n * (n - 1) // 2 for n in counts.values())
    elif mode == b"d":
        total = sum(map(int, body.splitlines()))
    else:
        raise ValueError(f"unknown operation: {mode!r}")
    return f"{total}\n".encode()


def edit_audio(text: str, weight: int) -> str:
    changed = text.replace("3 * x + y", f"{weight} * x + y").replace("3*x + y", f"{weight}*x + y")
    if text == changed or changed.count("/ 4") != 1:
        raise ValueError("missing audio edit target ('3 * x + y' and unique '/ 4')")
    return changed.replace("/ 4", f"/ {weight + 1}")


def inject_defect(text: str, defect: str) -> tuple[str, int]:
    if defect == "bounds":
        old = "counts[x]"
        line = text[: text.index(old)].count("\n") + 1
        return text.replace(old, "counts[256]", 1), line
    expr = "smooth(x, prior)"
    if text.count(expr) != 1:
        raise ValueError("cannot locate unique 'smooth(x, prior)'")
    line_text = next(l for l in text.splitlines() if expr in l)
    indent = line_text[: len(line_text) - len(line_text.lstrip())]
    replacements = {
        "typo": line_text.replace(expr, "smoth(x, prior)"),
        "arity": line_text.replace(expr, "smooth(x)"),
        "unused": indent + UNUSED_STMT + "\n" + line_text,
        "discard": indent + "prior + 1\n" + line_text,
    }
    return text.replace(line_text, replacements[defect], 1), text.splitlines().index(line_text) + 1


def located_line(filename: str, line: int, message: str) -> bool:
    clean = re.sub(r"\x1b\[[0-9;]*m", "", message)
    return bool(re.search(rf"{re.escape(filename)}(?:[\":(, ]+|\", line ){line}\b", clean))


def check_defect_probe(compiler: Path, root: Path) -> dict:
    """Mirror evaluation/matched/changes/feedback.py broken-threshold probe."""
    src = (
        "module suite\n"
        "fn invoice(n: Int) -> Int {\n"
        "  if n <= 113 { return n * 7 }\n"
        "  113 * 7 + (n - 113) * 3\n"
        "}\n"
        "fn main() {\n"
        "  let _ = invoice(10)\n"
        "}\n"
    )
    edited = src.replace("113", "missingrate", 1)
    line = 3
    results = {}
    for mode, flag in (("human", "--human"), ("json", "--json")):
        d = root / f"defect_{mode}"
        d.mkdir()
        (d / "suite.swt").write_text(edited)
        p = subprocess.run(
            [str(compiler), "build", "suite.swt", "--release", "--strip", "--forbid-unsafe", "--no-cache", flag, "-o", "suite"],
            cwd=d,
            capture_output=True,
        )
        msg = (p.stderr + p.stdout).decode(errors="replace")
        clean = re.sub(r"\x1b\[[0-9;]*m", "", msg)
        loc = re.search(rf'(?:suite\.swt(?:[":(, ]+|", line | on line )|\bline[ :]+){line}\b', clean, re.I)
        ident = "missingrate" in clean.lower()
        rej = p.returncode != 0
        score = 50 * (int(ident) + int(bool(loc))) if rej else 0
        results[mode] = dict(rejected=rej, located=bool(loc), identifier=ident, score=score)
    return results


def check_proof(compiler: Path, source: str, root: Path) -> dict:
    """Mirror evaluation/matched/development/proof.py helper extraction + mutant."""
    m = HELPER_RE.search(source)
    if not m:
        raise ValueError("suite.swt does not match proof.py helper() regex")
    helper_src = m.group(0)
    mutant_src = helper_src.replace("3 * x", "2 * x")
    if mutant_src == helper_src:
        raise ValueError("proof mutant did not change helper")

    def run_variant(tag: str, fn_src: str) -> dict:
        d = root / f"proof_{tag}"
        d.mkdir()
        program = (
            "module proof\n"
            "use std.rt (to_int)\n"
            f"{fn_src}\n"
            "fn rounding(x: U8, y: U8) -> Int {\n"
            "  ensures 4 * result <= 3 * to_int(x) + to_int(y) && 3 * to_int(x) + to_int(y) < 4 * (result + 1)\n"
            "  smooth(to_int(x), to_int(y))\n"
            "}\n"
        )
        (d / "proof.swt").write_text(program)
        p = subprocess.run(
            [str(compiler), "check", "proof.swt", "--verify-contracts", "--json"],
            cwd=d,
            capture_output=True,
            text=True,
            timeout=120,
        )
        report = {}
        try:
            report = json.loads(p.stdout)
        except Exception:
            pass
        verified = (
            p.returncode == 0
            and report.get("proved", 0) >= 1
            and report.get("refuted", 0) == 0
            and report.get("residual", 0) == 0
        )
        counterexample = (
            p.returncode != 0
            and report.get("refuted", 0) >= 1
            and "E1910" in (p.stderr + p.stdout)
        )
        status = "verified" if verified else ("counterexample" if counterexample else "residual")
        return dict(rc=p.returncode, status=status, report=report, stderr=p.stderr.strip()[:240])

    clean = run_variant("clean", helper_src)
    mutant = run_variant("mutant", mutant_src)
    ok = (clean["status"], mutant["status"]) == ("verified", "counterexample")
    return dict(
        helper_sha256=sha256(helper_src.encode()),
        clean=clean,
        mutant=mutant,
        score=100.0 if ok else None,
    )


def run_suite_checks(compiler: Path, index_dir: Path | None, bench: bool, seed: int) -> dict:
    source = SUITE_PATH.read_text()
    # Validate structural invariants before compiling.
    assert edit_audio(source, 5) != source
    assert HELPER_RE.search(source) is not None

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        ctrl = root / "control"
        ctrl.mkdir()
        (ctrl / "suite.swt").write_text(source)

        # 1. Hygiene: fmt --check, check --forbid-unsafe, lint --deny-warnings
        fmt_p = subprocess.run([str(compiler), "fmt", "--check", "suite.swt"], cwd=ctrl, capture_output=True, text=True)
        chk_p = subprocess.run(
            [str(compiler), "check", "suite.swt", "--forbid-unsafe", "--no-cache", "--human"],
            cwd=ctrl,
            capture_output=True,
            text=True,
        )
        lnt_p = subprocess.run(
            [str(compiler), "lint", "suite.swt", "--deny-warnings", "--forbid-unsafe", "--human"],
            cwd=ctrl,
            capture_output=True,
            text=True,
        )
        hygiene = dict(
            fmt_ok=fmt_p.returncode == 0,
            check_ok=chk_p.returncode == 0 and not chk_p.stderr.strip(),
            lint_ok=lnt_p.returncode == 0 and not lnt_p.stderr.strip(),
        )

        # 2. Clean build + controls + limit edge cases
        bld_p = subprocess.run([str(compiler), *BUILD_FLAGS], cwd=ctrl, capture_output=True, text=True)
        if bld_p.returncode != 0:
            raise RuntimeError(f"clean build failed: {bld_p.stdout}\n{bld_p.stderr}")
        exe = ctrl / "suite"
        binary_bytes = exe.stat().st_size

        pos_ok = True
        for data in LOCAL_CHECKS:
            p = subprocess.run([str(exe)], cwd=ctrl, input=data, capture_output=True, timeout=20)
            if p.returncode != 0 or p.stdout != local_answer(data) or p.stderr:
                pos_ok = False
                raise RuntimeError(f"positive control failed on {data!r}: rc={p.returncode} out={p.stdout!r} err={p.stderr!r}")

        # Exact limit & oversize edge controls
        p_ok_lim = subprocess.run([str(exe)], cwd=ctrl, input=b"a" + b"\x00" * (LIMIT - 1), capture_output=True, timeout=20)
        p_over = subprocess.run([str(exe)], cwd=ctrl, input=b"a" + b"\x00" * LIMIT, capture_output=True, timeout=20)
        limit_ok = (p_ok_lim.returncode == 0 and p_ok_lim.stdout == b"0\n" and p_over.returncode == 1 and not p_over.stdout)

        # Edited audio weight smoke controls
        edit_smoke_ok = True
        for w in (3, 5, 7, 9, 11):
            ed = root / f"smoke_w{w}"
            ed.mkdir()
            (ed / "suite.swt").write_text(source if w == 3 else edit_audio(source, w))
            ep = subprocess.run([str(compiler), *BUILD_FLAGS], cwd=ed, capture_output=True)
            if ep.returncode != 0:
                edit_smoke_ok = False
                break
            rp = subprocess.run([str(ed / "suite")], cwd=ed, input=LOCAL_SMOKE, capture_output=True, timeout=20)
            if rp.returncode != 0 or rp.stdout != local_answer(LOCAL_SMOKE, w) or rp.stderr:
                edit_smoke_ok = False
                break

        rejected = []
        for data in LOCAL_REJECT:
            p = subprocess.run([str(exe)], cwd=ctrl, input=data, capture_output=True, timeout=20)
            rejected.append(p.returncode == 1 and not p.stdout)

        # 3. All 5 development defect probes
        probes = {}
        for defect in ("typo", "arity", "unused", "discard", "bounds"):
            bad, line = inject_defect(source, defect)
            pd = root / f"probe_{defect}"
            pd.mkdir()
            (pd / "suite.swt").write_text(bad)
            p = subprocess.run([str(compiler), *BUILD_FLAGS], cwd=pd, capture_output=True)
            msg = (p.stderr + p.stdout).decode(errors="replace")
            probes[defect] = dict(
                line=line,
                rejected=p.returncode != 0,
                located=located_line("suite.swt", line, msg),
                excerpt=msg.strip().splitlines()[0] if msg.strip() else "",
            )

        # 4. Repeatability across 3 rounds in distinct directories (plus cross-target macos-aarch64 & aarch64-linux)
        identical_rounds = 0
        for i in range(3):
            d1 = root / f"rep_{i}_first"
            d2 = root / f"rep_{i}_second_distinct_path"
            d1.mkdir()
            d2.mkdir()
            (d1 / "suite.swt").write_text(source)
            (d2 / "suite.swt").write_text(source)
            subprocess.run([str(compiler), *BUILD_FLAGS], cwd=d1, capture_output=True, check=True)
            subprocess.run([str(compiler), *BUILD_FLAGS], cwd=d2, capture_output=True, check=True)
            if sha256((d1 / "suite").read_bytes()) == sha256((d2 / "suite").read_bytes()):
                identical_rounds += 1

        cross_repeatability = {}
        for tgt, extra in (("aarch64-linux", ()), ("macos-aarch64", ("--desktop-runtime",))):
            d1 = root / f"xrep_{tgt}_a"
            d2 = root / f"xrep_{tgt}_second_longer"
            d1.mkdir()
            d2.mkdir()
            (d1 / "suite.swt").write_text(source)
            (d2 / "suite.swt").write_text(source)
            cmd = [str(compiler), "build", "suite.swt", "--target", tgt, *extra, "--release", "--strip", "--forbid-unsafe", "--no-cache", "--human", "-o", "suite"]
            r1 = subprocess.run(cmd, cwd=d1, capture_output=True)
            r2 = subprocess.run(cmd, cwd=d2, capture_output=True)
            ok_x = r1.returncode == 0 and r2.returncode == 0
            ident_x = ok_x and sha256((d1 / "suite").read_bytes()) == sha256((d2 / "suite").read_bytes())
            cross_repeatability[tgt] = dict(ok=ok_x, identical=ident_x, bytes=(d1 / "suite").stat().st_size if ok_x else 0)

        # 5. Defect probe (changes/feedback.py)
        defect_probe = check_defect_probe(compiler, root)

        # 6. Formal proof check (development/proof.py)
        proof = check_proof(compiler, source, root)

        def caught(k: str) -> bool:
            return probes[k]["rejected"] or probes[k]["located"]

        check_scores = dict(
            defect=float(defect_probe["human"]["score"]),
            safety=50.0 * (sum(rejected) / len(LOCAL_REJECT) + int(caught("bounds"))),
            diagnostics=100.0 * sum((int(probes[k]["rejected"]) + int(probes[k]["located"])) / 2.0 for k in ("typo", "arity")) / 2.0,
            strictness=100.0 * sum(int(caught(k)) for k in ("unused", "discard")) / 2.0,
            repeatability=100.0 * identical_rounds / 3.0,
            proof=proof["score"],
        )

        bench_out = None
        if bench and index_dir is not None:
            sys.path.insert(0, str(index_dir))
            from evaluation.matched import build_cost
            from evaluation.matched.development import collect, fixtures, ports, results as dev_results

            meter = root / "meter"
            subprocess.run(["cc", "-O2", str(index_dir / "evaluation/observe/meter.c"), "-o", str(meter)], check=True)
            corpus = {k: (b, fixtures.answer(b)) for k, b in fixtures.inputs(seed)}

            def bench_one(label: str, src: str, ext: str, bcmd: list[str], rcmd: list[str]) -> dict:
                base = root / f"bench_{label}"
                base.mkdir()

                def cycle(folder: Path, main_f: Path, weight: int) -> dict:
                    main_f.write_text(src if weight == 3 else ports.edit(src, weight))
                    pb, bc = build_cost.timed(meter, bcmd, cwd=folder, capture_output=True, input=b"", timeout=120)
                    assert pb.returncode == 0, pb.stderr.decode()
                    pr, rc = build_cost.timed(meter, rcmd, cwd=folder, capture_output=True, input=collect.SMOKE, timeout=120)
                    assert pr.returncode == 0 and pr.stdout == fixtures.answer(collect.SMOKE, weight) and not pr.stderr
                    return dict(build=bc, check=rc, output=ports.digest(pr.stdout), weight=weight)

                cf = base / "ctrl"
                cf.mkdir()
                cm = cf / f"suite.{ext}"
                cycle(cf, cm, 3)
                runs = {k: [] for k in corpus}
                for turn in range(collect.REPLAYS + 1):
                    for k, (data, want) in corpus.items():
                        pr, rc = build_cost.timed(meter, rcmd, cwd=cf, capture_output=True, input=data, timeout=120)
                        assert pr.returncode == 0 and pr.stdout == want and not pr.stderr
                        if turn:
                            runs[k].append(dict(**rc, output=ports.digest(pr.stdout)))
                rounds = []
                for i in range(collect.ROUNDS):
                    rb = base / f"r{i}"
                    f1, f2 = rb / "first", rb / "second"
                    f1.mkdir(parents=True)
                    f2.mkdir(parents=True)
                    m1, m2 = f1 / f"suite.{ext}", f2 / f"suite.{ext}"
                    c1, c2 = cycle(f1, m1, 3), cycle(f2, m2, 3)
                    arts = [ports.digest((f1 / "suite").read_bytes()), ports.digest((f2 / "suite").read_bytes())]
                    ed = cycle(f1, m1, 5 + 6 * i)
                    cycle(f1, m1, 3)
                    with ThreadPoolExecutor(2) as pool:
                        t0 = time.monotonic_ns()
                        j1 = pool.submit(cycle, f1, m1, 7 + 6 * i)
                        j2 = pool.submit(cycle, f2, m2, 9 + 6 * i)
                        pair = [j1.result(), j2.result()]
                        pair_ns = time.monotonic_ns() - t0
                    rounds.append(dict(clean=[c1, c2], artifacts=arts, edit=ed, pair=pair, pair_ns=pair_ns))
                fb = dev_results.feedback("C", rounds)
                rt = {k: dev_results.typical([dev_results.reading(r) for r in rows]) for k, rows in runs.items()}
                return dict(runtime=rt, **fb)

            c_src = ports.sources("C")["suite.c"]
            c_res = bench_one("C", c_src, "c", ["cc", "-O3", "suite.c", "-o", "suite"], ["./suite"])
            sw_res = bench_one("Sweat", source, "swt", [str(compiler), *BUILD_FLAGS], ["./suite"])
            fb_score = sum(dev_results.compare(sw_res[k], c_res[k]) for k in ("clean", "edit", "pair")) / 3.0
            rt_score = sum(dev_results.compare(sw_res["runtime"][k], c_res["runtime"][k]) for k in fixtures.CASES) / 4.0
            tok_info = None
            try:
                import tiktoken

                encs = [tiktoken.get_encoding(k) for k in ("o200k_base", "cl100k_base", "p50k_base")]
                sw_toks = [len(e.encode_ordinary(source)) for e in encs]
                c_toks = [len(e.encode_ordinary(c_src)) for e in encs]
                tok_info = dict(sweat=sw_toks, c=c_toks, application=dev_results.compare(sw_toks, c_toks))
            except Exception:
                pass
            bench_out = dict(
                feedback=fb_score,
                runtime=rt_score,
                tokens=tok_info,
                sweat=dict(clean=sw_res["clean"], edit=sw_res["edit"], pair=sw_res["pair"], runtime=sw_res["runtime"], identical=sw_res["identical"]),
                c=dict(clean=c_res["clean"], edit=c_res["edit"], pair=c_res["pair"], runtime=c_res["runtime"]),
            )

        return dict(
            compiler=str(compiler),
            suite_bytes=len(source.encode()),
            binary_bytes=binary_bytes,
            hygiene=hygiene,
            controls=dict(positive_ok=pos_ok, limit_ok=limit_ok, edit_smoke_ok=edit_smoke_ok, rejected=sum(rejected), reject_total=len(LOCAL_REJECT)),
            defect_probe=defect_probe,
            probes=probes,
            repeatability_identical=identical_rounds,
            cross_repeatability=cross_repeatability,
            proof=proof,
            checks=check_scores,
            bench=bench_out,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True, help="Path to sweat compiler binary")
    parser.add_argument("--index", type=Path, help="Optional path to Language Index checkout for full --bench")
    parser.add_argument("--bench", action="store_true", help="Run full 3-round feedback + 5-replay runtime benchmark vs C")
    parser.add_argument("--seed", type=int, default=1229203221, help="Edition 17 development seed")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero unless ALL 6 Checks score 100/100")
    parser.add_argument("--json", action="store_true", help="Emit full JSON report")
    args = parser.parse_args()

    res = run_suite_checks(args.compiler.resolve(), args.index.resolve() if args.index else None, args.bench, args.seed)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Compiler: {res['compiler']} | suite.swt: {res['suite_bytes']} B | binary: {res['binary_bytes']} B")
        print(f"Hygiene : {res['hygiene']}")
        print(f"Controls: {res['controls']}")
        print("Checks  :")
        for k, v in res["checks"].items():
            tag = "PASS 100" if v == 100.0 else (f"GAP ({v})" if v is not None else "GAP (null)")
            print(f"  {k:14s}: {tag}")
        print(f"  defect (json) : {res['defect_probe']['json']}")
        print(f"  defect (human): {res['defect_probe']['human']}")
        for d, info in res["probes"].items():
            print(f"  probe {d:8s}: line={info['line']} rejected={info['rejected']} located={info['located']} | {info['excerpt']}")
        print(f"  repeatability : {res['repeatability_identical']}/3 identical | cross={res['cross_repeatability']}")
        print(f"  proof         : clean={res['proof']['clean']['status']} mutant={res['proof']['mutant']['status']}")
        if res["bench"]:
            b = res["bench"]
            print(f"Bench   : feedback={b['feedback']:.2f}, runtime={b['runtime']:.2f}, tokens={b['tokens']}")

    hyg_ok = all(res["hygiene"].values())
    ctrl_ok = (
        res["controls"]["positive_ok"]
        and res["controls"]["limit_ok"]
        and res["controls"]["edit_smoke_ok"]
        and res["controls"]["rejected"] == res["controls"]["reject_total"]
    )
    if not (hyg_ok and ctrl_ok):
        return 1
    if args.strict and any(v != 100.0 for v in res["checks"].values()):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
