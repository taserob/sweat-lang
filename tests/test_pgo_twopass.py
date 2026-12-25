#!/usr/bin/env python3
"""Verify two-pass call->post-inline PGO training and inlined-callee attribution."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import platform
import re
import struct
import subprocess
import tempfile

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]

SOURCE = """module twopass_pgo_test

use std.io (println)
use std.env (args)

fn small_step(x: Int) -> Int {
  x * 3 + 1
}

fn leaf_mix(x: Int) -> Int {
  (x ^ (x >> 3)) + 7
}

fn medium_pgo_step(x: Int) -> Int {
  let a = leaf_mix(x) + (x & 31) + ((x >> 1) & 15)
  let b = (a * 3 + 7) ^ (x + 11)
  let c = (b + a * 2) - (x & 63) + 5
  (c ^ (b >> 2)) + (a & 127)
}

fn cold_unused(x: Int) -> Int {
  x * 17 + 9
}

@inline(never)
fn kept_fn(x: Int) -> Int {
  x + 11
}

@inline(never)
fn work(n: Int) -> Int {
  var acc = 0
  if n < 0 {
    return cold_unused(n)
  }
  for i in 0..n {
    acc += small_step(i)
    acc += medium_pgo_step(i)
    acc += kept_fn(i)
  }
  acc
}

fn main() io {
  let av = args()
  let n = av[1usize].parse_int() else 50
  println("{work(n)}")
}
"""


def parse_swpgo002(path: Path) -> list[tuple[str, int]]:
    data = path.read_bytes()
    assert len(data) >= 272, len(data)
    assert data[:8] == b"SWPGO002", data[:8]
    body_end = len(data) - 128
    expected_sha = hashlib.sha512(data[:body_end]).hexdigest().encode()
    assert data[body_end:] == expected_sha, "SWPGO002 SHA-512 checksum mismatch"
    saved_n = struct.unpack_from("<Q", data, 136)[0]
    pos = 144
    counts = []
    for _ in range(saved_n):
        nlen, cnt = struct.unpack_from("<IQ", data, pos)
        pos += 12
        name = data[pos : pos + nlen].decode("utf-8")
        pos += nlen
        counts.append((name, cnt))
    assert pos == body_end, (pos, body_end)
    return counts


def encode_swpgo002(header: bytes, rows: list[tuple[str, int]]) -> bytes:
    body = bytearray(header + struct.pack("<Q", len(rows)))
    for name, count in rows:
        raw = name.encode()
        body.extend(struct.pack("<IQ", len(raw), count))
        body.extend(raw)
    return bytes(body) + hashlib.sha512(body).hexdigest().encode()


def verify_hello_sizes(compiler: Path, wd: Path) -> None:
    hello = ROOT / "examples" / "hello"
    hello_x64 = wd / "hello-x64"
    hello_a64 = wd / "hello-a64"
    subprocess.run(
        [compiler, "build", hello, "--release", "--strip", "--no-cache", "-o", hello_x64],
        check=True,
        cwd=wd,
        capture_output=True,
        text=True,
        timeout=30,
    )
    subprocess.run(
        [
            compiler,
            "build",
            hello,
            "--release",
            "--strip",
            "--no-cache",
            "--target",
            "aarch64-linux",
            "-o",
            hello_a64,
        ],
        check=True,
        cwd=wd,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert hello_x64.stat().st_size == 840, hello_x64.stat().st_size
    assert hello_a64.stat().st_size == 792, hello_a64.stat().st_size
    assert assert_zero_libc_pie(hello_x64)[0]
    assert assert_zero_libc_pie(hello_a64)[0]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()

    with tempfile.TemporaryDirectory(prefix="sweat-pgo-twopass-") as folder:
        wd = Path(folder)

        def run(*args, rc: int = 0) -> str:
            p = subprocess.run(args, cwd=wd, capture_output=True, text=True, timeout=30)
            assert p.returncode == rc, (args, p.returncode, p.stderr, p.stdout[:1000])
            return p.stdout

        def sweat(*args, rc: int = 0) -> str:
            return run(compiler, *args, rc=rc)

        # Binary size invariant holds for both x86-64 (840 B) and AArch64 (792 B).
        verify_hello_sizes(compiler, wd)

        src = wd / "prog.swt"
        src.write_text(SOURCE)

        # CLI flag scoping: --two-pass is only accepted on profile/studio.
        sweat("build", src, "--two-pass", "-o", wd / "nope", rc=2)
        sweat("trace", src, "--two-pass", "-o", wd / "nope.json", rc=2)

        if platform.machine() != "x86_64":
            print("Two-pass PGO host rejection and hello size checks passed")
            return

        # 1. Single-pass baseline (no PGO): medium_pgo_step exceeds default budget 28.
        prof_single = wd / "prof_single.json"
        out_single = sweat("profile", src, "-o", prof_single, "--", "200")
        single_data = json.loads(prof_single.read_text())
        assert "two_pass" not in single_data
        single_fns = {f["name"]: f for f in single_data["functions"]}
        assert single_fns["medium_pgo_step"]["calls"] == 200
        assert "small_step" in single_fns["work"]["inlined_callees"]
        assert "medium_pgo_step" not in single_fns["work"]["inlined_callees"]

        # 2. Two-pass PGO training: Pass 1 collects un-inlined counts, Pass 2 inlines hot callees.
        pgo_out = wd / "out.pgo"
        prof_two = wd / "prof.json"
        out_two = sweat(
            "profile",
            src,
            "--two-pass",
            "--save-pgo",
            pgo_out,
            "-o",
            prof_two,
            "--",
            "200",
        )
        assert out_two == out_single, (out_two, out_single)
        assert pgo_out.stat().st_mode & 0o077 == 0

        report = json.loads(prof_two.read_text())
        assert report["two_pass"] is True
        assert not report["invalid"] and not report["dropped"]
        tp = report["two_pass_summary"]
        assert tp["pass1WallNs"] > 0 and tp["pass2WallNs"] > 0
        assert tp["pass2WallNs"] == report["elapsedNs"]
        assert tp["pass1Calls"] > tp["pass2Calls"] > 0
        assert report["inlined_functions"] == tp["inlined_functions"]
        for expected_inl in ("small_step", "medium_pgo_step", "leaf_mix"):
            assert expected_inl in report["inlined_functions"], report["inlined_functions"]
        for expected_not_inl in ("kept_fn", "cold_unused", "work", "main"):
            assert expected_not_inl not in report["inlined_functions"], report["inlined_functions"]

        fns = {f["name"]: f for f in report["functions"]}
        assert "small_step" not in fns
        assert "medium_pgo_step" not in fns
        assert "leaf_mix" not in fns
        assert fns["kept_fn"]["calls"] == 200
        assert fns["kept_fn"]["inlined_callees"] == []
        work_inl = fns["work"]["inlined_callees"]
        assert work_inl == ["small_step", "medium_pgo_step", "leaf_mix"], work_inl
        assert "cold_unused" not in work_inl

        attr_by_caller = {entry["caller"]: entry for entry in report["inlined_attribution"]}
        assert "work" in attr_by_caller, attr_by_caller
        work_attr = attr_by_caller["work"]
        assert work_attr["callerCalls"] == 1
        assert work_attr["callerSelfNs"] == fns["work"]["selfNs"]
        callee_map = {c["name"]: c["pass1Calls"] for c in work_attr["callees"]}
        assert callee_map == {
            "small_step": 200,
            "medium_pgo_step": 200,
            "leaf_mix": 200,
        }, callee_map

        # Verify SWPGO002 preserves Pass 1 counts for inlined-away functions and Pass 2 counts for others.
        pgo_rows = parse_swpgo002(pgo_out)
        pgo_counts = dict(pgo_rows)
        assert pgo_counts["small_step"] == 200, pgo_counts
        assert pgo_counts["medium_pgo_step"] == 200, pgo_counts
        assert pgo_counts["leaf_mix"] == 200, pgo_counts
        assert pgo_counts["kept_fn"] == 200, pgo_counts
        assert pgo_counts["cold_unused"] == 0, pgo_counts
        assert pgo_counts["work"] == 1, pgo_counts
        assert pgo_counts["main"] == 1, pgo_counts

        # 3. Guided release build using out.pgo produces identical output and keeps medium_pgo_step inlined.
        base_bin = wd / "prog_base"
        pgo_bin = wd / "prog_bin"
        sweat("build", src, "--release", "--no-cache", "-o", base_bin)
        sweat("build", src, "--release", "--no-cache", "--pgo", pgo_out, "-o", pgo_bin)
        # Swap two unique symbols, preserving positions of duplicate library names.
        hot = pgo_rows.index(("medium_pgo_step", 200))
        cold = pgo_rows.index(("cold_unused", 0))
        pgo_rows[hot], pgo_rows[cold] = pgo_rows[cold], pgo_rows[hot]
        header = pgo_out.read_bytes()[:136]
        reordered = wd / "reordered.pgo"
        reordered.write_bytes(encode_swpgo002(header, pgo_rows))
        reordered_bin = wd / "reordered_bin"
        sweat("build", src, "--release", "--no-cache", "--pgo", reordered, "-o", reordered_bin)
        assert reordered_bin.read_bytes() == pgo_bin.read_bytes()
        for exe in (base_bin, pgo_bin):
            assert assert_zero_libc_pie(exe)[0]
            assert run(exe, "200") == out_single
            assert run(exe, "350") == run(base_bin, "350")
        def work_calls(exe: Path) -> str:
            disasm = run("objdump", "-d", exe)
            in_work = False
            lines = []
            for line in disasm.splitlines():
                if "4work_" in line and line.endswith(":"):
                    in_work = True
                elif in_work and line.endswith(":"):
                    break
                elif in_work and ("\tcall" in line or ("\tjmp" in line and "<_SW" in line and "+0x" not in line)):
                    lines.append(line)
            return "\n".join(lines)

        base_calls = work_calls(base_bin)
        pgo_calls = work_calls(pgo_bin)
        assert "medium_pgo_step" in base_calls, base_calls
        assert "medium_pgo_step" not in pgo_calls, pgo_calls
        assert "small_step" not in pgo_calls, pgo_calls
        assert "leaf_mix" not in pgo_calls, pgo_calls
        assert "cold_unused" in pgo_calls, pgo_calls
        assert "kept_fn" in pgo_calls, pgo_calls

        # 4. Single-pass profile with --pgo also emits inlined_callees and pgoCalls attribution.
        prof_pgo = wd / "prof_pgo.json"
        assert sweat("profile", src, "--pgo", pgo_out, "-o", prof_pgo, "--", "200") == out_single
        pgo_report = json.loads(prof_pgo.read_text())
        pgo_fns = {f["name"]: f for f in pgo_report["functions"]}
        assert pgo_fns["work"]["inlined_callees"] == ["small_step", "medium_pgo_step", "leaf_mix"]
        pgo_attr = {e["caller"]: e for e in pgo_report["inlined_attribution"]}
        assert {c["name"]: c["pgoCalls"] for c in pgo_attr["work"]["callees"]} == {
            "small_step": 200,
            "medium_pgo_step": 200,
            "leaf_mix": 200,
        }
        # --two-pass and --pgo are mutually exclusive.
        sweat("profile", src, "--two-pass", "--pgo", pgo_out, "-o", wd / "bad.json", rc=2)

        # 5. sweat studio --two-pass produces valid CSP-pinned HTML with inlined-callee attribution UI.
        studio_html = wd / "studio.html"
        assert sweat("studio", src, "--two-pass", "-o", studio_html, "--", "200") == out_single
        html = studio_html.read_text()
        assert html.startswith("<!doctype html>") and "</html>" in html
        assert 'id="inlined-section"' in html
        assert 'id="inlined-summary"' in html
        assert 'id="inlined-body"' in html
        assert ".inl-badge" in html
        assert "<script src=" not in html
        raw = re.search(r'id="profile">(.*?)</script>', html, re.S).group(1)
        studio_data = json.loads(raw)
        assert studio_data["two_pass"] is True
        assert "medium_pgo_step" in studio_data["inlined_functions"]
        studio_work = next(f for f in studio_data["functions"] if f["name"] == "work")
        assert studio_work["inlined_callees"] == ["small_step", "medium_pgo_step", "leaf_mix"]
        script = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        assert "script-src 'sha256-" + digest + "'" in html

        # 6. Backward compatibility: --merge and --diff work cleanly with two-pass artifacts.
        pgo_b = wd / "out_b.pgo"
        prof_b = wd / "prof_b.json"
        sweat("profile", src, "--two-pass", "--save-pgo", pgo_b, "-o", prof_b, "--", "100")
        merged_pgo = wd / "merged.pgo"
        sweat("profile", "--merge", pgo_out, pgo_b, "-o", merged_pgo)
        merged_counts = dict(parse_swpgo002(merged_pgo))
        assert merged_counts["small_step"] == 300, merged_counts
        assert merged_counts["medium_pgo_step"] == 300, merged_counts
        assert merged_counts["leaf_mix"] == 300, merged_counts
        assert merged_counts["kept_fn"] == 300, merged_counts
        assert merged_counts["cold_unused"] == 0, merged_counts
        merged_bin = wd / "merged_bin"
        sweat("build", src, "--release", "--no-cache", "--pgo", merged_pgo, "-o", merged_bin)
        assert run(merged_bin, "200") == out_single

        # A matching position wins even after an earlier mismatch. Otherwise
        # the first matching name wins and candidate-only records are ignored.
        ref, other = wd / "ref.pgo", wd / "other.pgo"
        ref.write_bytes(encode_swpgo002(header, [("a", 2), ("a", 3), ("b", 4), ("old", 1)]))
        other.write_bytes(encode_swpgo002(header, [("b", 8), ("a", 16), ("a", 32), ("new", 64)]))
        sweat("profile", "--merge", ref, other, "-o", merged_pgo)
        expected = [("a", 34), ("a", 19), ("b", 12), ("old", 1)]
        assert merged_pgo.read_bytes() == encode_swpgo002(header, expected)

        # Reuse one input buffer across different lengths and a reordered
        # file. Counts saturate at u64::MAX, including an unaligned field.
        limit = (1 << 64) - 1
        third = wd / "third.pgo"
        third.write_bytes(encode_swpgo002(header, [("b", limit), ("a", limit), ("extra" * 30, 9)]))
        sweat("profile", "--merge", ref, other, third, other, "-o", merged_pgo)
        expected = [("a", 66), ("a", limit), ("b", limit), ("old", 1)]
        assert merged_pgo.read_bytes() == encode_swpgo002(header, expected)

        def legacy(counts):
            body = b"SWPGO001" + header[8:] + struct.pack("<3Q", *counts)
            return body + hashlib.sha512(body).hexdigest().encode()

        ref.write_bytes(legacy((limit - 1, 0, 2)))
        other.write_bytes(legacy((1, 3, 0)))
        sweat("profile", "--merge", ref, other, other, "-o", merged_pgo)
        assert merged_pgo.read_bytes() == legacy((limit, 6, 2))
        # A rejected final input must leave an existing destination intact.
        sweat("profile", "--merge", ref, other, third, "-o", merged_pgo, rc=2)
        assert merged_pgo.read_bytes() == legacy((limit, 6, 2))

        diff_text = sweat("profile", "--diff", prof_two, prof_b)
        assert "Profile diff:" in diff_text and "kept_fn" in diff_text
        diff_json = json.loads(sweat("profile", "--diff", prof_two, prof_b, "--json"))
        assert diff_json["kind"] == "profile_diff"
        diff_fns = {f["name"]: f for f in diff_json["functions"]}
        assert diff_fns["kept_fn"]["oldCalls"] == 200 and diff_fns["kept_fn"]["newCalls"] == 100

        # 7. Failing workload under --two-pass writes failure report and does not emit PGO file.
        bad = wd / "bad.swt"
        bad.write_text("module bad\nfn main() { assert false }\n")
        bad_prof = wd / "bad_prof.json"
        bad_pgo = wd / "bad.pgo"
        sweat("profile", bad, "--two-pass", "--save-pgo", bad_pgo, "-o", bad_prof, rc=101)
        assert json.loads(bad_prof.read_text())["exitCode"] == 101
        assert not bad_pgo.exists()

        print("Two-pass PGO, inlined-callee attribution, Studio UI, diff/merge and hello size checks passed")


if __name__ == "__main__":
    main()
