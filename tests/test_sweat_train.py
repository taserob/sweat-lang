#!/usr/bin/env python3
"""End-to-end verification suite for `packages/sweat-train` and `examples/sweat-train-demo`.

Covers:
  1. Type-checking (`check`) in default zero-C mode and `--features vulkan` mode.
  2. Strict security lint (`lint --strict-security --deny-warnings`) in both modes.
  3. Strict safety audit (`safety-audit --strict`) verifying 100% `@forbid(unsafe)`.
  4. Canonical formatting verification (`fmt --check`).
  5. Full unit + gradcheck + E2E test suite (`--check-leaks` and `--release --shuffle`).
  6. Standalone zero-C CPU/SPIR-V VM demo build (`--check-leaks` and `--release --strip`,
     verifying 0 PT_INTERP and real loss convergence across pretrain, finetune, align, gpu).
  7. Live Vulkan 1.3 GPU demo build (`--release --strip --features vulkan --link-c` and
     `--check-leaks --features vulkan --link-c`), verifying real GPU convergence and 0 leaks.
"""

from __future__ import annotations

import argparse
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "packages" / "sweat-train"
DEMO_DIR = ROOT / "examples" / "sweat-train-demo"
PT_INTERP = 3


def run(cmd: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=cwd or ROOT, text=True, capture_output=True)
    if proc.returncode != 0:
        raise AssertionError(
            f"command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def assert_zero_pt_interp(binary: Path) -> None:
    data = binary.read_bytes()
    assert data[:4] == b"\x7fELF", f"not an ELF binary: {binary}"
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    for i in range(phnum):
        p_type = struct.unpack_from("<I", data, phoff + i * phentsize)[0]
        assert p_type != PT_INTERP, f"unexpected PT_INTERP in zero-C binary {binary}"


def parse_test_counts(output: str) -> tuple[int, int]:
    m = re.search(r"test result:\s+(\d+)\s+passed;\s+(\d+)\s+failed;", output)
    assert m is not None, f"could not parse test summary from:\n{output}"
    return int(m.group(1)), int(m.group(2))


def verify_demo_output(stdout: str, *, expect_backend: str | None = None) -> tuple[str, str]:
    assert "[PASS] pretrain:" in stdout, f"missing pretrain PASS:\n{stdout}"
    assert "[PASS] finetune:" in stdout, f"missing finetune PASS:\n{stdout}"
    assert "[PASS] align:" in stdout, f"missing align PASS:\n{stdout}"
    assert "[PASS] gpu:" in stdout, f"missing gpu PASS:\n{stdout}"
    assert "frozen_base_diffs=0" in stdout, f"frozen base check failed:\n{stdout}"
    assert "gpu_swiglu_dag: passes=9  waves=3  barriers=6" in stdout, (
        f"unexpected SwiGLU DAG report:\n{stdout}"
    )

    m_pt = re.search(r"\[PASS\] pretrain: loss ([0-9.]+) -> ([0-9.]+)", stdout)
    assert m_pt is not None and float(m_pt.group(2)) < float(m_pt.group(1)), (
        f"pretrain did not converge:\n{stdout}"
    )

    m_ft = re.search(r"\[PASS\] finetune: loss ([0-9.]+) -> ([0-9.]+), merge_diff=([0-9.eE+-]+)", stdout)
    assert m_ft is not None, f"missing finetune metrics:\n{stdout}"
    assert float(m_ft.group(2)) < float(m_ft.group(1)), f"finetune did not converge:\n{stdout}"
    assert float(m_ft.group(3)) < 1.0e-4, f"merge_diff too large: {m_ft.group(3)}"

    m_gpu = re.search(
        r"backend=(mock|vulkan)\s+device=\"([^\"]+)\"\s+is_vulkan=(true|false)",
        stdout,
    )
    assert m_gpu is not None, f"missing GPU backend line:\n{stdout}"
    backend, device, is_vk = m_gpu.group(1), m_gpu.group(2), m_gpu.group(3)
    assert (backend == "vulkan") == (is_vk == "true"), f"inconsistent backend/is_vulkan:\n{stdout}"
    if expect_backend is not None:
        assert backend == expect_backend, f"expected backend={expect_backend}, got {backend}:\n{stdout}"

    m_lm = re.search(r"lm_head ([0-9.]+)->([0-9.]+), trainer ([0-9.]+)->([0-9.]+)", stdout)
    assert m_lm is not None, f"missing GPU loss metrics:\n{stdout}"
    assert float(m_lm.group(2)) < float(m_lm.group(1)) * 0.4, f"GPU lm_head did not converge:\n{stdout}"
    assert float(m_lm.group(4)) < float(m_lm.group(3)), f"GPU trainer did not converge:\n{stdout}"
    return backend, device


def main() -> int:
    ap = argparse.ArgumentParser(description="E2E verification suite for sweat-train")
    ap.add_argument(
        "--compiler",
        type=Path,
        default=ROOT / "build" / "sweat-stage2",
        help="Path to sweat compiler binary",
    )
    ns = ap.parse_args()
    sweatc = ns.compiler.resolve()
    assert sweatc.is_file(), f"missing compiler: {sweatc}"

    # 1. Check (default + vulkan)
    for target in (PKG_DIR, DEMO_DIR):
        run([str(sweatc), "check", str(target), "--human"])
        run([str(sweatc), "check", str(target), "--features", "vulkan", "--human"])
    print("[PASS] check (CPU + Vulkan): packages/sweat-train & examples/sweat-train-demo")

    # 2. Strict security lint (default + vulkan, 0 warnings)
    for target in (PKG_DIR, DEMO_DIR):
        run([str(sweatc), "lint", str(target), "--strict-security", "--deny-warnings", "--human"])
        run([str(sweatc), "lint", str(target), "--features", "vulkan", "--strict-security", "--deny-warnings", "--human"])
    print("[PASS] lint --strict-security --deny-warnings (CPU + Vulkan): 0 warnings")

    # 3. Strict safety audit
    for target in (PKG_DIR, DEMO_DIR):
        run([str(sweatc), "safety-audit", str(target), "--strict"])
    print("[PASS] safety-audit --strict: 0 findings, 100% @forbid(unsafe)")

    # 4. Formatting check
    for target in (PKG_DIR, DEMO_DIR):
        run([str(sweatc), "fmt", "--check", str(target)])
    print("[PASS] fmt --check: packages/sweat-train & examples/sweat-train-demo")

    # 5. Full test suite (--check-leaks + --release --shuffle)
    res_leak = run([str(sweatc), "test", str(PKG_DIR), "--check-leaks", "--human"])
    n_pass_leak, n_fail_leak = parse_test_counts(res_leak.stdout)
    assert n_fail_leak == 0 and n_pass_leak >= 73, (
        f"unexpected leak test counts: {n_pass_leak} passed, {n_fail_leak} failed"
    )
    print(f"[PASS] test packages/sweat-train --check-leaks: {n_pass_leak}/{n_pass_leak} passed, 0 leaks")

    res_rel = run([str(sweatc), "test", str(PKG_DIR), "--release", "--shuffle", "--human"])
    n_pass_rel, n_fail_rel = parse_test_counts(res_rel.stdout)
    assert n_fail_rel == 0 and n_pass_rel == n_pass_leak, (
        f"unexpected release test counts: {n_pass_rel} passed, {n_fail_rel} failed"
    )
    print(f"[PASS] test packages/sweat-train --release --shuffle: {n_pass_rel}/{n_pass_rel} passed")

    with tempfile.TemporaryDirectory(prefix="sweat_train_e2e_") as td:
        work = Path(td)

        # 6a. Zero-C demo with --check-leaks
        demo_leak = work / "sweat-train-demo-leak"
        run([str(sweatc), "build", str(DEMO_DIR), "--check-leaks", "-o", str(demo_leak), "--human"])
        out_leak = run([str(demo_leak), "all"]).stdout
        b_leak, d_leak = verify_demo_output(out_leak, expect_backend="mock")
        print(f"[PASS] demo zero-C --check-leaks: backend={b_leak} ({d_leak}), 0 leaks")

        # 6b. Zero-C stripped release demo (verifying 0 PT_INTERP)
        demo_cpu = work / "sweat-train-demo-cpu"
        run([str(sweatc), "build", str(DEMO_DIR), "--release", "--strip", "-o", str(demo_cpu), "--human"])
        assert_zero_pt_interp(demo_cpu)
        out_cpu = run([str(demo_cpu), "all"]).stdout
        b_cpu, d_cpu = verify_demo_output(out_cpu, expect_backend="mock")
        print(f"[PASS] demo zero-C --release --strip (0 PT_INTERP): backend={b_cpu} ({d_cpu})")

        # 7a. Vulkan 1.3 demo with --release --strip --features vulkan --link-c
        demo_vk = work / "sweat-train-demo-vk"
        run([
            str(sweatc), "build", str(DEMO_DIR), "--release", "--strip",
            "--features", "vulkan", "--link-c", "-o", str(demo_vk), "--human",
        ])
        out_vk = run([str(demo_vk), "all", "--backend", "auto"]).stdout
        b_vk, d_vk = verify_demo_output(out_vk)
        print(f"[PASS] demo --features vulkan --link-c: backend={b_vk} ({d_vk})")

        # 7b. When live Vulkan hardware is present, also verify explicit `--backend vulkan` + `--check-leaks`!
        if b_vk == "vulkan":
            out_vk_explicit = run([str(demo_vk), "gpu", "--backend", "vulkan"]).stdout
            assert "is_vulkan=true" in out_vk_explicit and "[PASS] gpu:" in out_vk_explicit, (
                f"explicit Vulkan GPU run failed:\n{out_vk_explicit}"
            )
            demo_vk_leak = work / "sweat-train-demo-vk-leak"
            run([
                str(sweatc), "build", str(DEMO_DIR), "--check-leaks",
                "--features", "vulkan", "--link-c", "-o", str(demo_vk_leak), "--human",
            ])
            out_vk_leak = run([str(demo_vk_leak), "gpu", "--backend", "vulkan"]).stdout
            assert "is_vulkan=true" in out_vk_leak and "[PASS] gpu:" in out_vk_leak, (
                f"live Vulkan --check-leaks run failed:\n{out_vk_leak}"
            )
            print(f"[PASS] live Vulkan 1.3 GPU verified with --check-leaks: {d_vk} (0 leaks)")
        else:
            print("[INFO] no live Vulkan 1.3 hardware device detected; verified --features vulkan --link-c build + SPIR-V VM fallback")

    print("ALL sweat-train E2E checks passed!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
