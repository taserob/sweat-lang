#!/usr/bin/env python3
"""Focused regression tests for:
  1. std.compress CRC32 / CRC32C table & slice-8 reachability split (DCE)
  2. `sweat bloat` ELF section attribution (`.bss`, `.data`, `.text`, `--by-module`, `--json`)
  3. `sweat asm --fn` and `--filter` alias (space-separated, `=`, and `--json`)
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import zlib
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]

# Reachable-global DCE is active in codegen: unconditionally require `.bss`
# symbol pruning (including `CK_CRC32C_TAB` and all unused `ZS_*` globals).
STRICT_GLOBAL_DCE = True

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(cmd, cwd=None, timeout=60):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def crc32c_ref(data: bytes, crc: int = 0) -> int:
    """Reference Castagnoli CRC32C (reversed poly 0x82f63b78)."""
    c = crc ^ 0xFFFFFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            if c & 1:
                c = (c >> 1) ^ 0x82F63B78
            else:
                c >>= 1
    return c ^ 0xFFFFFFFF


def parse_nm_symbols(nm_stdout: str) -> dict[str, tuple[int, str]]:
    """Return {sym_name: (addr, type_char)} from `nm` output."""
    out: dict[str, tuple[int, str]] = {}
    for line in nm_stdout.splitlines():
        parts = line.strip().split()
        if len(parts) == 3:
            try:
                out[parts[2]] = (int(parts[0], 16), parts[1])
            except ValueError:
                pass
    return out


def find_code_refs_to_symbols(binary: Path, forbidden_substrs: list[str], sym_map: dict[str, tuple[int, str]]) -> list[str]:
    """Check `objdump -d` for any code reference to symbols matching `forbidden_substrs`."""
    objdump = shutil.which("objdump")
    if not objdump:
        return []
    r = run_cmd([objdump, "-d", binary])
    if r.returncode != 0:
        return []
    forbidden_addrs = {
        f"# {addr:x}"
        for name, (addr, _typ) in sym_map.items()
        if addr != 0 and any(sub in name for sub in forbidden_substrs)
    }
    hits: list[str] = []
    for line in r.stdout.splitlines():
        if any(sub in line for sub in forbidden_substrs):
            hits.append(line.strip())
            continue
        for marker in forbidden_addrs:
            if marker in line:
                hits.append(line.strip())
                break
    return hits


def global_dce_active(nm_stdout: str) -> bool:
    """Detect whether codegen prunes unreferenced module globals (e.g. zstd tables)."""
    return STRICT_GLOBAL_DCE or ("ZS_PRE_LL" not in nm_stdout)


def test_crc_reachability_and_vectors(compiler: Path, tmp: Path) -> None:
    print("\n=== 1. std.compress CRC32 / CRC32C reachability split & vectors ===")
    big_bytes = bytes((i * 37 + 13) & 0xFF for i in range(512))
    expected_crc32_small = 0xCBF43926
    expected_crc32_big = zlib.crc32(big_bytes) & 0xFFFFFFFF
    expected_crc32_chunked = zlib.crc32(big_bytes[137:], zlib.crc32(big_bytes[:137])) & 0xFFFFFFFF
    assert expected_crc32_big == expected_crc32_chunked

    expected_crc32c_small = 0xE3069283
    expected_crc32c_big = crc32c_ref(big_bytes)
    expected_crc32c_chunked = crc32c_ref(big_bytes[137:], crc32c_ref(big_bytes[:137]))
    assert expected_crc32c_big == expected_crc32c_chunked

    crc32_src = tmp / "crc32_only.swt"
    crc32_bin = tmp / "crc32_only"
    crc32_src.write_text(
        "module crc32_only\n"
        "use std.compress (crc32, crc32_update)\n"
        "use std.io (println)\n"
        "use std.rt (to_u8)\n\n"
        "fn main() io -> Unit {\n"
        "  let small = \"123456789\".as_bytes()\n"
        "  let c_small = crc32(small)\n"
        "  var big = Bytes.empty()\n"
        "  var i: USize = 0usize\n"
        "  while i < 512usize {\n"
        "    (inout big).push(to_u8((i * 37usize + 13usize) & 255usize))\n"
        "    i += 1usize\n"
        "  }\n"
        "  let c_big = crc32(big)\n"
        "  var p1 = Bytes.empty()\n"
        "  var p2 = Bytes.empty()\n"
        "  i = 0usize\n"
        "  while i < 137usize { (inout p1).push(big[i]); i += 1usize }\n"
        "  while i < 512usize { (inout p2).push(big[i]); i += 1usize }\n"
        "  let c_chunk = crc32_update(crc32(p1), p2)\n"
        "  println(\"{c_small} {c_big} {c_chunk}\")\n"
        "}\n"
    )

    crc32c_src = tmp / "crc32c_only.swt"
    crc32c_bin = tmp / "crc32c_only"
    crc32c_src.write_text(
        "module crc32c_only\n"
        "use std.compress (crc32c, crc32c_update)\n"
        "use std.io (println)\n"
        "use std.rt (to_u8)\n\n"
        "fn main() io -> Unit {\n"
        "  let small = \"123456789\".as_bytes()\n"
        "  let c_small = crc32c(small)\n"
        "  var big = Bytes.empty()\n"
        "  var i: USize = 0usize\n"
        "  while i < 512usize {\n"
        "    (inout big).push(to_u8((i * 37usize + 13usize) & 255usize))\n"
        "    i += 1usize\n"
        "  }\n"
        "  let c_big = crc32c(big)\n"
        "  var p1 = Bytes.empty()\n"
        "  var p2 = Bytes.empty()\n"
        "  i = 0usize\n"
        "  while i < 137usize { (inout p1).push(big[i]); i += 1usize }\n"
        "  while i < 512usize { (inout p2).push(big[i]); i += 1usize }\n"
        "  let c_chunk = crc32c_update(crc32c(p1), p2)\n"
        "  println(\"{c_small} {c_big} {c_chunk}\")\n"
        "}\n"
    )

    b1 = run_cmd([compiler, "build", crc32_src, "-o", crc32_bin, "--release", "--no-cache"])
    check(b1.returncode == 0, "crc32_only builds cleanly", b1.stdout + b1.stderr)
    b2 = run_cmd([compiler, "build", crc32c_src, "-o", crc32c_bin, "--release", "--no-cache"])
    check(b2.returncode == 0, "crc32c_only builds cleanly", b2.stdout + b2.stderr)

    r1 = run_cmd([crc32_bin])
    exp1 = f"{expected_crc32_small} {expected_crc32_big} {expected_crc32_chunked}"
    check(r1.returncode == 0 and r1.stdout.strip() == exp1,
          "crc32_only computes exact small (<64B), large (512B), and chunked CRC32 vectors",
          f"expected={exp1!r} got={r1.stdout.strip()!r} stderr={r1.stderr!r}")

    r2 = run_cmd([crc32c_bin])
    exp2 = f"{expected_crc32c_small} {expected_crc32c_big} {expected_crc32c_chunked}"
    check(r2.returncode == 0 and r2.stdout.strip() == exp2,
          "crc32c_only computes exact small (<64B), large (512B), and chunked CRC32C vectors",
          f"expected={exp2!r} got={r2.stdout.strip()!r} stderr={r2.stderr!r}")

    nm = shutil.which("nm")
    check(nm is not None, "host `nm` tool available")
    if nm:
        nm1 = run_cmd([nm, crc32_bin])
        nm2 = run_cmd([nm, crc32c_bin])
        check(nm1.returncode == 0 and nm2.returncode == 0, "`nm` inspects both CRC binaries")

        sym1 = parse_nm_symbols(nm1.stdout)
        sym2 = parse_nm_symbols(nm2.stdout)

        check("ck_crc32_slice8" in nm1.stdout and "ck_crc32c_slice8" not in nm1.stdout,
              "crc32_only includes ck_crc32_slice8 and omits ck_crc32c_slice8",
              "\n".join(l for l in nm1.stdout.splitlines() if "ck_" in l))
        check("ck_crc32c_slice8" in nm2.stdout and "ck_crc32_slice8" not in nm2.stdout,
              "crc32c_only includes ck_crc32c_slice8 and omits ck_crc32_slice8",
              "\n".join(l for l in nm2.stdout.splitlines() if "ck_" in l))

        pos1 = find_code_refs_to_symbols(crc32_bin, ["CK_CRC32_TAB", "CK_CRC32_READY"], sym1)
        refs1 = find_code_refs_to_symbols(crc32_bin, ["CK_CRC32C_TAB", "CK_CRC32C_READY"], sym1)
        if shutil.which("objdump"):
            check(len(pos1) > 0, "crc32_only code references CK_CRC32_TAB / CK_CRC32_READY")
        check(len(refs1) == 0,
              "crc32_only code has zero references to CK_CRC32C_TAB / CK_CRC32C_READY",
              "\n".join(refs1[:5]))
        pos2 = find_code_refs_to_symbols(crc32c_bin, ["CK_CRC32C_TAB", "CK_CRC32C_READY"], sym2)
        refs2 = find_code_refs_to_symbols(crc32c_bin, ["CK_CRC32_TAB", "CK_CRC32_READY"], sym2)
        if shutil.which("objdump"):
            check(len(pos2) > 0, "crc32c_only code references CK_CRC32C_TAB / CK_CRC32C_READY")
        check(len(refs2) == 0,
              "crc32c_only code has zero references to CK_CRC32_TAB / CK_CRC32_READY",
              "\n".join(refs2[:5]))

        if global_dce_active(nm1.stdout):
            check("CK_CRC32C_TAB" not in nm1.stdout and "CK_CRC32C_READY" not in nm1.stdout,
                  "crc32_only omits CK_CRC32C_TAB and CK_CRC32C_READY from .bss")
            check("CK_CRC32_TAB" in nm1.stdout,
                  "crc32_only retains CK_CRC32_TAB in .bss")
        else:
            print("  [INFO] reachable-global DCE not yet active on this branch (ZS_PRE_LL present); .bss global pruning check will enforce automatically once codegen global DCE lands")

        if global_dce_active(nm2.stdout):
            check("CK_CRC32_TAB" not in nm2.stdout and "CK_CRC32_READY" not in nm2.stdout,
                  "crc32c_only omits CK_CRC32_TAB and CK_CRC32_READY from .bss")
            check("CK_CRC32C_TAB" in nm2.stdout,
                  "crc32c_only retains CK_CRC32C_TAB in .bss")


def test_bloat_section_attribution(compiler: Path, tmp: Path) -> None:
    print("\n=== 2. `sweat bloat` ELF section attribution, --by-module, and --json ===")
    src = tmp / "bloat_demo.swt"
    src.write_text(
        "module bloat_demo\n"
        "use std.io (println)\n\n"
        "var BIG_BSS_BUF: [U64; 2048]\n"
        "var INIT_DATA_BUF: [U64; 64] = [7u64; 64]\n\n"
        "fn main() io -> Unit {\n"
        "  BIG_BSS_BUF[0usize] = INIT_DATA_BUF[0usize] + 1u64\n"
        "  let v = BIG_BSS_BUF[0usize]\n"
        "  println(\"{v}\")\n"
        "}\n"
    )

    rh = run_cmd([compiler, "bloat", src, "--by-module", "--top", "30"])
    check(rh.returncode == 0, "sweat bloat --by-module runs cleanly", rh.stderr)
    out = rh.stdout

    # .bss symbol must report `% .bss)` and NEVER `% .text)`
    bss_lines = [l for l in out.splitlines() if "BIG_BSS_BUF" in l]
    check(len(bss_lines) == 1 and "% .bss)" in bss_lines[0] and "% .text)" not in bss_lines[0],
          "sweat bloat reports .bss global with `% .bss)` (not `% .text)`)",
          f"lines={bss_lines}\nfull:\n{out}")

    # .data symbol must report `% .data)` and NEVER `% .text)`
    data_lines = [l for l in out.splitlines() if "INIT_DATA_BUF" in l]
    check(len(data_lines) == 1 and "% .data)" in data_lines[0] and "% .text)" not in data_lines[0],
          "sweat bloat reports .data global with `% .data)` (not `% .text)`)",
          f"lines={data_lines}\nfull:\n{out}")

    # .text symbol must still report `% .text)`
    main_lines = [l for l in out.splitlines() if "bloat_demo.main" in l]
    check(len(main_lines) == 1 and "% .text)" in main_lines[0],
          "sweat bloat reports .text function with `% .text)`",
          f"lines={main_lines}")

    # Sections table should mark .bss as (nobits)
    sec_bss_lines = [l for l in out.splitlines() if l.strip().endswith(".bss") and "BIG_BSS_BUF" not in l]
    check(len(sec_bss_lines) == 1 and "(nobits)" in sec_bss_lines[0],
          "sweat bloat Sections lists .bss as (nobits)",
          f"lines={sec_bss_lines}")

    # --by-module breakdown includes .text, .data, and .bss for bloat_demo
    mod_lines = [l for l in out.splitlines() if l.strip().endswith("bloat_demo")]
    check(len(mod_lines) == 1 and ".text:" in mod_lines[0] and ".data:" in mod_lines[0] and ".bss:" in mod_lines[0],
          "sweat bloat --by-module shows per-section (.text/.data/.bss) breakdown",
          f"lines={mod_lines}\nfull:\n{out}")

    # JSON output checks (backward-compatible fields + `"section"` + module breakdown)
    rj = run_cmd([compiler, "bloat", src, "--by-module", "--top", "30", "--json"])
    check(rj.returncode == 0, "sweat bloat --json runs cleanly", rj.stderr)
    data = json.loads(rj.stdout) if rj.returncode == 0 else {}
    check(data.get("file_bytes", 0) > 0 and data.get("text_bytes", 0) > 0,
          "sweat bloat --json retains file_bytes and text_bytes")

    syms = data.get("symbols", [])
    check(len(syms) > 0 and all("section" in s and "name" in s and "symbol" in s and "module" in s and "bytes" in s for s in syms),
          "sweat bloat --json emits `section` alongside backward-compatible symbol fields",
          str(syms[:3]))

    by_name = {s["name"]: s for s in syms}
    bss_sym = by_name.get("bloat_demo.BIG_BSS_BUF", {})
    data_sym = by_name.get("bloat_demo.INIT_DATA_BUF", {})
    main_sym = by_name.get("bloat_demo.main", {})
    check(bss_sym.get("section") == ".bss" and bss_sym.get("bytes") == 16384,
          "sweat bloat --json attributes BIG_BSS_BUF to `.bss` (16384 B)",
          str(bss_sym))
    check(data_sym.get("section") == ".data" and data_sym.get("bytes") == 512,
          "sweat bloat --json attributes INIT_DATA_BUF to `.data` (512 B)",
          str(data_sym))
    check(main_sym.get("section") == ".text" and main_sym.get("bytes", 0) > 0,
          "sweat bloat --json attributes bloat_demo.main to `.text`",
          str(main_sym))

    mods = {m["module"]: m for m in data.get("modules", [])}
    bm = mods.get("bloat_demo", {})
    check(
        bm.get("bss_bytes") == 16384
        and bm.get("data_bytes") == 512
        and bm.get("text_bytes", 0) > 0
        and bm.get("bytes") == bm.get("text_bytes", 0) + bm.get("rodata_bytes", 0) + bm.get("data_bytes", 0) + bm.get("bss_bytes", 0),
        "sweat bloat --json modules section totals sum cleanly to module bytes",
        str(bm),
    )

    # Also verify bloat on std.compress CRC32 binary reports CK_CRC32_TAB in .bss
    crc_src = tmp / "crc32_only.swt"
    if crc_src.exists():
        rc = run_cmd([compiler, "bloat", crc_src, "--top", "10"])
        crc_tab_lines = [l for l in rc.stdout.splitlines() if "CK_CRC32_TAB" in l]
        check(rc.returncode == 0 and len(crc_tab_lines) == 1 and "% .bss)" in crc_tab_lines[0],
              "sweat bloat on CRC32 binary reports CK_CRC32_TAB with `% .bss)`",
              f"lines={crc_tab_lines}")


def test_asm_fn_and_filter_alias(compiler: Path, tmp: Path) -> None:
    print("\n=== 3. `sweat asm --fn` and `--filter` alias ===")
    src = tmp / "asm_demo.swt"
    src.write_text(
        "module asm_demo\n"
        "use std.io (println)\n\n"
        "@inline(never)\n"
        "fn alpha_work(x: Int) -> Int {\n"
        "  var s = x\n"
        "  var i = 0\n"
        "  while i < 16 { s = s * 3 + i; i += 1 }\n"
        "  s\n"
        "}\n\n"
        "@inline(never)\n"
        "fn beta_work(x: Int) -> Int {\n"
        "  var s = x\n"
        "  var i = 0\n"
        "  while i < 16 { s = s * 5 - i; i += 1 }\n"
        "  s\n"
        "}\n\n"
        "fn main() io -> Unit {\n"
        "  let r = alpha_work(7) + beta_work(11)\n"
        "  println(\"{r}\")\n"
        "}\n"
    )

    r_fn = run_cmd([compiler, "asm", src, "--fn", "alpha_work"])
    r_fn_eq = run_cmd([compiler, "asm", src, "--fn=alpha_work"])
    r_flt = run_cmd([compiler, "asm", src, "--filter", "alpha_work"])
    r_flt_eq = run_cmd([compiler, "asm", src, "--filter=alpha_work"])

    for label, res in [
        ("--fn alpha_work", r_fn),
        ("--fn=alpha_work", r_fn_eq),
        ("--filter alpha_work", r_flt),
        ("--filter=alpha_work", r_flt_eq),
    ]:
        check(
            res.returncode == 0 and "alpha_work" in res.stdout and "beta_work" not in res.stdout,
            f"sweat asm {label} filters cleanly to alpha_work only",
            f"rc={res.returncode} stdout={res.stdout[:200]!r} stderr={res.stderr!r}",
        )

    # First header line (`; asm_demo.alpha_work (...)`) should match across --fn and --filter
    h_fn = r_fn.stdout.splitlines()[0] if r_fn.stdout else ""
    h_flt = r_flt.stdout.splitlines()[0] if r_flt.stdout else ""
    check(h_fn.startswith("; ") and h_fn == h_flt,
          "sweat asm --fn and --filter select identical function header",
          f"fn={h_fn!r} filter={h_flt!r}")

    rj = run_cmd([compiler, "asm", src, "--filter", "beta_work", "--json"])
    arr = json.loads(rj.stdout) if rj.returncode == 0 else []
    check(
        rj.returncode == 0
        and len(arr) >= 1
        and all("beta_work" in item.get("name", "") for item in arr)
        and all("alpha_work" not in item.get("name", "") for item in arr),
        "sweat asm --filter beta_work --json returns only beta_work",
        f"rc={rj.returncode} json={rj.stdout[:200]!r} stderr={rj.stderr!r}",
    )

    rmiss = run_cmd([compiler, "asm", src, "--filter", "does_not_exist_xyz"])
    check(rmiss.returncode == 1 and "no matching functions" in rmiss.stderr,
          "sweat asm --filter with non-matching name exits 1 cleanly",
          f"rc={rmiss.returncode} stderr={rmiss.stderr!r}")


def main() -> int:
    parser = argparse.ArgumentParser()
    default_compiler = ROOT / "build/sweat-stage2"
    if not default_compiler.exists() and (ROOT / "build/sweat-dev-test").exists():
        default_compiler = ROOT / "build/sweat-dev-test"
    parser.add_argument("--compiler", type=Path, default=default_compiler)
    compiler = parser.parse_args().compiler.resolve()
    if not compiler.exists():
        print(f"error: compiler not found: {compiler}", file=sys.stderr)
        return 2

    with TemporaryDirectory(prefix="sweat-bloat-crc-") as td:
        tmp = Path(td)
        test_crc_reachability_and_vectors(compiler, tmp)
        test_bloat_section_attribution(compiler, tmp)
        test_asm_fn_and_filter_alias(compiler, tmp)

    print(f"\n========================================")
    print(f"test_bloat_crc_dce: {PASS} passed, {FAIL} failed")
    print(f"========================================")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
