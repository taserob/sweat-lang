#!/usr/bin/env python3
"""Wave 1 tests: bitwise contract proofs, contract-seeded overflow/bounds
elision across x86-64/AArch64/WASM32, and x86-64 regalloc/peephole codegen."""

import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT", os.path.join(ROOT, "build", "sweat-stage2"))


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def test_bitwise_contract_proofs(td):
    src = os.path.join(td, "cv_bits.swt")
    with open(src, "w") as f:
        f.write(
            """module cv_bits

fn mask_byte(x: Int) -> Int {
  ensures result >= 0 && result <= 255
  x & 255
}

fn shift_down(x: Int) -> Int {
  requires x >= 0 && x <= 1024
  ensures result >= 0 && result <= 64
  x >> 4
}

fn shift_up(x: Int) -> Int {
  requires x >= 1 && x <= 100
  ensures result >= 8 && result <= 800
  x << 3
}

fn or_nibble(a: Int, b: Int) -> Int {
  requires a >= 2 && a <= 15 && b >= 0 && b <= 7
  ensures result >= 2 && result <= 15
  a | b
}

fn xor_nibble(a: Int, b: Int) -> Int {
  requires a >= 0 && a <= 7 && b >= 0 && b <= 7
  ensures result >= 0 && result <= 7
  a ^ b
}

fn u64_half(x: U64) -> U64 {
  ensures result <= 9223372036854775807u64
  x >> 1u64
}

fn main() -> Unit {
  let a = mask_byte(-1)
  let b = shift_down(1024)
  let c = shift_up(100)
  let d = or_nibble(2, 5)
  let e = xor_nibble(3, 6)
  let _ = u64_half(18446744073709551615u64)
  let _ = a + b + c + d + e
}
"""
        )
    r = run([SWEAT, "check", src, "--verify-contracts", "--json"])
    assert r.returncode == 0, f"check failed:\n{r.stdout}\n{r.stderr}"
    # Parse last JSON object (contract report)
    rep = None
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith("{") and '"proved"' in line:
            rep = json.loads(line)
    assert rep is not None, f"missing contract report:\n{r.stdout}"
    assert rep["refuted"] == 0, f"unexpected refutations: {rep}"
    assert rep["proved"] >= 6, f"expected >= 6 proved bitwise ensures, got {rep}"

    # Verify refutation still works accurately on bitwise expressions
    bad = os.path.join(td, "cv_bits_bad.swt")
    with open(bad, "w") as f:
        f.write(
            """module cv_bits_bad
fn bad_mask(x: Int) -> Int {
  ensures result < 0
  x & 255
}
fn main() -> Unit { let _ = bad_mask(5) }
"""
        )
    rb = run([SWEAT, "check", bad, "--verify-contracts", "--json"])
    assert rb.returncode != 0, "expected bad_mask contract to be refuted"
    assert "E1910" in rb.stdout or "E1910" in rb.stderr, f"expected E1910:\n{rb.stdout}\n{rb.stderr}"
    print(f"  [PASS] bitwise contract verifier: {rep['proved']} proved, {rep['refuted']} refuted + E1910 refutation")


def test_contract_seeded_range_and_bounds(td):
    src = os.path.join(td, "contract_opt.swt")
    with open(src, "w") as f:
        f.write(
            """module contract_opt

@inline(never)
pub fn sum_bounded(x: Int, y: Int) -> Int {
  requires x >= 0 && x <= 1000000 && y >= 0 && y <= 1000000
  let a = (x + y) * 3
  let b = (a >> 2) + (x & 255)
  let c = (x | y) + b
  c
}

@inline(never)
pub fn read_list_req(ref xs: List[Int], idx: USize) -> Int {
  requires idx < #xs
  xs[idx]
}

@inline(never)
pub fn read_fixed_req(ref arr: [Int; 8], idx: USize) -> Int {
  requires idx < 8usize
  arr[idx]
}

fn main() io -> Unit {
  let r1 = sum_bounded(12345, 67890)
  var xs: List[Int] = [10, 20, 30, 40, 50]
  let r2 = read_list_req(ref xs, 3usize)
  let arr: [Int; 8] = [1, 2, 3, 4, 5, 6, 7, 8]
  let r3 = read_fixed_req(ref arr, 5usize)
  std.io.println("{r1} {r2} {r3}")
}
"""
        )
    exe = os.path.join(td, "contract_opt_x64")
    r = run([SWEAT, "build", src, "--release", "--strip", "--no-cache", "--verify-codegen", "-o", exe])
    assert r.returncode == 0, f"x64 build failed:\n{r.stdout}\n{r.stderr}"
    rr = run([exe])
    assert rr.returncode == 0, f"x64 run failed: {rr.stderr}"
    expected = f"{((12345 + 67890) * 3 >> 2) + (12345 & 255) + (12345 | 67890)} 40 6\n"
    assert rr.stdout == expected, f"x64 mismatch: got {rr.stdout!r}, expected {expected!r}"

    # Verify sum_bounded has ZERO overflow jumps (jo) in the body after requires!
    if shutil.which("objdump"):
        od = run(["objdump", "-d", exe]).stdout
        in_fn = False
        sum_lines = []
        for line in od.splitlines():
            if "sum_bounded" in line and ">:" in line:
                in_fn = True
            elif in_fn:
                if line.strip() == "":
                    break
                sum_lines.append(line)
        jo_lines = [l for l in sum_lines if "\tjo " in l or " jo " in l]
        assert len(jo_lines) == 0, f"expected 0 overflow checks (jo) in sum_bounded, found:\n" + "\n".join(jo_lines)

        # Verify read_fixed_req only checks idx < 8 ONCE (the requires check, NOT a second subscript check)
        in_fn = False
        rf_lines = []
        for line in od.splitlines():
            if "read_fixed_req" in line and ">:" in line:
                in_fn = True
            elif in_fn:
                if line.strip() == "":
                    break
                rf_lines.append(line)
        cmp8 = [l for l in rf_lines if "$0x8," in l]
        assert len(cmp8) == 1, f"expected 1 cmp $8 in read_fixed_req (requires only, subscript elided), got {len(cmp8)}:\n" + "\n".join(rf_lines)

    # Verify out-of-bounds call STILL traps safely via requires!
    oob = os.path.join(td, "contract_oob.swt")
    with open(oob, "w") as f:
        f.write(
            """module contract_oob
@inline(never)
pub fn read_list_req(ref xs: List[Int], idx: USize) -> Int {
  requires idx < #xs
  xs[idx]
}
fn main() -> Unit {
  let xs: List[Int] = [10, 20]
  let _ = read_list_req(ref xs, 5usize)
}
"""
        )
    oob_exe = os.path.join(td, "contract_oob_x64")
    ro = run([SWEAT, "build", oob, "--release", "--strip", "--no-cache", "-o", oob_exe])
    assert ro.returncode == 0, ro.stderr
    ror = run([oob_exe])
    assert ror.returncode != 0, "out-of-bounds requires call MUST still panic!"

    # Cross-target AArch64
    if shutil.which("qemu-aarch64"):
        a64 = os.path.join(td, "contract_opt_a64")
        ra = run([SWEAT, "build", src, "--target", "aarch64", "--release", "--strip", "--no-cache", "--verify-codegen", "-o", a64])
        assert ra.returncode == 0, f"a64 build failed:\n{ra.stdout}\n{ra.stderr}"
        rar = run(["qemu-aarch64", a64])
        assert rar.returncode == 0 and rar.stdout == expected, f"a64 run mismatch: {rar.stdout!r} {rar.stderr}"

    # Cross-target WASM32
    if shutil.which("node"):
        wasm = os.path.join(td, "contract_opt.wasm")
        rw = run([SWEAT, "build", src, "--target", "wasm32", "--release", "--no-cache", "-o", wasm])
        assert rw.returncode == 0, f"wasm32 build failed:\n{rw.stdout}\n{rw.stderr}"
        js = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
(async () => {{
  const wasi = new WASI({{ version: 'preview1', args: ['prog'], env: {{}} }});
  const mod = await WebAssembly.compile(fs.readFileSync({json.dumps(wasm)}));
  const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());
  wasi.start(inst);
}})();
"""
        rwr = run(["node", "-e", js])
        assert rwr.returncode == 0 and rwr.stdout == expected, f"wasm32 run mismatch: {rwr.stdout!r} {rwr.stderr}"

    print("  [PASS] contract-seeded overflow + bounds elision verified on x86-64, AArch64, WASM32 (+ OOB trap preserved)")


def test_fails_scratch_and_byte_store(td):
    src = os.path.join(td, "fails_fast.swt")
    with open(src, "w") as f:
        f.write(
            """module fails_fast

struct Err { msg: String }

struct Buf {
  data: [U8; 32]
  len: USize
}

@inline(never)
fn encode_fast(inout b: Buf, v: Int) fails Err -> Int {
  if std.rt.to_u64(v) < 100u64 && b.len < 28usize {
    unsafe {
      let dst = std.rt.addr_of(b.data[0usize])
      var p = b.len
      let u = std.rt.to_u64(v)
      let hi = (u * 205u64) >> 11u64
      let lo = u - hi * 10u64
      std.rt.store_u8(dst, p, 48u8 | std.rt.to_u8(hi))
      p = std.rt.wrapping_add(p, 1usize)
      std.rt.store_u8(dst, p, 48u8 | std.rt.to_u8(lo))
      b.len = std.rt.wrapping_add(p, 1usize)
    }
    return v
  }
  fail Err(msg: "too large")
}

fn main() io -> Unit {
  var b = Buf(data: [0u8; 32], len: 0usize)
  let r1 = encode_fast(inout b, 42) else { -1 }
  let r2 = encode_fast(inout b, 7) else { -1 }
  let r3 = encode_fast(inout b, 999) else { -1 }
  let c0 = std.rt.to_int(b.data[0usize])
  let c1 = std.rt.to_int(b.data[1usize])
  let c2 = std.rt.to_int(b.data[2usize])
  let c3 = std.rt.to_int(b.data[3usize])
  let blen = b.len
  std.io.println("{r1} {r2} {r3} {c0} {c1} {c2} {c3} {blen}")
}
"""
        )
    exe = os.path.join(td, "fails_fast")
    r = run([SWEAT, "build", src, "--release", "--strip", "--no-cache", "--verify-codegen", "-o", exe])
    assert r.returncode == 0, f"build failed:\n{r.stdout}\n{r.stderr}"
    rr = run([exe])
    assert rr.returncode == 0, rr.stderr
    assert rr.stdout == "42 7 -1 52 50 48 55 4\n", f"unexpected output: {rr.stdout!r}"
    if shutil.which("objdump"):
        od = run(["objdump", "-d", exe]).stdout
        in_fn = False
        fn_lines = []
        for line in od.splitlines():
            if "encode_fast" in line and ">:" in line:
                in_fn = True
            elif in_fn:
                if line.strip() == "":
                    break
                fn_lines.append(line)
        movzbl = [l for l in fn_lines if "movzbl" in l]
        assert len(movzbl) == 0, f"expected 0 redundant movzbl in encode_fast:\n" + "\n".join(fn_lines)
    print("  [PASS] fails-fn scratch GPR + direct addr_of lea + zero-movzx byte store verified (--verify-codegen)")


def main():
    print(f"Testing Wave 1 optimizations with {SWEAT}...")
    with tempfile.TemporaryDirectory() as td:
        test_bitwise_contract_proofs(td)
        test_contract_seeded_range_and_bounds(td)
        test_fails_scratch_and_byte_store(td)
    print("ALL Wave 1 tests PASSED!")


if __name__ == "__main__":
    main()
