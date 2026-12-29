#!/usr/bin/env python3
"""Check conditional min/max lanes, their machine comparisons and scalar fallbacks."""

import argparse
import itertools
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def shapes():
    for ty, maximum, adjusted in itertools.product(("Int", "USize"), (False, True), (False, True)):
        name = ("high" if maximum else "low") + ("_step" if adjusted else "_direct") + "_" + ty.lower()
        yield name, ty, maximum, adjusted


def generate():
    source = ["module lanes", "use std.io (println)", "use std.env (ArgView, arg_view)",
              "use std.rt (addr_of, ptr_from_int, store_u8, store_u64, syscall, to_u8, to_u64, to_usize)", ""]
    calls, expected, traps = [], [], []
    for name, ty, maximum, adjusted in shapes():
        unsigned = ty == "USize"
        suffix = "usize" if unsigned else ""
        delta = (1 if maximum else -1) if adjusted else 0
        # Mix both halves of the unsigned domain; the two carries must
        # straddle the sign bit at an exit, including on a one-trip loop.
        top = (1 << (64 if unsigned else 63)) - 1
        bottom = 0 if unsigned else -(1 << 63)
        seed = bottom if maximum else top
        bound = top if maximum else bottom
        values = [bound - delta, 7, 3, 11, 2, bound]
        index = "USize" if unsigned and adjusted else "Int"
        op = ">=" if maximum else "<="
        change = (" + " if maximum else " - ") + "1" + suffix if adjusted else ""

        def literal(value):
            if value == top or value == bottom:
                return ty + (".max" if value == top else ".min")
            return str(value) + suffix

        source.extend(("@inline(never)", f"fn {name}(n: {index}, seed: {ty}) -> {ty} {{",
                       f"  var a: [{ty}; 17] = [0{suffix}; 17]"))
        source.extend(f"  a[{i}] = {literal(x)}" for i, x in enumerate(values))
        source.extend(("  var v = seed", "  for i in n {", f"    if a[i] {op} v {{",
                       f"      v = a[i]{change}", "    }", "  }", "  v", "}", ""))
        index_suffix = "usize" if index == "USize" else ""
        for n in range(6):
            v = seed
            for value in values[:n]:
                if (value >= v if maximum else value <= v):
                    v = value + delta
            calls.append(f"{name}({n}{index_suffix}, {literal(seed)})")
            expected.append(str(v))
        if adjusted:
            traps.append((f"{name}(6{index_suffix}, {literal(seed)})", name, "v = a[i]", "overflow"))

    source.append(r'''@inline(never)
fn selected(a: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  var best = 0
  for i in a.size {
    var v = 1
    for j in i {
      if a[j] < a[i] && table[j] >= v { v = table[j] + 1 }
    }
    table[i] = v
    best max= v
  }
  best
}

@inline(never)
fn descending(a: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  var best = 0
  for i in a.size {
    var v = 1
    for j in i {
      if a[j] > a[i] && table[j] >= v { v = table[j] + 1 }
    }
    table[i] = v
    best max= v
  }
  best
}

// A hit with a value of zero must beat the negative seed, but an
// all-false vector must leave it untouched. Only the final row is read.
@inline(never)
fn latest(a: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  var last = -9
  for i in a.size {
    last = -9
    for j in i {
      if a[j] < a[i] && table[j] >= last { last = table[j] }
    }
    table[i] = i
  }
  last
}

@inline(never)
fn high_seed(a: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  var last = 65537
  for i in a.size {
    last = 65537
    for j in i {
      if a[j] > a[i] && table[j] >= last { last = table[j] + 1 }
    }
    table[i] = i
  }
  last
}

@inline(never)
fn negative_values(a: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  var last = -300
  for i in a.size {
    last = -300
    for j in i {
      if a[j] < a[i] && table[j] >= last { last = table[j] }
    }
    table[i] = i - 257
  }
  last
}

@inline(never)
fn too_wide(a: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  var best = 0
  for i in a.size {
    var v = 32767
    for j in i {
      if a[j] < a[i] && table[j] >= v { v = table[j] + 1 }
    }
    table[i] = v
    best max= v
  }
  best
}

@inline(never)
fn shifted(a: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  var best = 0
  for i in a.size {
    var v = 1
    for j in i {
      if a[j + 1] < a[i] && table[j] >= v { v = table[j] + 1 }
    }
    table[i] = v
    best max= v
  }
  best
}

fn guard_pages(original: ArgView) unsafe io {
  let mapping = syscall(9, 0, 12288, 3, 34, -1, 0)
  assert mapping > 0
  assert syscall(10, mapping, 4096, 0, 0, 0, 0) == 0
  assert syscall(10, mapping + 8192, 4096, 0, 0, 0, 0) == 0
  var view = original
  for n in 0..=256 {
    for side in 0..2 {
      let start = if side == 0 { mapping + 4096 } else { mapping + 8192 - n }
      store_u64(addr_of(view), 0usize, to_u64(start))
      store_u64(addr_of(view), 8usize, to_u64(n))
      let ptr = ptr_from_int(to_usize(start))
      for j in n { store_u8(ptr, to_usize(j), to_u8(j)) }
      assert selected(view) == n
      assert descending(view) == (if n == 0 { 0 } else { 1 })
      assert latest(view) == (if n < 2 { -9 } else { n - 2 })
      for j in n { store_u8(ptr, to_usize(j), to_u8(255 - j)) }
      assert descending(view) == n
      assert latest(view) == -9
    }
  }
  assert syscall(11, mapping, 12288, 0, 0, 0, 0) == 0
}

@inline(never)
fn predicate(n: Int) -> Int {
  var a: [Int; 17] = [5; 17]
  var b: [Int; 17] = [1; 17]
  var v = 0
  for i in n {
    if b[i + 1] > 0 && a[i] >= v { v = a[i] + 1 }
  }
  v
}

@inline(never)
fn live(n: Int) -> Int {
  var a: [Int; 17] = [1; 17]
  var v = 0
  for i in n {
    if (i == 0 || a[i - 1] != 0) && a[i] >= v { v = a[i] + 1 }
  }
  a[v] + v + n
}
''')
    calls.extend(("predicate(16)", "live(17)", "live(0)", "live(-1)"))
    expected.extend(("6", "20", "1", "0"))
    traps.extend((("predicate(17)", "predicate", "b[i + 1]", "bounds"),
                  ("live(18)", "live", "a[i] >= v", "bounds")))

    # All of these must remain sequential. In the first four, splitting
    # the carry can change a value or introduce a trap on the second trip.
    declined = {
        "larger": ("5", "7", "a[i] >= v", "a[i] + 3", "8"),
        "strict": ("Int.max - 1", "Int.max", "a[i] > v", "a[i] + 1", str(2**63 - 1)),
        "test_first": ("5", "4", "a[i] >= v && (i == 0 || b[i] * 2 > 0)", "a[i] + 1", "6"),
        "dependent": ("5", "7", "v == 0 && a[i] >= v", "a[i] + 1", "6"),
        "reverse": ("5", "7", "a[i] >= v", "3 - a[i]", "-4"),
        "opposite": ("5", "7", "a[i] >= v", "a[i] - 1", "6"),
        "other": ("5", "7", "a[i] >= v", "b[i]", str(2**63 - 1)),
        "literal": ("5", "7", "a[i] >= v", "a[i]", "7"),
        "strided": ("5", "7", "a[i] >= v", "a[i]", "5"),
        "inclusive": ("5", "7", "a[i] >= v", "a[i]", "7"),
    }
    for name, (first, second, condition, value, want) in declined.items():
        iterations = {"literal": "0..2", "strided": "0..n by 2", "inclusive": "0..=n"}.get(name, "0..n")
        other = "  var b: [Int; 17] = [Int.max; 17]" if "b[i]" in condition + value else ""
        source.append(f'''@inline(never)
fn {name}(n: Int) -> Int {{
  var a: [Int; 17] = [0; 17]
{other}
  a[0] = {first}
  a[1] = {second}
  var v = 0
  for i in {iterations} {{
    if {condition} {{ v = {value} }}
  }}
  v
}}
''')
        calls.append(f"{name}(2)")
        expected.append(want)
    source.extend(("fn main() io {", "  let input = arg_view(1usize) else { return }",
                   "  let choice = input.parse_int().unwrap_or(-1)"))
    for mode, (call, *_) in enumerate(traps, 1):
        source.append(f'  if choice == {mode} {{ println("{{{call}}}"); return }}')
    source.append('  if choice == -2 { unsafe { guard_pages(input) }; return }')
    source.append('  if choice == -1 { println("{selected(input)} {descending(input)} {latest(input)} '
                  '{too_wide(input)} {shifted(input)} {high_seed(input)} {negative_values(input)}"); return }')
    source.extend(f'  println("{{{call}}}")' for call in calls)
    source.append("}")
    return "\n".join(source) + "\n", ("\n".join(expected) + "\n").encode(), traps, set(declined)


def build(cc, src, exe, *flags):
    result = subprocess.run([cc, "build", src, "--no-cache", "--verify-codegen", "--opt-notes",
                             "--json", *flags, "-o", exe], capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, (result.stdout, result.stderr[:1500])
    rows = (json.loads(line) for line in result.stderr.splitlines() if line.startswith("{"))
    return {r["fn"]: r["reason"] for r in rows if r.get("pass") == "carry-lane" and r["status"] == "applied"}


def merge_conditions(exe):
    """Decode the compare/select/restore using the actual destination and spare."""
    dump = shutil.which("objdump") or shutil.which("llvm-objdump")
    assert dump, "objdump or llvm-objdump is required for carry proofs"
    asm = subprocess.check_output([dump, "-d", "-Mintel", "--no-show-raw-insn", exe], text=True)
    result = {}
    for name, *_ in shapes():
        match = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)
        assert match, name
        body = re.sub(r"^\s*[\da-f]+:\s*", "", match[1], flags=re.M)
        merges = re.findall(r"cmp\s+(\w+),\s*(\w+)\s+cmov([abgl])\s+\1,\s*\2\s+pop\s+\2\b", body)
        assert len(merges) == 1, (name, body)
        primary, spare, cc = merges[0]
        assert primary != spare and re.search(rf"push\s+{spare}\s+mov\s+{spare},\s*{primary}\b", body), body
        result[name] = cc
    return result


def check_masks(exe, enabled):
    dump = shutil.which("objdump") or shutil.which("llvm-objdump")
    asm = subprocess.check_output([dump, "-d", "-Mintel", "--no-show-raw-insn", exe], text=True)
    for name in ("selected", "descending", "latest", "high_seed", "negative_values", "too_wide", "shifted"):
        match = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)
        assert match, name
        body = match[1].lower().replace(" ", "").replace("\t", "")
        if not enabled or name in ("negative_values", "too_wide", "shifted"):
            assert "pmaxsw" not in body, (name, body)
            continue
        assert body.count("pmaxsw") == 5, (name, body)
        if name == "latest":
            # The negative seed is outside the narrow storage proof. Pack
            # the original Int cells only after the guarded vector loads.
            assert body.count("packssdw") == 5 and "*8]" in body, body
        else:
            # Both vector widths and the scalar tail must use the same
            # two-byte physical stride, including a zero-extending load.
            assert "packssdw" not in body, body
            m = re.search(r"movdquxmm0,xmmwordptr\[(\w+)\+\w+\*2\]", body)
            assert m, body
            base = re.escape(m.group(1))
            assert re.search(rf"movqxmm0,qwordptr\[{base}\+\w+\*2\]", body), body
            assert re.search(rf"movzx\w+,wordptr\[{base}\+\w+\*2\]", body), body
            assert re.search(rf"movwordptr\[{base}\+\w+\*2\],\w+", body), body
        assert "cmprdx,rsi" in body and "subrdx,0x7" in body, body
        assert body.count("movqxmm4,qwordptr[rdi+") == 1, body
        assert "moveax,dwordptr[rdi+" in body and "movdxmm4,eax" in body, body
        assert "pslldqxmm0,0x8" in body and "pshuflwxmm0,xmm7,0xb1" in body, body
        assert body.count("punpcklbw") == body.count("psubw") == 2, body
        greater = name in ("descending", "high_seed")
        assert ("pcmpgtwxmm4,xmm5" if greater else "pcmpgtwxmm1,xmm4") in body, body
        assert "0x4e" in body and "0xb1" in body and "0xffff" in body, body
        assert ("decrax" in body) == (name == "latest"), body


def mask_oracle(data):
    def longest(greater=False, shift=0):
        lengths = []
        for j, byte in enumerate(data):
            lengths.append(1 + max((lengths[i] for i in range(j)
                                    if (data[i + shift] > byte if greater else data[i + shift] < byte)), default=0))
        return max(lengths, default=0)

    n = longest()
    last = max((i for i, x in enumerate(data[:-1]) if x < data[-1]), default=-9)
    return (f"{n} {longest(True)} {last} {32766+n if n else 0} {longest(shift=1)} "
            f"65537 {last-257 if last >= 0 else -300}\n").encode()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    cc = ap.parse_args().compiler.resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Carry tests require x86-64 Linux")
        return
    source, expected, traps, declined = generate()
    with tempfile.TemporaryDirectory(prefix="sweat-lanes-") as td:
        src, exe = Path(td) / "lanes.swt", Path(td) / "lanes"
        src.write_text(source)
        baseline = {}
        modes = [("--no-opt",), ("-g",), ("--release", "--strip"), ("--release", "--strip", "--no-simd")]
        qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
        if qemu:
            modes.append(("--release", "--strip", "--target", "aarch64-linux"))
        for flags in modes:
            applied = build(cc, src, exe, *flags)
            arm = "--target" in flags
            if "--strip" in flags and not arm:
                assert not (declined & applied.keys()), applied
                assert {"selected", "predicate", "live"} <= applied.keys(), applied
                for name in ("selected", "descending", "latest", "high_seed"):
                    assert applied[name] == ("signed_extreme" if "--no-simd" in flags else "masked_max"), applied
                merges = merge_conditions(exe)
                for name, ty, maximum, _ in shapes():
                    assert applied[name] == ("unsigned_extreme" if ty == "USize" else "signed_extreme"), applied
                    assert merges[name] == ("ab" if ty == "USize" else "gl")[maximum], (name, merges)
            else:
                assert not applied, applied
            if not arm:
                check_masks(exe, flags == ("--release", "--strip"))
                guards = subprocess.run([exe, "-2"], capture_output=True, timeout=20)
                assert (guards.returncode, guards.stdout, guards.stderr) == (0, b"", b""), guards
                old_cpu = shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")
                if old_cpu and flags == ("--release", "--strip"):
                    subprocess.run([old_cpu, "-cpu", "qemu64", exe, "-2"], check=True, timeout=30)
            cmd = [qemu, exe] if arm else [exe]
            run = subprocess.run([*cmd, "0"], capture_output=True, timeout=15)
            assert (run.returncode, run.stdout, run.stderr) == (0, expected, b""), (flags, run, expected)
            for mode, (_, name, marker, message) in enumerate(traps, 1):
                line = source.index(marker, source.index(f"fn {name}("))
                site = f"{src}:{source.count(chr(10), 0, line) + 1}"
                p = subprocess.run([*cmd, str(mode)], capture_output=True, timeout=15)
                assert p.returncode == 101 and message.encode() in p.stderr and site.encode() in p.stderr, (flags, site, p)
                assert (p.stdout, p.stderr) == baseline.setdefault(mode, (p.stdout, p.stderr)), (flags, p)
            cases = [bytes(1 + (i * 117 + i // 7) % 255 for i in range(n))
                     for n in (*range(19), 31, 32, 33, 63, 128, 257)]
            # Include a lone hit in each half-block lane. With no hit, the
            # zero padding compares below the pivot but must not beat -9.
            for n in (12, 13, 14, 15, 16, 20):
                cases.extend(b"\xff" * i + b"\x01" + b"\xff" * (n - i - 1) + b"\x80" for i in range(n))
                cases.append(b"\xff" * n + b"\x80")
            cases.append(b"x" * 65)
            for data in cases:
                p = subprocess.run([*cmd, data], capture_output=True, timeout=15)
                assert (p.returncode, p.stdout, p.stderr) == (0, mask_oracle(data), b""), (flags, data, p)
            p = subprocess.run([*cmd, b"x" * 258], capture_output=True, timeout=15)
            line = source.index("table[i] = v", source.index("fn selected("))
            assert p.returncode == 101 and b"bounds" in p.stderr and not p.stdout, p
            assert f"selected ({src}:{source.count(chr(10), 0, line) + 1})".encode() in p.stderr, p
            print(*flags, f"passed 8 carry shapes, 10 declines, 7 exact traps and {len(cases)*7} nested scans")


if __name__ == "__main__":
    main()
