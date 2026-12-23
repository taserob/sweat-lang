#!/usr/bin/env python3
"""SWT-047/070/071: guarded subscript reads skip their redundant
bounds check on both Linux targets, while unproven forms keep the
checked path (and its trap). Covers own-length guards, fixed-array
length guards (`#arr`, `arr.len()`, literal lengths), `&&` in branch
and value position, while guards, `guard-proof` decision notes
(applied/declined with buffer, index, guard and invalidation reason,
reported separately from emitted `bounds-check` branches), and
carrying a proven bound across a direct read-only helper call.
Counts come from `--opt-notes --json` bounds-check emissions, the
same evidence sweat_bit_audit consumes."""

import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

FULL = r'''
module guarded_full

@inline(never) fn g_call(ref xs: List[Int], i: USize) -> Int {
  if i < xs.len() { xs[i] + xs[i] } else { 0 }
}
@inline(never) fn g_hash(ref xs: List[Int], i: USize) -> Int {
  if i < #xs { xs[i] + xs[i] } else { 0 }
}
@inline(never) fn g_prop(ref xs: List[Int], i: USize) -> Int {
  if i < xs.len { xs[i] } else { 0 }
}
@inline(never) fn g_gt(ref xs: List[Int], i: USize) -> Int {
  if xs.len() > i { xs[i] } else { 0 }
}
@inline(never) fn g_local(i: USize) -> Int {
  let xs: List[Int] = [10, 20, 30]
  if i < xs.len() { xs[i] + xs[i] } else { 0 }
}
@inline(never) fn g_and(ref xs: List[Int], i: USize) -> Int {
  if i < xs.len() && xs[i] > 0 { xs[i] } else { 0 }
}
@inline(never) fn n_unguarded(ref xs: List[Int], i: USize) -> Int { xs[i] + xs[i] }
@inline(never) fn n_other_buf(ref xs: List[Int], ref ys: List[Int], i: USize) -> Int {
  if i < xs.len() { ys[i] } else { 0 }
}
@inline(never) fn n_other_idx(ref xs: List[Int], i: USize, j: USize) -> Int {
  if i < xs.len() { xs[j] } else { 0 }
}
@inline(never) fn n_mut_buf(i: USize) -> Int {
  var xs: List[Int] = [5, 6, 7]
  if i < xs.len() { xs.push(99); xs[i] } else { 0 }
}
@inline(never) fn n_mut_idx(ref xs: List[Int], i0: USize) -> Int {
  var i = i0
  if i < xs.len() { i += 1usize; xs[i] } else { 0 }
}
@inline(never) fn n_write(inout xs: List[Int], i: USize) {
  if i < xs.len() { xs[i] = 42 }
}
@inline(never) fn n_le(ref xs: List[Int], i: USize) -> Int {
  if i <= xs.len() { xs[i] } else { 0 }
}
@inline(never) fn n_else(ref xs: List[Int], i: USize) -> Int {
  if i < xs.len() { 1 } else { xs[i] }
}
@inline(never) fn g_fixed_hash(ref xs: [Int; 3], i: USize) -> Int {
  if i < #xs { xs[i] + xs[i] } else { 0 }
}
@inline(never) fn g_fixed_len(ref xs: [Int; 3], i: USize) -> Int {
  if i < xs.len() { xs[i] } else { 0 }
}
@inline(never) fn g_fixed_gt(ref xs: [Int; 3], i: USize) -> Int {
  if #xs > i { xs[i] } else { 0 }
}
@inline(never) fn g_fixed_short(ref xs: [Int; 3], i: USize) -> Int {
  if i < 2usize { xs[i] } else { 0 }
}
@inline(never) fn n_fixed_wrong_len(ref ys: [Int; 4], ref xs: [Int; 3], i: USize) -> Int {
  if i < #ys { xs[i] } else { 0 }
}
@inline(never) fn g_and_value(ref xs: List[Int], i: USize) -> Bool { i < xs.len() && xs[i] > 0 }
@inline(never) fn g_while_break(ref xs: List[Int], i: USize) -> Int {
  var t = 0
  while i < xs.len() { t += xs[i]; break }
  t
}
fn main() io {
  let xs: List[Int] = [1, 2, 3]
  let ys: List[Int] = [9, 8, 7, 6]
  var ws: List[Int] = [4, 5, 6]
  n_write(inout ws, 1usize)
  var total = g_call(xs, 1usize) + g_hash(xs, 2usize) + g_prop(xs, 0usize) + g_gt(xs, 1usize)
  total += g_local(2usize) + g_and(xs, 2usize) + n_unguarded(xs, 0usize) + n_other_buf(xs, ys, 3usize)
  total += n_other_idx(xs, 0usize, 2usize) + n_mut_buf(1usize) + n_mut_idx(xs, 0usize) + ws[1] + n_le(xs, 1usize) + n_else(xs, 0usize)
  let arr: [Int; 3] = [4, 5, 6]
  let arr4: [Int; 4] = [7, 8, 9, 10]
  total += g_fixed_hash(arr, 1usize) + g_fixed_len(arr, 2usize) + g_fixed_gt(arr, 0usize) + g_fixed_short(arr, 1usize)
  total += n_fixed_wrong_len(arr4, arr, 1usize) + g_while_break(xs, 2usize)
  if g_and_value(xs, 1usize) { total += 100 }
  print("total={total}\n")
}
'''

ZERO_FNS = (
    "g_call", "g_hash", "g_prop", "g_gt", "g_local",
    "g_fixed_hash", "g_fixed_len", "g_fixed_gt", "g_fixed_short",
    "g_and_value", "g_while_break",
)
CHECKED_FNS = (
    "n_unguarded", "n_other_buf", "n_other_idx", "n_mut_buf",
    "n_mut_idx", "n_write", "n_le", "n_else", "n_fixed_wrong_len",
)

UNSAFE_SRC = r'''
module guarded_unsafe
@inline(never) fn unsafe_guarded(ref xs: List[Int], i: USize) -> Int {
  if i < xs.len() { unsafe { xs[i] } } else { 0 }
}
fn main() io {
  let xs: List[Int] = [4, 5, 6]
  let v = unsafe_guarded(xs, 1usize)
  print("v={v}\n")
}
'''

TRAP_UNGUARDED = r'''
module trap_unguarded
@inline(never) fn unguarded(ref xs: List[Int], i: USize) -> Int { xs[i] }
fn main() io {
  let xs: List[Int] = [1, 2, 3]
  let v = unguarded(xs, 3usize)
  print("v={v}\n")
}
'''

TRAP_SHORTENED = r'''
module trap_shortened
@inline(never) fn shortened(i: USize) -> Int {
  var xs: List[Int] = [1, 2, 3]
  if i < xs.len() {
    xs.truncate(0usize)
    let first = xs[i]
    first + xs[0usize]
  } else { 0 }
}
fn main() io {
  let v = shortened(1usize)
  print("v={v}\n")
}
'''

GUARDED_ELSE = r'''
module guarded_else
@inline(never) fn guarded(ref xs: List[Int], i: USize) -> Int {
  if i < xs.len() { xs[i] } else { -1 }
}
fn main() io {
  let xs: List[Int] = [1, 2, 3]
  let v = guarded(xs, 3usize) + guarded(xs, 2usize)
  print("v={v}\n")
}
'''


HELPER_OK = r'''
module helper_ok
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] + xs[i] }
fn use_if(ref xs: List[Int], i: USize) -> Int {
  if i < xs.len() { read_at(xs, i) } else { 0 }
}
fn use_and(ref xs: List[Int], i: USize) -> Int {
  if i < xs.len() && i >= 0usize { read_at(xs, i) } else { 0 }
}
fn use_early(ref xs: List[Int], i: USize) -> Int {
  if i >= xs.len() { return 0 }
  read_at(xs, i)
}
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  let t = use_if(xs, 1usize) + use_and(xs, 2usize) + use_early(xs, 0usize) + use_if(xs, 9usize)
  print("t={t}\n")
}
'''

HELPER_FIXED_OK = r'''
module helper_fixed_ok
@inline(never) fn read_fixed(ref xs: [Int; 3], i: USize) -> Int { xs[i] }
fn use_it(ref xs: [Int; 3], i: USize) -> Int {
  if i < #xs { read_fixed(xs, i) } else { 0 }
}
fn main() io {
  let xs: [Int; 3] = [10, 20, 30]
  let t = use_it(xs, 2usize) + use_it(xs, 7usize)
  print("t={t}\n")
}
'''

# Each negative keeps the helper's own bounds check on both targets.
HELPER_NEGATIVES = {
    "unguarded_call": r'''
module h_unguarded_call
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  var t = read_at(xs, 0usize)
  if 1usize < xs.len() { t += read_at(xs, 1usize) }
  print("t={t}\n")
}
''',
    "mismatch_buffer": r'''
module h_mismatch_buffer
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  let ys: List[Int] = [1]
  var t = 0
  if 1usize < xs.len() { t += read_at(ys, 1usize) }
  print("t={t}\n")
}
''',
    "mismatch_index": r'''
module h_mismatch_index
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
fn use_it(ref xs: List[Int], i: USize, j: USize) -> Int {
  if i < xs.len() { read_at(xs, j) } else { 0 }
}
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  let t = use_it(xs, 0usize, 2usize)
  print("t={t}\n")
}
''',
    "pub_helper": r'''
module h_pub_helper
@inline(never) pub fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  var t = 0
  if 1usize < xs.len() { t += read_at(xs, 1usize) }
  print("t={t}\n")
}
''',
    "inout_helper": r'''
module h_inout_helper
@inline(never) fn read_evil(ref xs: List[Int], inout ys: List[Int], i: USize) -> Int { ys.push(9); xs[i] }
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  var ys: List[Int] = [1, 2]
  var t = 0
  if 1usize < xs.len() { t += read_evil(xs, inout ys, 1usize) }
  print("t={t}\n")
}
''',
    "mutating_region": r'''
module h_mutating_region
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
fn shorten(inout ys: List[Int]) { ys.truncate(0usize) }
fn main() io {
  var xs: List[Int] = [10, 20, 30]
  var t = 0
  if 1usize < xs.len() { shorten(inout xs); t += read_at(xs, 1usize) }
  print("t={t}\n")
}
''',
    "unknown_call": r'''
module h_unknown_call
use std.io (println)
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
@inline(never) fn touch(ref xs: List[Int]) io -> Int {
  println("tick")
  if xs.len() > 0usize { 1 } else { 0 }
}
fn use_it(ref xs: List[Int], i: USize) io -> Int {
  if i < xs.len() { let dummy = touch(xs); read_at(xs, i) + dummy } else { 0 }
}
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  let t = use_it(xs, 1usize)
  print("t={t}\n")
}
''',
    "callback": r'''
module h_callback
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
fn apply_it(f: fn(List[Int], USize) -> Int, ref xs: List[Int], i: USize) -> Int { f(xs, i) }
fn use_it(ref xs: List[Int], i: USize) -> Int {
  if i < xs.len() { apply_it(read_at, xs, i) } else { 0 }
}
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  let t = use_it(xs, 1usize)
  print("t={t}\n")
}
''',
    # Conjuncts evaluated after the guard comparison run before the
    # guarded body / right operand, so a mutation there invalidates
    # the proof even though the body itself is untouched.
    "cond_shorten_buffer": r'''
module h_cond_shorten_buffer
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
@inline(never) fn shorten(inout ys: List[Int]) -> Bool { ys.truncate(0usize); true }
fn use_it(inout xs: List[Int], i: USize) -> Int {
  if i < xs.len() && shorten(inout xs) { read_at(xs, i) } else { 0 }
}
fn main() io {
  var xs: List[Int] = [10, 20, 30]
  let v = use_it(inout xs, 1usize)
  print("v={v}\n")
}
''',
    "cond_bump_index": r'''
module h_cond_bump_index
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
@inline(never) fn bump(inout j: USize) -> Bool { j += 10usize; true }
fn use_it(ref xs: List[Int], i0: USize) -> Int {
  var i = i0
  if i < xs.len() && bump(inout i) { read_at(xs, i) } else { 0 }
}
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  let v = use_it(xs, 1usize)
  print("v={v}\n")
}
''',
    "cond_and_value": r'''
module h_cond_and_value
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
@inline(never) fn shorten(inout ys: List[Int]) -> Bool { ys.truncate(0usize); true }
fn use_it(inout xs: List[Int], i: USize) -> Int {
  let ok = i < xs.len() && shorten(inout xs) && read_at(xs, i) > 0
  if ok { 42 } else { 0 }
}
fn main() io {
  var xs: List[Int] = [10, 20, 30]
  let v = use_it(inout xs, 1usize)
  print("v={v}\n")
}
''',
    "while_cond_shorten": r'''
module h_while_cond_shorten
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
@inline(never) fn shorten(inout ys: List[Int]) -> Bool { ys.truncate(0usize); true }
fn use_it(inout xs: List[Int], i: USize) -> Int {
  var t = 0
  while i < xs.len() && shorten(inout xs) { t += read_at(xs, i); break }
  t
}
fn main() io {
  var xs: List[Int] = [10, 20, 30]
  let v = use_it(inout xs, 1usize)
  print("v={v}\n")
}
''',
    "early_not_cond_shorten": r'''
module h_early_not_cond_shorten
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
@inline(never) fn shorten(inout ys: List[Int]) -> Bool { ys.truncate(0usize); true }
fn use_it(inout xs: List[Int], i: USize) -> Int {
  if !(i < xs.len() && shorten(inout xs)) { return 0 }
  read_at(xs, i)
}
fn main() io {
  var xs: List[Int] = [10, 20, 30]
  let v = use_it(inout xs, 1usize)
  print("v={v}\n")
}
''',
    "cond_match_scrutinee": r'''
module h_cond_match_scrutinee
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
@inline(never) fn shorten(inout ys: List[Int]) -> Bool { ys.truncate(0usize); true }
fn use_it(inout xs: List[Int], i: USize) -> Int {
  if i < xs.len() && match shorten(inout xs) { true { true } false { false } } { read_at(xs, i) } else { 0 }
}
fn main() io {
  var xs: List[Int] = [10, 20, 30]
  let v = use_it(inout xs, 1usize)
  print("v={v}\n")
}
''',
    "fixed_cond_bump": r'''
module h_fixed_cond_bump
@inline(never) fn read_fixed(ref xs: [Int; 3], i: USize) -> Int { xs[i] }
@inline(never) fn bump(inout j: USize) -> Bool { j += 5usize; true }
fn use_it(ref xs: [Int; 3], i0: USize) -> Int {
  var i = i0
  if i < 2usize && bump(inout i) { read_fixed(xs, i) } else { 0 }
}
fn main() io {
  let xs: [Int; 3] = [10, 20, 30]
  let v = use_it(xs, 1usize)
  print("v={v}\n")
}
''',
}

TRAP_FIRST_FAILING = r'''
module trap_first
@inline(never) fn two_reads(ref xs: List[Int], ref ys: List[Int], i: USize) -> Int {
  if i < xs.len() { xs[i] + ys[i] } else { 0 }
}
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  let ys: List[Int] = [1]
  let v = two_reads(xs, ys, 2usize)
  print("v={v}\n")
}
'''

TRAP_HELPER_BARE = r'''
module trap_helper_bare
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  let v = read_at(xs, 3usize)
  print("v={v}\n")
}
'''


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=300)


def require_ok(result, what):
    assert result.returncode == 0, f"{what}\nstdout={result.stdout}\nstderr={result.stderr}"


def bounds_counts(stderr, src):
    counts = collections.Counter()
    for line in stderr.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        note = json.loads(line)
        if note.get("pass") != "bounds-check":
            continue
        if Path(note.get("evidence", {}).get("file", "")) == src:
            counts[note.get("fn")] += 1
    return counts


def guard_notes(stderr, src):
    notes = []
    for line in stderr.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        note = json.loads(line)
        if note.get("pass") != "guard-proof":
            continue
        if Path(note.get("evidence", {}).get("file", "")) == src:
            notes.append(note)
    return notes


def guard_reasons(notes, fn):
    return {(n.get("status"), n.get("reason")) for n in notes if n.get("fn") == fn}


def build(compiler, src, out, target, notes=False, release=True):
    cmd = [compiler, "build", str(src), "--no-cache", "--target", target, "-o", str(out)]
    cmd.append("--release" if release else "--no-opt")
    if notes:
        cmd += ["--opt-notes", "--json"]
    result = run(cmd)
    require_ok(result, f"build {src.name} for {target}")
    return result


def run_bin(path, target):
    if target == "aarch64-linux":
        if QEMU is None:
            return None
        result = run([QEMU, str(path)])
    else:
        result = run([str(path)])
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = parser.parse_args()
    compiler = str(Path(args.compiler).resolve())
    if not os.path.exists(compiler):
        raise SystemExit(f"compiler not found: {compiler}")

    with tempfile.TemporaryDirectory(prefix="sweat-guarded-index-") as tmp:
        tmpdir = Path(tmp)

        src = tmpdir / "full.swt"
        src.write_text(FULL)
        outputs = {}
        for target in ("x86_64-linux", "aarch64-linux"):
            out = tmpdir / f"full_{target}"
            noted = build(compiler, src, out, target, notes=True)
            counts = bounds_counts(noted.stderr, src)
            for fn in ZERO_FNS:
                assert counts[fn] == 0, (target, fn, dict(counts))
            for fn in CHECKED_FNS:
                assert counts[fn] >= 1, (target, fn, dict(counts))
            # SWT-070: the `&&` right-operand read and the body read are
            # both proven on both targets (x86-64 matches AArch64 now).
            assert counts["g_and"] == 0, (target, dict(counts))
            # Guard-proof decisions are reported separately from the
            # emitted bounds-check branches counted above.
            notes = guard_notes(noted.stderr, src)
            assert ("applied", "own_length_guard") in guard_reasons(notes, "g_call"), (target, guard_reasons(notes, "g_call"))
            assert ("applied", "fixed_length_guard") in guard_reasons(notes, "g_fixed_hash"), (target, guard_reasons(notes, "g_fixed_hash"))
            assert ("applied", "own_length_guard") in guard_reasons(notes, "g_and_value"), (target, guard_reasons(notes, "g_and_value"))
            assert ("applied", "own_length_guard") in guard_reasons(notes, "g_while_break"), (target, guard_reasons(notes, "g_while_break"))
            assert ("declined", "guard_other_buffer") in guard_reasons(notes, "n_other_buf"), (target, guard_reasons(notes, "n_other_buf"))
            assert ("declined", "guard_other_index") in guard_reasons(notes, "n_other_idx"), (target, guard_reasons(notes, "n_other_idx"))
            assert ("declined", "element_write") in guard_reasons(notes, "n_write"), (target, guard_reasons(notes, "n_write"))
            assert guard_reasons(notes, "n_mut_buf") & {
                ("declined", "buffer_unstable"),
                ("declined", "guard_body_mutates_buffer"),
            }, (target, guard_reasons(notes, "n_mut_buf"))
            assert ("declined", "guard_fixed_length_mismatch") in guard_reasons(notes, "n_fixed_wrong_len"), (target, guard_reasons(notes, "n_fixed_wrong_len"))
            applied = [n for n in notes if n.get("fn") == "g_call" and n.get("status") == "applied"]
            assert applied and applied[0]["evidence"]["buffer"] == "xs" and applied[0]["evidence"]["index"] == "i", (target, applied[:1])
            # Notes must not change the emitted binary.
            plain = tmpdir / f"full_plain_{target}"
            build(compiler, src, plain, target)
            assert plain.read_bytes() == out.read_bytes(), target
            result = run_bin(out, target)
            if result is None:
                print(f"   OK: {target} notes verified (QEMU unavailable, run skipped)")
            else:
                require_ok(result, f"run full on {target}")
                outputs[target] = result.stdout
                assert result.stdout.strip() == "total=267", (target, result.stdout)
            print(f"   OK: {target} zero-check guards, retained checks, output")

        # Scalar (--no-opt) fallback produces the same result on the host.
        host = "aarch64-linux" if os.uname().machine in ("aarch64", "arm64") else "x86_64-linux"
        scalar_out = tmpdir / "full_scalar"
        build(compiler, src, scalar_out, host, release=False)
        result = run_bin(scalar_out, host)
        if result is not None:
            require_ok(result, "run full --no-opt")
            assert result.stdout.strip() == "total=267", result.stdout
            print("   OK: --no-opt scalar fallback output matches")

        # An unsafe region never receives the elision.
        uns = tmpdir / "unsafe.swt"
        uns.write_text(UNSAFE_SRC)
        for target in ("x86_64-linux", "aarch64-linux"):
            out = tmpdir / f"unsafe_{target}"
            noted = build(compiler, uns, out, target, notes=True)
            counts = bounds_counts(noted.stderr, uns)
            assert counts["unsafe_guarded"] >= 1, (target, dict(counts))
            assert ("declined", "guard_body_unsafe") in guard_reasons(guard_notes(noted.stderr, uns), "unsafe_guarded"), target
        print("   OK: unsafe body retains its bounds check")

        # Traps: the retained check still fires first, at its own site.
        trap_specs = [
            ("unguarded", TRAP_UNGUARDED, "unguarded"),
            ("shortened", TRAP_SHORTENED, "shortened"),
        ]
        for name, text, fn in trap_specs:
            tsrc = tmpdir / f"trap_{name}.swt"
            tsrc.write_text(text)
            line = next(i for i, s in enumerate(text.splitlines(), 1) if "xs[i]" in s)
            for target in ("x86_64-linux", "aarch64-linux"):
                out = tmpdir / f"trap_{name}_{target}"
                noted = build(compiler, tsrc, out, target, notes=True)
                counts = bounds_counts(noted.stderr, tsrc)
                assert counts[fn] >= 1, (name, target, dict(counts))
                result = run_bin(out, target)
                if result is None:
                    continue
                assert result.returncode == 101 and not result.stdout, (name, target, result)
                panic = result.stderr.splitlines()[0]
                assert panic.startswith("panic: index out of bounds at "), (name, target, panic)
                assert panic.endswith(f"{tsrc.name}:{line} in {fn}"), (name, target, panic)
                scalar = tmpdir / f"trap_{name}_{target}_scalar"
                build(compiler, tsrc, scalar, target, release=False)
                ref = run_bin(scalar, target)
                assert (result.returncode, result.stdout, result.stderr) == (
                    ref.returncode, ref.stdout, ref.stderr), (name, target, result, ref)
            print(f"   OK: trap_{name} still panics out of bounds")

        # A false guard takes the else arm instead of trapping.
        gsrc = tmpdir / "guarded_else.swt"
        gsrc.write_text(GUARDED_ELSE)
        for target in ("x86_64-linux", "aarch64-linux"):
            out = tmpdir / f"guarded_else_{target}"
            build(compiler, gsrc, out, target)
            result = run_bin(out, target)
            if result is None:
                continue
            require_ok(result, f"run guarded_else on {target}")
            assert result.stdout.strip() == "v=2", (target, result.stdout)
        print("   OK: false guard returns the else value on both targets")

        # SWT-071: a proven bound is carried across a direct,
        # read-only helper call on both targets; the helper's own
        # subscript check is gone while trap behavior is unchanged.
        hsrc = tmpdir / "helper_ok.swt"
        hsrc.write_text(HELPER_OK)
        for target in ("x86_64-linux", "aarch64-linux"):
            out = tmpdir / f"helper_ok_{target}"
            noted = build(compiler, hsrc, out, target, notes=True)
            counts = bounds_counts(noted.stderr, hsrc)
            assert counts["read_at"] == 0, (target, dict(counts))
            assert ("applied", "helper_all_calls_guarded") in guard_reasons(guard_notes(noted.stderr, hsrc), "read_at"), target
            result = run_bin(out, target)
            if result is not None:
                require_ok(result, f"run helper_ok on {target}")
                assert result.stdout.strip() == "t=120", (target, result.stdout)
        print("   OK: helper bound carried across if/&&/early-exit calls on both targets")

        # Assembly: the proven single-read helper has no compare or
        # panic branch; the retained (unguarded-call) helper keeps both.
        asrc = tmpdir / "helper_asm.swt"
        asrc.write_text(r'''
module helper_asm
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int { xs[i] }
fn use_it(ref xs: List[Int], i: USize) -> Int {
  if i < xs.len() { read_at(xs, i) } else { 0 }
}
fn main() io {
  let xs: List[Int] = [10, 20, 30]
  let t = use_it(xs, 1usize)
  print("t={t}\n")
}
''')
        bsrc = tmpdir / "helper_asm_bare.swt"
        bsrc.write_text(TRAP_HELPER_BARE)
        for target in ("x86_64-linux", "aarch64-linux"):
            asm = run([compiler, "asm", str(asrc), "--fn", "read_at", "--release", "--target", target])
            require_ok(asm, f"asm helper_ok on {target}")
            assert "cmp" not in asm.stdout and "_SW_panic_bt" not in asm.stdout, (target, asm.stdout[-500:])
            bare = run([compiler, "asm", str(bsrc), "--fn", "read_at", "--release", "--target", target])
            require_ok(bare, f"asm helper_bare on {target}")
            assert "cmp" in bare.stdout and "_SW_panic_bt" in bare.stdout, (target, bare.stdout[-500:])
        print("   OK: helper assembly verified on both targets")

        # --no-opt retains the check (and the same output).
        scalar_out = tmpdir / "helper_ok_scalar"
        noted = build(compiler, hsrc, scalar_out, host, notes=True, release=False)
        assert bounds_counts(noted.stderr, hsrc)["read_at"] >= 1, dict(bounds_counts(noted.stderr, hsrc))
        result = run_bin(scalar_out, host)
        if result is not None:
            require_ok(result, "run helper_ok --no-opt")
            assert result.stdout.strip() == "t=120", result.stdout
        print("   OK: --no-opt helper retains its check with identical output")

        # Fixed-array helper: the literal-length bound carries too.
        fsrc = tmpdir / "helper_fixed_ok.swt"
        fsrc.write_text(HELPER_FIXED_OK)
        for target in ("x86_64-linux", "aarch64-linux"):
            out = tmpdir / f"helper_fixed_{target}"
            noted = build(compiler, fsrc, out, target, notes=True)
            assert bounds_counts(noted.stderr, fsrc)["read_fixed"] == 0, (target, dict(bounds_counts(noted.stderr, fsrc)))
            assert ("applied", "fixed_length_guard") in guard_reasons(guard_notes(noted.stderr, fsrc), "read_fixed"), target
            result = run_bin(out, target)
            if result is not None:
                require_ok(result, f"run helper_fixed on {target}")
                assert result.stdout.strip() == "t=30", (target, result.stdout)
        print("   OK: fixed-length helper bound carried on both targets")

        # Every unproven helper shape retains its check everywhere.
        for name, text in HELPER_NEGATIVES.items():
            nsrc = tmpdir / f"helper_neg_{name}.swt"
            nsrc.write_text(text)
            helper_fn = {"inout_helper": "read_evil", "fixed_cond_bump": "read_fixed"}.get(name, "read_at")
            for target in ("x86_64-linux", "aarch64-linux"):
                out = tmpdir / f"helper_neg_{name}_{target}"
                noted = build(compiler, nsrc, out, target, notes=True)
                assert bounds_counts(noted.stderr, nsrc)[helper_fn] >= 1, (name, target, dict(bounds_counts(noted.stderr, nsrc)))
            print(f"   OK: helper negative {name} retains its check on both targets")

        # Trap parity: the first failing read is the retained ys read,
        # at its own line, while the guarded xs read stays elided.
        tsrc = tmpdir / "trap_first.swt"
        tsrc.write_text(TRAP_FIRST_FAILING)
        ys_line = next(i + 1 for i, l in enumerate(TRAP_FIRST_FAILING.splitlines()) if "ys[i]" in l)
        for target in ("x86_64-linux", "aarch64-linux"):
            out = tmpdir / f"trap_first_{target}"
            noted = build(compiler, tsrc, out, target, notes=True)
            assert bounds_counts(noted.stderr, tsrc)["two_reads"] == 1, (target, dict(bounds_counts(noted.stderr, tsrc)))
            result = run_bin(out, target)
            if result is not None:
                assert result.returncode != 0, (target, result.stdout)
                assert "index out of bounds" in result.stderr, (target, result.stderr)
                assert f":{ys_line} in two_reads" in result.stderr, (target, ys_line, result.stderr)
        print("   OK: first failing read traps at its own line on both targets")

        # A bare helper call keeps its trap at the helper's read site.
        tsrc = tmpdir / "trap_helper_bare.swt"
        tsrc.write_text(TRAP_HELPER_BARE)
        read_line = next(i + 1 for i, l in enumerate(TRAP_HELPER_BARE.splitlines()) if "xs[i]" in l)
        for target in ("x86_64-linux", "aarch64-linux"):
            out = tmpdir / f"trap_helper_bare_{target}"
            build(compiler, tsrc, out, target)
            result = run_bin(out, target)
            if result is not None:
                assert result.returncode != 0, (target, result.stdout)
                assert "index out of bounds" in result.stderr, (target, result.stderr)
                assert f":{read_line} in read_at" in result.stderr, (target, read_line, result.stderr)
        print("   OK: bare helper call traps at the helper read on both targets")

    print("ALL guarded_index tests PASSED!")


if __name__ == "__main__":
    main()
