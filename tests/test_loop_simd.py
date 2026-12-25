"""Check x86-64 predicate batches and AArch64 floating-point loop reductions."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HEADER = """@forbid(unsafe)
module predicates
use std.io (println)
use std.rt (to_f64)
"""

SOURCE = HEADER + """
fn high(x: F64, limit: F64) -> Int {
  var state = x
  for _ in 0..5 {
    let next = 1.0 - state * 0.5
    state = next
    if state > limit { return 1 }
  }
  0
}

fn count(n: Int, cutoff: F64) -> Int {
  var hits = 4
  for i in 0..n {
    let sample = to_f64(i) / 8.0
    hits += high(sample, cutoff)
  }
  hits
}

fn low(x: F64) -> Int {
  var state = x
  for _ in 0..3 {
    state = state - 1.0
    if state <= 11.0 { return 0 }
  }
  1
}

fn pack(n: Int) -> Int {
  var bits = 3
  for i in 0..n {
    bits = (bits << 1) | low(to_f64(i))
  }
  bits
}

fn grouped(n: Int) -> (Int, Int) {
  var bits = 2
  var total = 9
  for i in 0..n {
    let q = to_f64(i) / 4.0
    bits = (bits << 1) + high(q, 1.25)
    if i % 16 == 15 {
      total += bits
      bits = 0
    }
  }
  (total, bits)
}

fn ordered(x: F64) -> Int {
  var y = x
  for _ in 0..4 {
    y = y / y
    if y >= 1.0 { return 1 }
  }
  0
}

fn nonzero(n: Int) -> Int {
  var hits = 0
  for i in 0..n {
    hits += ordered(to_f64(i) - 4.0)
  }
  hits
}

fn main() io {
  for n in -2..138 {
    let a = count(n, 0.75)
    let b = pack(n)
    let (c, d) = grouped(n)
    let e = nonzero(n)
    println("{a} {b} {c} {d} {e}")
  }
}
"""

TRAP = HEADER + """
fn yes(x: F64) -> Int {
  var t = x
  for _ in 0..3 {
    t = t + 1.0
    if t < 100.0 { return 1 }
  }
  0
}
fn main() io {
  var hits = Int.max - 10
  for i in 0..19 {
    hits += yes(to_f64(i))
  }
  println("{hits}")
}
"""


def high(value, limit):
    for _ in range(5):
        value = 1 - value * 0.5
        if value > limit:
            return 1
    return 0


def expected(n):
    hits = sum(high(i / 8, 0.75) for i in range(n)) + 4
    word, bits, total = 3, 2, 9
    for i in range(n):
        word = (word << 1) | int(i > 14)
        bits = (bits << 1) + high(i / 4, 1.25)
        if i % 16 == 15:
            total += bits
            bits = 0
    signed = (word + 2**63) % 2**64 - 2**63
    nonzero = max(0, n) - int(n > 4)
    return f"{hits} {signed} {total} {bits} {nonzero}"


def run(compiler, root, source, flags, vectors, expected_lines, trap=None):
    src, exe = root / "main.swt", root / "predicates"
    src.write_text(source)
    subprocess.run([compiler, "build", src, "--no-cache", "--release", "--strip", "--human",
                    *flags, "-o", exe], check=True, timeout=30)
    asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=20)
    for op in ("vmovmskpd", "kmovw"):
        assert len(re.findall(rf"\b{op}\b", asm)) == vectors, (op, flags, vectors)
    commands = [[exe]]
    qemu = shutil.which("qemu-x86_64-static") or shutil.which("qemu-x86_64")
    if qemu and vectors:
        commands += [[qemu, "-cpu", cpu, exe] for cpu in ("Haswell-v4", "Nehalem")]
    for command in commands:
        result = subprocess.run(command, timeout=30, capture_output=True, text=True)
        if trap:
            assert result.returncode == 101 and trap in result.stderr, (command, result)
        else:
            assert result.returncode == 0, (command, result)
            got = result.stdout.splitlines()
            assert len(got) == len(expected_lines), (command, len(got))
            for n, (actual, want) in enumerate(zip(got, expected_lines), -2):
                assert actual == want, (command, n, actual, want)


REDUCTIONS = """@forbid(unsafe)
module reductions
struct Point { x: F64, y: F64 }
var hits: Int = 7
var total: F32 = 5.0f32

@inline(never)
fn check_storage(ref xs: List[F32], ref ys: List[F64], ref pts: List[Point], ref flags: List[U8]) {
  @align(64)
  var sum = 7.0
  @align(64)
  var squares = 3.0
  for i in 0usize..xs.len() { total += xs[i] }
  for i in 0usize..ys.len() { sum += ys[i] }
  for i in 0usize..flags.len() { if flags[i] != 0u8 { hits += 1 } }
  var j = 0usize
  while j < pts.len() {
    squares += pts[j].x * pts[j].x + pts[j].y * pts[j].y
    j += 1usize
  }
  assert total == 79.0f32 && sum == -104.0 && hits == 308 && squares == 484.0
}

@inline(never)
fn check(ref a: List[F32], ref b: List[F64], ref c: List[F64], start: USize, end: USize) {
  var i = start
  var sum = 5.0f32
  while i < end {
    sum += a[i]
    i += 1usize
  }
  var j = start
  var dot = 7.0
  while j < end {
    dot += b[j] * c[j]
    j += 1usize
  }
  var s = 5.0f32
  var d = 7.0
  for k in start..end {
    s += a[k]
    d += b[k] * c[k]
  }
  let stop = if start < end { end } else { start }
  assert i == stop && j == stop && sum == s && dot == d
}
fn main() {
  let a = List.filled(37usize, 2.0f32)
  let b = List.filled(37usize, -3.0)
  let c = List.filled(37usize, 4.0)
  let pts = List.filled(37usize, Point(x: 2.0, y: 3.0))
  let flags = List.filled(301usize, 1u8)
  check_storage(a, b, pts, flags)
  for start in [0usize, 1usize, 7usize, 37usize] {
    for end in 0usize..38usize { check(a, b, c, start, end) }
  }
}
"""


def check_reductions(compiler, root):
    src, exe = root / "reductions.swt", root / "reductions"
    src.write_text(REDUCTIONS)
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    dump = shutil.which("llvm-objdump") or shutil.which("aarch64-linux-gnu-objdump")
    for flags, vector in (([], False), (["--fast-math"], True), (["--fast-math", "--no-simd"], False)):
        build = [compiler, "build", src, "--release", "--strip", "--no-cache", "--human", *flags, "-o", exe]
        subprocess.run(build, check=True, timeout=30)
        subprocess.run([exe], check=True, timeout=30)
        subprocess.run([*build, "--target", "aarch64"], check=True, timeout=30)
        if dump:
            asm = subprocess.check_output([dump, "-d", exe], text=True, timeout=20)
            for op in (r"\bfadd\s+v\d+\.4s", r"\bfmla\s+v\d+\.2d"):
                assert bool(re.search(op, asm)) == vector, (op, flags)
        if qemu:
            subprocess.run([qemu, exe], check=True, timeout=30)


def check_signed_scan(compiler, root):
    # Force the signed size to Int.min. The unsigned distance from the
    # second start to the raw count is 16, but both ranges are empty.
    src, exe = root / "empty.swt", root / "empty"
    src.write_text("""module empty
use std.env (ArgView, arg_view)
use std.rt (addr_of, store_u64)
@inline(never)
fn sum(view: ArgView) -> Int {
  unsafe { store_u64(addr_of(view), 8usize, 0x8000000000000000u64) }
  var a = 0
  for i in 0..view.size { a += view[i] }
  var b = 0
  for i in 9223372036854775792..view.size { b += view[i] }
  a + b
}
fn main() io { assert sum(arg_view(0usize) else panic("argv")) == 0 }
""")
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    for arch, prefix in (("x86_64-linux", []), ("aarch64-linux", [qemu])):
        for mode in ("--release", "--no-opt"):
            subprocess.run([compiler, "build", src, mode, "--strip", "--no-cache", "--human",
                            "--target", arch, "-o", exe], check=True, timeout=30)
            if None not in prefix:
                subprocess.run([*prefix, exe], check=True, timeout=10)


def check_saved_lengths(compiler, root):
    # Only an unchanged local and an unchanged header can stand in for a
    # length read. In particular, writes through raw pointers and borrowed
    # arguments need not appear as assignments in the caller.
    src, exe = root / "lengths.swt", root / "lengths"
    changes = {
        "grow": "n += 1",
        "alias": "unsafe { store_u64(addr_of(n), 0usize, to_u64(n) + 1u64) }",
        "header": "unsafe { store_u64(addr_of(s), 8usize, 0u64) }",
        "borrow_n": "grow_by_ref(n)",
        "borrow_s": "shrink_by_ref(s)",
    }
    text = """module lengths
use std.env (ArgView, arg_view, arg_count)
use std.rt (to_int, to_u64, addr_of, store_u64)
fn grow_by_ref(ref n: Int) { unsafe { store_u64(addr_of(n), 0usize, to_u64(n) + 1u64) } }
fn shrink_by_ref(ref s: ArgView) { unsafe { store_u64(addr_of(s), 8usize, 0u64) } }
@inline(never)
fn saved(s: ArgView) -> Int {
  let n = s.size
  var v = 0
  for i in n { v += s[i] }
  v
}
@inline(never)
fn unsigned(s: ArgView) -> Int {
  n := s.len()
  var v = 0
  for i in n { v += to_int(s.byte_at(i)) }
  v
}
@inline(never)
fn trimmed(s: ArgView) -> Int {
  n := s.size
  var v = 0
  for i in 1..n - 1 { v += s[i + 1] }
  v
}
"""
    for name, change in changes.items():
        text += f"""@inline(never)
fn {name}(s: ArgView) -> Int {{
  var n = s.size
  {change}
  var v = 0
  for i in n {{ v += s[i] }}
  v
}}
"""
    text += """fn main() io {
  let s = arg_view(1usize) else { return }
  assert saved(s) == unsigned(s) && saved(s) == 65 * s.size
  let expected = if s.size < 2 { 0 } else { 65 * (s.size - 2) }
  assert trimmed(s) == expected
"""
    for count, name in enumerate(changes, 3):
        text += f"  if arg_count() == {count}usize {{ let _ = {name}(s) }}\n"
    src.write_text(text + "}\n")
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    for arch, prefix in (("x86_64-linux", []), ("aarch64-linux", [qemu])):
        for flags in ([], ["--no-simd"], ["--no-opt"]):
            subprocess.run([compiler, "build", src, "--release", "--strip", "--no-cache", "--human",
                            "--target", arch, *flags, "-o", exe], check=True, timeout=30)
            if not prefix and not flags:
                asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=20)
                for name in ("saved", "unsigned", "trimmed", *changes):
                    block = re.search(rf"(?m)^[0-9a-f]+ <\S*lengths{len(name)}{name}_\w+>:\n", asm)
                    assert block, name
                    body = asm[block.end():].split("\n\n", 1)[0]
                    assert ("psadbw" in body) == (name in ("saved", "unsigned")), (name, body)
            if None in prefix:
                continue
            for length in (0, 1, 2, 15, 16, 17, 31, 32, 33, 67):
                subprocess.run([*prefix, exe, "A" * length], check=True, timeout=10)
            for count, name in enumerate(changes, 1):
                p = subprocess.run([*prefix, exe, "A" * 31, *(["x"] * count)],
                                   capture_output=True, text=True, timeout=10)
                assert p.returncode == 101 and "ArgView.byte_at out of bounds" in p.stderr, (flags, name, p)
                assert f" {name} ({src}:" in p.stderr, (flags, name, p)


def check_scan_ranges(compiler, root):
    # A scan may prove individual reads safe without proving that a vector
    # reduction can consume all remaining bytes. Test both native reducers.
    src, exe = root / "ranges.swt", root / "ranges"
    code = """module ranges
use std.env (ArgView, arg_view, arg_count)
use std.io (println)
use std.rt (addr_of, store_u64, to_int)
@inline(never)
fn rest(s: ArgView) -> Int {
  n := s.size
  i := 2
  v := 0
  while i < n { v += s[i]; i++ }
  v + i
}
@inline(never)
fn short_sum(s: ArgView) -> Int {
  i := 1
  v := 0
  while i < s.size - 2 { v += s[i]; i++ }
  v
}
@inline(never)
fn alternate(s: ArgView) -> Int {
  i := 1
  v := 0
  while i < s.size { v += s[i]; i += 2 }
  v
}
@inline(never)
fn sparse(s: ArgView) -> Int {
  i := 0usize
  v := 0
  while i < s.len() { v += to_int(s.byte_at(i)); i = i + 3usize }
  v
}
@inline(never)
fn window(s: ArgView) -> Int {
  i := 2
  v := 0
  while i < s.size - 1 { v += s[i-2] - s[i+1]; i += 2 }
  v
}
@inline(never)
fn suffixes(s: ArgView) -> Int {
  n := s.size
  v := 0
  for i in n {
    part := 0
    for j in i..n { part += s[j] }
    v += part
  }
  v
}
@inline(never)
fn prefixes(s: String) -> Int {
  var total = 0
  for i in s.len() {
    var part = 0
    for j in 0usize..i { part += to_int(s.byte_at(j)) }
    total += part
  }
  total
}
@inline(never)
fn offsets(s: ArgView) -> Int {
  let n = s.size
  var total
  for i in n {
    var part
    for j in i + 2..n { part += s[j] }
    total += part
  }
  total
}
@inline(never)
fn offset_window(s: ArgView) -> Int {
  let n = s.size
  var v
  for i in n {
    for j in i + 2..n - 1 {
      v += s[j - 2] + s[j] + s[j + 1] + s[i] + s[i + 2]
    }
  }
  v
}
@inline(never)
fn direct_count(s: ArgView) -> Int {
  var count
  for i in s.size {
    for j in s.size { if s[i] == s[j] { count++ } }
  }
  count
}
@inline(never)
fn reversed(s: ArgView) -> Int {
  var count
  for i in s.size {
    for j in i + 2..i { if s[j] == s[i] { count++ } }
  }
  count
}
@inline(never)
fn bad_outer(s: ArgView) -> Int {
  var count
  for i in s.size {
    for j in i + 2..s.size { if s[j] == s[i - 1] { count++ } }
  }
  count
}
@inline(never)
fn halves(s: ArgView) -> Int {
  let n = s.size
  let left = n / 3
  let right = n - left
  var count
  for i in 1..=left {
    for j in 1..=right { if s[i - 1] != s[left + j - 1] { count++ } }
  }
  count
}
@inline(never)
fn unsigned_parts(s: ArgView) -> Int {
  let n = s.len()
  let left = n / 2usize
  let right = n - left
  var sum
  for i in 1usize..=left {
    for j in 1usize..=right {
      sum += to_int(s.byte_at(i - 1usize)) + to_int(s.byte_at(j + left - 1usize))
    }
  }
  sum
}
@inline(never)
fn negative(s: ArgView) -> Int {
  i := 1
  unsafe { store_u64(addr_of(i), 0usize, 0xffffffffffffffffu64) }
  v := 0
  while i < s.size { v += s[i]; i += 3 }
  v
}
@inline(never)
fn last_step(s: ArgView) -> Int {
  i := 1
  v := 0
  while i < s.size {
    v += s[i]
    i += 9223372036854775807
  }
  v
}
@inline(never)
fn shrink(s: ArgView) -> Int {
  n := s.size
  v := 0
  for i in n {
    for j in i..n { v += s[j] }
    let _ = (inout s).next()
  }
  v
}
fn main() io {
  let s = arg_view(1usize) else { return }
  if arg_count() == 3usize { let _ = negative(s) }
  if arg_count() == 4usize { let _ = last_step(s) }
  if arg_count() == 5usize { let _ = shrink(s) }
  if arg_count() == 6usize { let _ = bad_outer(s) }
  println("{rest(s)} {short_sum(s)} {alternate(s)} {sparse(s)} {window(s)} {suffixes(s)} {prefixes(s.to_string())}")
  println("{offsets(s)} {offset_window(s)} {direct_count(s)} {reversed(s)} {halves(s)} {unsigned_parts(s)}")
}
"""
    src.write_text(code)
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    for arch, prefix in (("x86_64-linux", []), ("aarch64-linux", [qemu])):
        for flags in ([], ["--no-simd"], ["--no-opt"]):
            subprocess.run([compiler, "build", src, "--release", "--strip", "--no-cache", "--human",
                            "--target", arch, *flags, "-o", exe], check=True, timeout=30)
            if not prefix and not flags:
                asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=20)
                for name in ("rest", "short_sum", "alternate", "sparse", "window", "suffixes", "prefixes", "shrink",
                             "offsets", "offset_window", "direct_count", "reversed", "halves", "unsigned_parts"):
                    head = re.search(rf"(?m)^[0-9a-f]+ <\S*ranges{len(name)}{name}_\w+>:\n", asm)
                    assert head, name
                    body = asm[head.end():].split("\n\n", 1)[0]
                    vectorized = name in ("rest", "suffixes", "offsets", "direct_count", "reversed")
                    has_vec = "psadbw" in body or ("pmovmskb" in body and "popcnt" in body)
                    assert has_vec == vectorized, (name, body)
                    if name == "rest":
                        # Move the length straight into its loop register (from %rsi or saved slot).
                        assert re.search(r"\bmov\s+(?:-0x8\(%rbp\)|%rsi),%r(?:bx|[89]|1[2-5])\b", body), body
                    if name in ("rest", "short_sum", "alternate", "sparse", "window", "offset_window", "direct_count",
                                "halves", "unsigned_parts"):
                        assert not re.search(r"\bjae\b", body), (name, body)
                        assert "5index_" not in body and "7byte_at_" not in body, (name, body)
            if None in prefix:
                continue
            for size in (0, 1, 2, 3, 15, 16, 17, 18, 31, 32, 33, 67):
                data = (b"abcdefghijklmnopqrstuvwxyz012345" * 3)[:size]
                values = (sum(data[2:]) + max(2, size), sum(data[1:-2]), sum(data[1::2]), sum(data[::3]),
                          sum(data[i-2] - data[i+1] for i in range(2, size-1, 2)),
                          sum(sum(data[i:]) for i in range(size)), sum(sum(data[:i]) for i in range(size)),
                          sum(sum(data[i+2:]) for i in range(size)),
                          sum(data[j-2] + data[j] + data[j+1] + data[i] + data[i+2]
                              for i in range(size) for j in range(i+2, size-1)),
                          sum(a == b for a in data for b in data), 0,
                          sum(a != b for a in data[:size//3] for b in data[size//3:]),
                          sum(a + b for a in data[:size//2] for b in data[size//2:]))
                output = subprocess.check_output([*prefix, exe, data], timeout=10)
                assert tuple(map(int, output.split())) == values, (arch, flags, size, output, values)
            for extra, name in enumerate(("negative", "last_step", "shrink", "bad_outer"), 1):
                p = subprocess.run([*prefix, exe, "A" * 34, *(["x"] * extra)],
                                   capture_output=True, text=True, timeout=10)
                reason = "integer overflow" if extra == 2 else "ArgView.byte_at out of bounds"
                assert p.returncode == 101 and reason in p.stderr and f" {name} ({src}:" in p.stderr, p
                if extra == 2:
                    line = code.splitlines().index("    i += 9223372036854775807") + 1
                    assert f"{src}:{line} in last_step" in p.stderr, p.stderr


def check_daxpy_gpr(compiler, root):
    # Keep all eight allocatable XMMs live across the vector loop. The
    # multiplier is promoted to a GPR which the emitter reuses for scratch.
    src, exe = root / "daxpy.swt", root / "daxpy"
    offsets = (0.125, 0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 1.75)
    bindings = "\n".join(f"  var a{i} = seed + {x}" for i, x in enumerate(offsets))
    updates = "\n".join(f"    a{i} = a{i} + {x}" for i, x in enumerate(offsets))
    src.write_text("""module daxpy
use std.rt (addr_of, load_u64, store_u64, f64_from_bits, f64_bits)
@inline(never)
fn kernel(seed: F64, scalar: F64, iters: Int) unsafe -> F64 {
  var dst = [1.0; 64]
  var src = [2.0; 64]
  let cp = addr_of(dst[0usize])
  let bp = addr_of(src[0usize])
  let ci_off = 0usize
  let bk_off = 0usize
  var j = 0usize
  let n = 64usize
""" + bindings + """
  var k = 0
  while k < iters {
""" + updates + "\n" + updates + """
    k += 1
  }
  let sc = scalar * 2.0 + 0.5
  var warm = 0.0
  var t = 0
  while t < iters {
    warm = sc + sc
    t += 1
  }
  while j < n {
    let j8 = j * 8usize
    let cv = f64_from_bits(load_u64(cp, ci_off + j8))
    let bv = f64_from_bits(load_u64(bp, bk_off + j8))
    store_u64(cp, ci_off + j8, f64_bits(cv + sc * bv))
    j += 1usize
  }
  let total = a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7
  total + dst[0usize] + dst[63usize] + warm
}
fn main() unsafe { assert kernel(1.0, 3.0, 3) == 98.875 }
""")
    for flags in (["--release"], ["--release", "--no-simd"], ["--no-opt"]):
        subprocess.run([compiler, "build", src, *flags, "--strip", "--no-cache", "--human", "-o", exe],
                       check=True, timeout=30)
        if flags == ["--release"]:
            asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=20)
            assert re.search(r"\bvmulpd\b", asm), "missing DAXPY vector loop"
        subprocess.run([exe], check=True, timeout=30)


def check_count_trap(compiler, root):
    """The vector path must blame the increment, including with a multiline bound."""
    src, exe = root / "count_site.swt", root / "count_site"
    code = """module count_site
use std.env (ArgView, arg_view)
@inline(never)
fn count(s: ArgView) -> Int {
  var a = [1u8; 256]
  var hits = Int.max
  for b in s {
    for i in 0..(
      b - 1
    ) {
      if a[i] != 0u8 {
        hits += 1
      }
    }
  }
  hits
}
fn main() io {
  let _ = count(arg_view(1usize) else { return })
}
"""
    src.write_text(code)
    line = code.splitlines().index("        hits += 1") + 1
    for flags in (["--no-opt"], ["--no-simd"], []):
        subprocess.run([compiler, "build", src, "--release", "--strip", "--no-cache", "--human",
                        *flags, "-o", exe], check=True, timeout=30)
        if not flags:
            asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=20)
            assert "vpmovmskb" in asm, "missing vector byte count"
        for arg in ("A", "È"):  # first byte 65 or 195, below or above a vector batch
            p = subprocess.run([exe, arg], capture_output=True, text=True, timeout=10)
            assert p.returncode == 101 and "integer overflow" in p.stderr, (flags, arg, p)
            assert f"count_site.swt:{line} in count" in p.stderr, (flags, arg, p.stderr)


def check_loop_operands(compiler, root):
    """A varying operand or two aliased outputs must keep scalar semantics."""
    functions = []
    shapes = {}

    def case(name, op, body, **subs):
        shapes[name] = op
        functions.append(f"@inline(never)\nfn {name}" + body.format(**subs))

    daxpy = """({ref}scalar: F64, n: USize) unsafe -> F64 {{
  var dst = [1.0; 64]
  var src = [2.0; 64]
  let cp = addr_of(dst[0usize])
  let bp = addr_of(src[0usize])
  let _base = 0usize
  var j = 0usize
  while j < n {{
    let j8 = j * 8usize
    let cv = f64_from_bits(load_u64(cp, {off} + j8))
    let bv = f64_from_bits(load_u64(bp, {off} + j8))
    store_u64(cp, {off} + j8, f64_bits(cv + {scale} * bv))
    j += 1usize
  }}
  dst[0usize] + dst[63usize]
}}
"""
    case("daxpy", "vmulpd", daxpy, ref="", off="_base", scale="scalar")
    case("vary_scale", None, daxpy, ref="", off="_base", scale="cv")
    case("vary_offset", None, daxpy, ref="", off="j", scale="scalar")
    case("borrow_offset", None, daxpy, ref="ref off: USize, ", off="off", scale="scalar")

    insert = """(hi: USize) unsafe -> U64 {{
  var a = [4u64, 3u64, 2u64, 1u64]
  let p = addr_of(a[0usize])
  let _lo = 0usize
  var i = 1usize
  while i <= hi {{
    let key = load_u64(p, i * 8usize)
    var j = i
    while j > {low} && load_u64(p, (j - 1usize) * 8usize) > key {{
      store_u64(p, j * 8usize, load_u64(p, (j - 1usize) * 8usize))
      j -= 1usize
    }}
    store_u64(p, j * 8usize, key)
    i += 1usize
  }}
  a[0] * 10u64 + a[3]
}}
"""
    case("sort_keys", "0xe000000000000000", insert, low="_lo")
    case("vary_low", None, insert, low="i")

    mark = """(end: USize) unsafe -> U8 {{
  var bits = [0u8; 8]
  let p = addr_of(bits[0usize])
  let _step = 1usize
  var j = 1usize
  while j <= end {{
    let bi = j >> 3usize
    let mk = 1u8 << to_u8(j & 7usize)
    store_u8(p, bi, load_u8(p, bi) | mk)
    j += {step}
  }}
  bits[0]
}}
"""
    case("mark_bits", "rol", mark, step="_step")
    case("vary_step", None, mark, step="j")

    count = """(end: USize, start: U64) unsafe -> U64 {{
  var bits = [0u8; 8]
  let p = addr_of(bits[0usize])
  var k = 0usize
  var cnt = start
  var acc = 0u64
  while k <= end {{
    let bi = k >> 3usize
    let mk = 1u8 << to_u8(k & 7usize)
    if (load_u8(p, bi) & mk) == 0u8 {{
      {counter} += 1u64
      acc = acc ^ to_u64((k << 1usize) + 1usize)
    }}
    k += 1usize
  }}
  (cnt << 32u64) | acc
}}
"""
    case("count_bits", "popcnt", count, counter="cnt")
    case("same_output", None, count, counter="acc")

    escape = """(limit: Int, width: USize, start: U64) unsafe -> U64 {{
  var out = [0u8; 8]
  let p = addr_of(out[0usize])
  let _row = 0usize
  let step = 0.125
  let _ci = 0.0
  var byte = 0u8
  var inside = start
  var x = 0usize
  while x < width {{
    let cr = to_f64(x) * step - 1.5
    var zr = 0.0
    var zi = 0.0
    var iter = 0
    while iter < limit {{
      let zr2 = zr * zr
      let zi2 = zi * zi
      if zr2 + zi2 > 4.0 {{ break }}
      zi = 2.0 * zr * zi + {ci}
      zr = zr2 - zi2 + cr
      iter += 1
    }}
    byte = byte << 1u8
    if iter == limit {{
      byte = byte | 1u8
      inside += 1u64
    }}
    if (x & 7usize) == 7usize {{
      store_u8(p, {row} + (x >> 3usize), byte)
      byte = 0u8
    }}
    x += 1usize
  }}
  (inside << 16u64) | (to_u64(out[0]) << 8u64) | to_u64(out[7])
}}
"""
    case("escape", "kmovw", escape, ci="_ci", row="_row")
    case("vary_ci", None, escape, ci="zr", row="_row")
    case("vary_row", None, escape, ci="_ci", row="x")
    src, exe = root / "operands.swt", root / "operands"
    src.write_text("""module operands
use std.env (arg_count)
use std.rt (addr_of, load_u8, load_u64, store_u8, store_u64, to_f64, to_u8, to_u64, f64_bits, f64_from_bits)
""" + "".join(functions) + """
fn main() unsafe io {
  if arg_count() == 2usize { let _ = count_bits(2usize, U64.max - 2u64); return }
  if arg_count() == 3usize { let _ = escape(0, 8usize, U64.max - 3u64); return }
  let off = 0usize
  assert daxpy(3.0, 64usize) == 14.0 && daxpy(3.0, 0usize) == 2.0
  assert vary_scale(3.0, 64usize) == 6.0 && vary_offset(3.0, 16usize) == 8.0
  assert borrow_offset(ref off, 3.0, 64usize) == 14.0
  assert sort_keys(3usize) == 14u64 && vary_low(3usize) == 41u64
  assert mark_bits(7usize) == 254u8 && vary_step(7usize) == 22u8
  assert count_bits(63usize, 0u64) == 64u64 << 32u64 && same_output(0usize, 0u64) == 0u64
  assert escape(4, 8usize, 0u64) == 0x8ff00u64 && escape(-1, 8usize, 0u64) == 0u64
  assert vary_ci(4, 8usize, 0u64) == 0x40f00u64 && vary_row(4, 8usize, 0u64) == 0x800ffu64
}
""")
    for flags in (["--no-opt"], ["--no-simd"], []):
        subprocess.run([compiler, "build", src, "--release", "--strip", "--no-cache", "--human",
                        *flags, "-o", exe], check=True, timeout=30)
        subprocess.run([exe], check=True, timeout=10)
        for args in (["count"], ["escape", "overflow"]):
            p = subprocess.run([exe, *args], capture_output=True, text=True, timeout=10)
            assert p.returncode == 101 and "integer overflow" in p.stderr, (flags, args, p)
        if not flags:
            asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=20)
            # The sort lowering checks that hi * 8 fits; the other loops
            # have distinctive vector or bit-manipulation instructions.
            optimized = "|".join(op for op in shapes.values() if op)
            for name, op in shapes.items():
                body = re.search(rf"(?m)^[0-9a-f]+ <\S*operands{len(name)}{name}_\w+>:\n", asm)
                assert body, name
                code = asm[body.end():].split("\n\n", 1)[0]
                if op:
                    assert re.search(rf"\b{op}\b", code), (name, op)
                else:
                    assert not re.search(rf"\b({optimized})\b", code), name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="build/sweat-stage2")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions required")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        check_signed_scan(args.compiler, root)
        check_saved_lengths(args.compiler, root)
        check_scan_ranges(args.compiler, root)
        check_daxpy_gpr(args.compiler, root)
        check_count_trap(args.compiler, root)
        check_loop_operands(args.compiler, root)
        check_reductions(args.compiler, root)
        lines = [expected(n) for n in range(-2, 138)]
        run(args.compiler, root, SOURCE, [], 4, lines)
        run(args.compiler, root, SOURCE, ["--no-simd"], 0, lines)
        run(args.compiler, root, TRAP, [], 1, [], "overflow")
        contract = TRAP.replace("  var t", "  requires x < 4.0\n  var t")
        run(args.compiler, root, contract, [], 0, [], "precondition violated [E2008] blame=caller")
    print("SIMD loop checks passed predicates, tails, contracts and AArch64 reductions")


if __name__ == "__main__":
    main()
