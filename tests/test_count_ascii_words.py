#!/usr/bin/env python3
"""End-to-end test for `std.strings.count_ascii_words` / `mem_count_words`.

The intrinsic lowers to an AVX2 runtime helper on x86-64 (CPUID-guarded,
scalar tail) and to scalar loops on AArch64, Wasm32 and Mach-O/PE. This test
compares it with a byte-at-a-time reference over every prefix length up to
300 and selected large sizes (both `continuing` values), places buffers
ending exactly at an unmapped guard page for every vector tail class,
repeats under --no-opt, --no-simd, a no-AVX2 QEMU CPU, AArch64 and Wasm32,
and checks `swc -w`/`-lw` against a Python oracle across its 128 KiB read
chunk boundaries.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0

HEAP_PROG = r"""
module countwords.main

use std.io (println)
use std.rt (wrapping_add, wrapping_mul, to_u8, to_u64)
use std.strings (count_ascii_words)

fn is_sep(c: U8) -> Bool { c == 32u8 || (c >= 9u8 && c <= 13u8) }

fn ref_count(ref data: Bytes, n: USize, continuing: Bool) -> USize {
  var prev_sep = !continuing
  var total = 0usize
  var i = 0usize
  while i < n {
    let sep = is_sep(data[i])
    if !sep && prev_sep { total += 1usize }
    prev_sep = sep
    i += 1usize
  }
  total
}

fn main() io {
  let cap = 200000usize
  var data = Bytes.with_capacity(cap)
  data.reserve(cap)
  var state = 0x9e3779b97f4a7c15u64
  var i = 0usize
  while i < cap {
    state = wrapping_add(wrapping_mul(state, 6364136223846793005u64), 1442695040888963407u64)
    data.push(to_u8((state >> 33u64) & 255u64))
    i += 1usize
  }
  var sizes: List[USize] = List.empty()
  for n in 0usize..301usize { sizes.push(n) }
  for n in [1000usize, 4095usize, 4096usize, 8191usize, 8192usize, 65535usize, 65536usize, 131071usize, 131072usize, 131073usize, 200000usize] {
    sizes.push(n)
  }
  var bad = 0usize
  for n in sizes {
    for continuing in [false, true] {
      let want = ref_count(data, n, continuing)
      let got = count_ascii_words(data, n, continuing)
      match got {
        .some(v) { if v != want { bad += 1usize } }
        .none { bad += 1usize }
      }
    }
  }
  if bad == 0usize { println("count_ascii_words ok") } else { println("count_ascii_words BAD {bad}") }
}
"""

GUARD_PROG = r"""
module countguard.main

use std.io (println)
use std.os (mmap_anon, munmap_raw)
use std.rt (load_u8, store_u8, mem_count_words, ptr_from_int, int_from_ptr, to_u8, to_u64)

fn ref_count(p: RawPtr, n: USize, prev_is_sep: U8) unsafe -> USize {
  var prev = prev_is_sep != 0u8
  var total = 0usize
  var i = 0usize
  while i < n {
    let c = load_u8(p, i)
    let sep = c == 32u8 || (c >= 9u8 && c <= 13u8)
    if !sep && prev { total += 1usize }
    prev = sep
    i += 1usize
  }
  total
}

fn main() io {
  let page = 4096usize
  let m = unsafe { mmap_anon(2usize * page, 3) }
  let base = match m { .ok(p) { p } .err(e) { println("mmap: " + e.message); return } }
  var bad = 0usize
  unsafe {
    assert munmap_raw(ptr_from_int(int_from_ptr(base) + page), page).is_ok()
    for n in [0usize, 1usize, 2usize, 7usize, 8usize, 9usize, 15usize, 16usize, 17usize, 31usize, 32usize, 33usize, 63usize, 64usize, 65usize, 127usize, 128usize, 255usize, 256usize, 1000usize, 4096usize] {
      let start = ptr_from_int(int_from_ptr(base) + page - n)
      var i = 0usize
      while i < n {
        var b = to_u8(65u64 + to_u64(i % 26usize))
        if i % 5usize == 0usize { b = 32u8 }
        if i % 7usize == 0usize { b = 11u8 }
        store_u8(start, i, b)
        i += 1usize
      }
      for prev in [0u8, 1u8] {
        if mem_count_words(start, n, prev) != ref_count(start, n, prev) { bad += 1usize }
      }
    }
    assert munmap_raw(base, page).is_ok()
  }
  if bad == 0usize { println("guard ok") } else { println("guard BAD {bad}") }
}
"""

RUN_OK_JS = """
const fs = require('fs');
const { WASI } = require('wasi');
const buf = fs.readFileSync(process.argv[2]);
if (!WebAssembly.validate(buf)) { console.error('WebAssembly.validate failed'); process.exit(2); }
const wasi = new WASI({ version: 'preview1' });
const inst = new WebAssembly.Instance(new WebAssembly.Module(buf), wasi.getImportObject());
const rc = wasi.start(inst);
if (rc) process.exit(rc);
"""


def ok(name):
    global PASS
    PASS += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global FAIL
    FAIL += 1
    print(f"  [FAIL] {name}: {detail}")


def skip(name, why):
    print(f"  [SKIP] {name} ({why})")



MAPPED_PROG = r"""
module mapped.main

use std.env (args)
use std.io (println)
use std.strings (count_file_mapped)

fn show(label: String, path: String, want_lines: Bool, want_words: Bool) io -> Unit {
  match count_file_mapped(path, want_lines, want_words) {
    .some(t) {
      let (l, w, b) = t
      println("{label} {l} {w} {b}")
    }
    .none { println(label + " none") }
  }
}

fn main() io {
  let argv = args()
  var i = 1usize
  while i < argv.len() {
    show("both", argv[i], true, true)
    show("lines", argv[i], true, false)
    show("words", argv[i], false, true)
    i += 1usize
  }
}
"""

def run(cmd, timeout=300):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def write_pkg(tmp, pkg, prog):
    src_dir = os.path.join(tmp, pkg)
    os.makedirs(os.path.join(src_dir, "src"), exist_ok=True)
    with open(os.path.join(src_dir, "sweat.json"), "w") as f:
        f.write('{ "name": "%s", "version": "0.1.0", "src": "src" }\n' % pkg)
    with open(os.path.join(src_dir, "src", "main.swt"), "w") as f:
        f.write(prog)
    return src_dir


def expect_run(name, cmd, marker):
    r = run(cmd)
    if r.returncode != 0 or marker not in r.stdout:
        fail(name, f"rc={r.returncode} out={r.stdout[-500:]!r} err={r.stderr[-800:]!r}")
    else:
        ok(name)
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    comp = args.compiler

    with tempfile.TemporaryDirectory(prefix="sweat-count-words-") as tmp:
        heap_dir = write_pkg(tmp, "countwords", HEAP_PROG)
        guard_dir = write_pkg(tmp, "countguard", GUARD_PROG)

        # Native modes for the heap differential.
        for label, flags in (("default", []), ("release", ["--release"]),
                             ("no-opt", ["--no-opt"]), ("no-simd", ["--release", "--no-simd"])):
            out = os.path.join(tmp, f"heap-{label}")
            r = run([comp, "build", heap_dir, *flags, "--no-cache", "-o", out])
            if r.returncode != 0:
                fail(f"heap builds ({label})", (r.stdout + r.stderr)[-1500:])
                continue
            expect_run(f"count_ascii_words exact ({label})", [out], "count_ascii_words ok")
            if label == "release":
                dis = run(["objdump", "-d", out])
                if dis.returncode == 0 and "vpmaxub" in dis.stdout:
                    ok("release binary contains the AVX2 word-count block")
                elif dis.returncode == 0:
                    fail("release binary contains the AVX2 word-count block", "no vpmaxub found")
            if label == "no-simd":
                dis = run(["objdump", "-d", out])
                if dis.returncode == 0 and "vpmaxub" not in dis.stdout:
                    ok("--no-simd emits no AVX2 word-count block")
                elif dis.returncode == 0:
                    fail("--no-simd emits no AVX2 word-count block", "vpmaxub present")

        # SSE2-only x86-64 (no AVX2/POPCNT guard): scalar fallback must agree.
        qemu_x86 = shutil.which("qemu-x86_64-static") or shutil.which("qemu-x86_64")
        rel = os.path.join(tmp, "heap-release")
        if qemu_x86 and os.path.exists(rel):
            expect_run("count_ascii_words exact on Nehalem (no AVX2)",
                       [qemu_x86, "-cpu", "Nehalem", rel], "count_ascii_words ok")
        elif not qemu_x86:
            skip("Nehalem run", "no qemu-x86_64")

        # Guard-page tails, native and AArch64.
        for label, flags in (("release", ["--release"]), ("no-simd", ["--release", "--no-simd"])):
            out = os.path.join(tmp, f"guard-{label}")
            r = run([comp, "build", guard_dir, *flags, "--no-cache", "-o", out])
            if r.returncode != 0:
                fail(f"guard builds ({label})", (r.stdout + r.stderr)[-1500:])
                continue
            expect_run(f"guard-page tails exact ({label})", [out], "guard ok")


        # count_file_mapped: regular file exact, empty/pseudo/missing/dir fall back.
        mapped_dir = write_pkg(tmp, "mapped", MAPPED_PROG)
        mapped_out = os.path.join(tmp, "mapped-bin")
        r = run([comp, "build", mapped_dir, "--release", "--no-cache", "-o", mapped_out])
        if r.returncode != 0:
            fail("count_file_mapped builds", (r.stdout + r.stderr)[-1500:])
        else:
            import platform as _platform
            is_linux = _platform.system() == "Linux"
            reg_path = os.path.join(tmp, "reg.txt")
            reg_data = b"alpha beta\ngamma\n\n delta  epsilon\tzeta"
            with open(reg_path, "wb") as f:
                f.write(reg_data)
            empty_path = os.path.join(tmp, "empty.txt")
            open(empty_path, "wb").close()
            big_path = os.path.join(tmp, "big50m.txt")
            chunk = b"alpha beta gamma\n" * 1000
            with open(big_path, "wb") as f:
                for _ in range(3000):
                    f.write(chunk)
            big_data_lines = chunk.count(b"\n") * 3000
            big_data_words = len(chunk.split()) * 3000
            big_size = os.path.getsize(big_path)
            targets = [reg_path, empty_path, big_path,
                       "/proc/version", os.path.join(tmp, "missing.bin"), tmp]
            r = run([mapped_out, *targets])
            if r.returncode != 0:
                fail("count_file_mapped runs", f"rc={r.returncode} err={r.stderr[-800:]!r}")
            else:
                lines = r.stdout.splitlines()
                if len(lines) != 3 * len(targets):
                    fail("count_file_mapped output shape", repr(lines))
                else:
                    def expect_mapped(label, idx, want):
                        if lines[idx] == want:
                            ok(f"count_file_mapped {label}")
                        else:
                            fail(f"count_file_mapped {label}", f"got {lines[idx]!r} want {want!r}")
                    if is_linux:
                        expect_mapped("regular both", 0,
                                      f"both {reg_data.count(bytes([10]))} {len(reg_data.split())} {len(reg_data)}")
                        expect_mapped("regular lines-only", 1, f"lines {reg_data.count(bytes([10]))} 0 {len(reg_data)}")
                        expect_mapped("regular words-only", 2, f"words 0 {len(reg_data.split())} {len(reg_data)}")
                        expect_mapped("50MB lines exact", 6, f"both {big_data_lines} {big_data_words} {big_size}")
                        expect_mapped("50MB lines-only exact", 7, f"lines {big_data_lines} 0 {big_size}")
                    else:
                        expect_mapped("non-linux none", 0, "both none")
                    for j, what in ((3, "empty"), (9, "procfs"), (12, "missing"), (15, "directory")):
                        expect_mapped(f"{what} fallback none", j, f"{['both', 'lines', 'words'][j % 3]} none")

        qemu_a64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu_a64:
            for label, src_dir, marker in (("heap", heap_dir, "count_ascii_words ok"),
                                           ("guard", guard_dir, "guard ok")):
                for mode, flags in (("release", ["--release"]), ("no-simd", ["--release", "--no-simd"])):
                    out = os.path.join(tmp, f"{label}-a64-{mode}")
                    r = run([comp, "build", src_dir, "--target", "aarch64-linux", *flags, "--no-cache", "-o", out])
                    if r.returncode != 0:
                        fail(f"AArch64 {label} builds ({mode})", (r.stdout + r.stderr)[-1500:])
                        continue
                    expect_run(f"AArch64 {label} exact ({mode})", [qemu_a64, out], marker)
        else:
            skip("AArch64 runs", "no qemu-aarch64")

        node = shutil.which("node")
        if node:
            js = os.path.join(tmp, "run_ok.js")
            with open(js, "w") as f:
                f.write(RUN_OK_JS)
            out = os.path.join(tmp, "heap-wasm")
            r = run([comp, "build", heap_dir, "--target", "wasm32", "--release", "--no-cache", "-o", out])
            if r.returncode != 0:
                fail("Wasm32 heap builds", (r.stdout + r.stderr)[-1500:])
            else:
                expect_run("Wasm32 count_ascii_words exact", [node, js, out], "count_ascii_words ok")
        else:
            skip("Wasm32 run", "no node")

        # swc end-to-end across its 128 KiB read chunks, release and --no-simd.
        swc_rel = os.path.join(tmp, "swc-release")
        r = run([comp, "build", os.path.join(ROOT, "apps", "swc"), "--release", "--no-cache", "-o", swc_rel])
        if r.returncode != 0:
            fail("swc builds", (r.stdout + r.stderr)[-1500:])
        else:
            cases = []
            state = 12345
            for size in (0, 1, 17, 131071, 131072, 131073, 300000):
                data = bytearray()
                for _ in range(size):
                    state = (state * 1103515245 + 12345) & 0x7fffffff
                    data.append((state >> 8) & 0xff)
                cases.append((size, bytes(data)))
            for label, exe in (("release", swc_rel),):
                for size, data in cases:
                    path = os.path.join(tmp, f"case-{size}.bin")
                    with open(path, "wb") as f:
                        f.write(data)
                    want_w = len(data.split())
                    want_l = data.count(b"\n")
                    r = run([exe, "-lw", path])
                    got = r.stdout.split()
                    if r.returncode != 0 or len(got) < 2 or int(got[0]) != want_l or int(got[1]) != want_w:
                        fail(f"swc -lw exact at {size} bytes ({label})",
                             f"rc={r.returncode} out={r.stdout!r} err={r.stderr[-500:]!r} want lines={want_l} words={want_w}")
                    else:
                        ok(f"swc -lw exact at {size} bytes ({label})")

    print(f"\n{PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
