#!/usr/bin/env python3
"""Differential POSIX path checks against Go and Rust, plus optional paired timings."""
import argparse
import itertools
import os
from pathlib import Path
import random
import shutil
from statistics import median
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

GO = r'''
package main
import ("bufio"; "fmt"; "os"; "path/filepath"; "strings")
func main() {
    in := bufio.NewScanner(os.Stdin)
    for in.Scan() {
        p, _, _ := strings.Cut(in.Text(), "\t")
        fmt.Printf("%s\t%t\n", filepath.Clean(p), filepath.IsLocal(p))
    }
    if err := in.Err(); err != nil { panic(err) }
}
'''

RUST = r'''
use std::{io::{self, BufRead}, path::Path};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (p, prefix) = line.split_once('\t').unwrap();
        let path = Path::new(p);
        let suffix = path.strip_prefix(prefix).map_or("!", |s| s.to_str().unwrap());
        println!("{}\t{}", path.starts_with(prefix), suffix);
    }
}
'''

SWEAT = r'''
@forbid(unsafe)
use std.path (normalize, is_local, has_prefix, strip_prefix)
use std.io (BufReader, BufWriter)
use std.rt (heap_live_count, heap_alloc_count)

fn run() io fails IoError -> Unit {
  var reader = BufReader.new(0)
  var writer = BufWriter.new(1)
  let before = heap_alloc_count()
  assert !is_local("")
  assert !is_local("/tmp")
  assert !is_local("a/../..")
  assert is_local("a/b/../../.")
  assert has_prefix("/a//./b", "/a")
  assert !has_prefix("assets-old", "assets")
  assert normalize("../../a/b") == "../../a/b"
  assert heap_alloc_count() == before
  var nul = "a.b".as_bytes()
  nul[1usize] = 0u8
  assert !is_local(String.from_bytes(nul))
  loop {
    let line = (inout reader).read_line_bounded(65536usize)?
    if line.is_none() { break }
    let (p, prefix) = line.unwrap_or("").split_once("\t").unwrap_or(("", ""))
    let initial = heap_alloc_count()
    let normalized = normalize(p)
    assert heap_alloc_count() - initial <= 2u64
    let mark = heap_alloc_count()
    let local = is_local(p)
    let matches = has_prefix(p, prefix)
    assert heap_alloc_count() == mark
    let suffix = strip_prefix(p, prefix).unwrap_or("!")
    (inout writer).write("{normalized}\t{local}\t{matches}\t{suffix}\n")?
  }
  (inout writer).flush()?
}
fn main() io {
  match run() { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == 0
}
'''

BENCH = r'''
@forbid(unsafe)
use std.path (normalize)
use std.env (args)
use std.rt (heap_alloc_count, heap_live_count)
use std.time (monotonic_ns)

fn run() io {
  let p = args()[1]
  let before = heap_alloc_count()
  let start = monotonic_ns()
  var total = 0usize
  for _ in 0..100000 { total += normalize(p).len() }
  let ns = monotonic_ns() - start
  let allocs = heap_alloc_count() - before
  print("{total} {ns} {allocs}\n")
}
fn main() io {
  run()
  assert heap_live_count() == 0
}
'''


def inputs():
    atoms = ["", ".", "..", "a", ".a", "a.", "...", "b", "雪", r"c:\x"]
    yield from itertools.product(atoms + ["/", "./", "//a/./b/", "a//b/../"], repeat=2)
    rng = random.Random(87)
    for _ in range(12000):
        components = rng.choices(atoms, k=rng.randrange(16))
        p = "/".join(components)
        partial = "/".join(components[:rng.randrange(len(components) + 1)])
        yield p, rng.choice([partial, partial + "/.", partial.replace("/", "//"),
                             partial.strip("/"), rng.choice(atoms)])
    yield "a/" * 10000 + "../" * 10001, "a/" * 5000
    yield "/" * 60000, "/"
    yield "a/" * 16000 + "x", "a/" * 16000


def command(*cmd, **kwargs):
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE,
                          timeout=90, **kwargs).stdout


def compile_sweat(work, compiler, program, name, *flags):
    target = work / name
    (work / "src/main.swt").write_text(program)
    command(compiler, "build", work, "--human", "--no-cache", "-o", target, *flags)
    return target


def benchmark(work, args):
    clean = "/usr/local/share/assets/audio/theme.wav"
    cases = [(clean, len(clean)),
             ("/usr//local/./share/../assets/audio/theme.wav", len("/usr/local/assets/audio/theme.wav"))]
    binaries = {"current": compile_sweat(work, args.compiler, BENCH, "current", "--release")}
    if args.baseline_compiler:
        binaries["baseline"] = compile_sweat(work, args.baseline_compiler, BENCH, "baseline", "--release")
    for path, width in cases:
        samples = {key: [] for key in binaries}
        for trial in range(8):
            for key in (reversed(binaries) if trial % 2 else binaries):
                total, ns, allocs = map(int, command(binaries[key], path).split())
                if total != width * 100000:
                    raise AssertionError((path, total, width))
                if trial:
                    samples[key].append((ns / 100000, allocs / 100000))
        for key, rows in samples.items():
            timing, allocs = map(median, zip(*rows))
            print(f"{path} {key} {timing:.1f} ns/op {allocs:.1f} allocations/op")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--baseline-compiler", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        (work / "src").mkdir()
        (work / "sweat.json").write_text('{"name":"path_compat","lints":{"unsafe":"forbid"}}')
        (work / "go_ref.go").write_text(GO)
        (work / "rust_ref.rs").write_text(RUST)
        command("go", "build", "-o", work / "go_ref", work / "go_ref.go",
                env=dict(os.environ, GOCACHE=str(work / "cache"), GOPROXY="off"))
        command("rustc", "-O", work / "rust_ref.rs", "-o", work / "rust_ref")
        corpus = list(inputs())
        data = "".join(f"{p}\t{base}\n" for p, base in corpus).encode()
        go = command(work / "go_ref", input=data).splitlines()
        rust = command(work / "rust_ref", input=data).splitlines()
        expected = [a + b"\t" + b for a, b in zip(go, rust, strict=True)]
        if len(expected) != len(corpus):
            raise AssertionError("reference output count mismatch")
        variants = [("debug", [], ["--no-opt", "--features", "leak-check"]),
                    ("release", [], ["--release"])]
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu and os.uname().machine == "x86_64":
            variants.append(("aarch64", [qemu], ["--release", "--target", "aarch64"]))
        for label, runner, flags in variants:
            binary = compile_sweat(work, args.compiler, SWEAT, label, *flags)
            actual = command(*runner, binary, input=data).splitlines()
            for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
                if got != want:
                    raise AssertionError((label, i, corpus[i], got, want))
            print(f"PASS {label} {len(actual)} POSIX path pairs")
        if args.benchmark:
            benchmark(work, args)


if __name__ == "__main__":
    main()
