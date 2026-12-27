"""Compare type-checking work in two compilers, one process at a time."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import tempfile
from time import perf_counter_ns


ROOT = Path(__file__).resolve().parents[1]


def fixture(kind, work, size):
    if kind == "compiler":
        return ROOT / "compiler"
    if kind == "imports":
        (work / "src").mkdir()
        (work / "sweat.json").write_text('{"name":"cold","src":"src"}\n')
        (work / "src/fields.swt").write_text("module cold.fields\n" + "".join(
            f"pub fn value{i}() -> Int {{ {i} }}\n" for i in range(size)))
        names = ", ".join(f"value{i}" for i in range(size))
        (work / "src/main.swt").write_text(f"module cold.main\nuse cold.fields ({names})\n" + "".join(
            f"fn sum{i}() -> Int {{ value{i}()+value{i}() }}\n" for i in range(size)))
        return work
    if kind == "boxes":
        fields = ", ".join(f"p{i}: Field{i}" for i in range(128))
        lines = [f"struct Field{i} {{ val: Int }}" for i in range(128)]
        lines += [f"struct Map {{ {fields} }}", "struct Point { n: Int }",
                  "fn see(ref m: Map, ref n: Int) -> Int { n }",
                  "fn sum(ref m: Map, ref bx: Box[Point]) -> Int {", "  var total = 0"]
        lines += ["  total += see(m, ref bx.n)"] * size + ["  total", "}"]
    elif kind == "short":
        lines = [f"l{i} x = x + {i}" for i in range(size)]
        lines += ["fn f() -> Int {", "  var z = 0"]
        lines += [f"  z += l{i}(1)" for i in range(size)] + ["  z", "}"]
    elif kind == "types":
        lines = ["struct Slot[T] { value: T }", "fn first[T](ref s: Slot[T]) -> T { s.value }"]
        for i in range(size):
            lines += [f"struct Field{i} {{ n: Int = {i} }}",
                      f"fn sum{i}(ref slot: Slot[Field{i}]) -> Int {{ first(slot).n }}"]
    elif kind == "ring":
        lines = ["trait Tag { fn tag(ref self) -> Int }", "struct Named { n: Int = 42 }",
                 "impl Tag for Named { fn tag(ref self) -> Int { self.n } }",
                 "struct Item[T: Tag] { x: T }",
                 "fn note(s: Item[Named]) -> Int { let w = 0; s.x.tag() + w }"]
        lines += [f"fn step{i}(j: Int) -> Int {{ if j < 1 {{ return note(Item[Named](x: Named())) }} "
                  f"step{(i + 1) % size}(j-1) + note(Item[Named](x: Named(n: j))) }}" for i in range(size)]
    else:
        raise ValueError(kind)
    path = work / "main.swt"
    path.write_text("module cold\n" + "\n".join(lines) + "\n")
    return path


def run(args, work):
    rng = random.Random(925)
    compilers = [args.before.resolve(), args.after.resolve()]
    results = dict(size=args.size, rounds=args.rounds, cpu=args.cpu, samples_ms={},
                   sha256=[sha256(c.read_bytes()).hexdigest() for c in compilers])
    env = dict(os.environ, SWEAT_CACHE_TRACE="1")
    for kind in ("boxes", "short", "types", "imports", "ring", "compiler"):
        folder = work / kind
        folder.mkdir()
        target = fixture(kind, folder, args.size)
        modes = ["cold"]
        if kind in ("imports", "ring"):
            modes += ["incremental", "edit"]
            source = folder / "src/main.swt" if kind == "imports" else target
            original = source.read_text()
            term = "value0()+value0()" if kind == "imports" else "s.x.tag() + w"
            bodies = args.size * 2 if kind == "imports" else args.size + 2
        for mode in modes:
            samples = [[], []]
            for i in range(-1, args.rounds):
                if mode == "edit":
                    source.write_text(original.replace(term, f"{term} + {i+10}", 1))
                order = [0, 1]
                rng.shuffle(order)
                for j in order:
                    cmd = [compilers[j], "check", target, "--human"]
                    if mode == "cold":
                        cmd.append("--no-cache")
                    else:
                        cache = folder / f"cache-{j}"
                        if mode == "incremental" and cache.exists():
                            shutil.rmtree(cache)
                        cmd.extend(["--incremental", "--cache-dir", cache])
                    start = perf_counter_ns()
                    p = subprocess.run(cmd, cwd=folder, capture_output=True, env=env, timeout=60)
                    elapsed = (perf_counter_ns() - start) / 1e6
                    if p.returncode or (mode == "edit" and
                                        f"cache hit iface (1/{bodies} bodies)".encode() not in p.stderr):
                        raise RuntimeError(f"{cmd}: {p.stderr[:1000]!r}")
                    if i >= 0:
                        samples[j].append(round(elapsed, 3))
            results["samples_ms"][f"{kind}.{mode}"] = samples
            print(kind, mode, *(statistics.median(s) for s in samples), flush=True)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--size", type=int, default=1800)
    parser.add_argument("--rounds", type=int, default=9)
    parser.add_argument("--cpu", type=int)
    parser.add_argument("--out", type=Path)
    options = parser.parse_args()
    if min(options.size, options.rounds) < 1:
        parser.error("size and rounds must be positive")
    if options.cpu is not None:
        os.sched_setaffinity(0, {options.cpu})
    with tempfile.TemporaryDirectory(prefix="check-comparison-") as tmp:
        data = run(options, Path(tmp))
    if options.out:
        options.out.write_text(json.dumps(data, indent=2) + "\n")
