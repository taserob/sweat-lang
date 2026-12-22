#!/usr/bin/env python3
"""Compile Markdown Sweat examples and run self-contained programs on Linux.

Scan the README, guides, examples, packages and bundled skills. SPEC.md has
its own grammar checks. Each Sweat fence is independent. Use `sweat no_run`
for new programs requiring external services or files.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]

# Supply just the surrounding scope for these statement fragments. A typo in
# a standalone declaration must fail compilation, never turn into a skip.
CONTEXT = {
    "docs/DEVELOPMENT_WORKFLOWS.md": """use std.hotreload (Reloader)
use std.rt (addr_of, c_call_void)
@repr(C)
struct State { frame: Int, pos: F64, score: Int }
fn reload(inout state: State) unsafe io fails IoError -> Unit {
""",
    "examples/vk-triangle/README.md": """use std.io (println)
use std.vulkan (Device, VkError, vk_null_handle)
fn draw(ref device: Device) io fails VkError -> Unit {
""",
    "packages/service/README.md": """use service.metrics (SharedMetrics)
fn report() {
""",
    "packages/sweat-motion/COMPOSING.md": """use sweat_motion.composition (Composition, Layer, AudioClip, color)
use sweat_motion.timeline (RenderConfig)
use sweat_motion (render_composition)
fn render() io fails String -> Unit {
""",
}


def documents(compiler):
    yield "README.md", (ROOT / "README.md").read_text()
    for folder in ("docs", "examples", "packages"):
        for path in sorted((ROOT / folder).rglob("*.md")):
            yield path.relative_to(ROOT).as_posix(), path.read_text()
    skills = json.loads(subprocess.check_output([compiler, "skills", "list", "--json"], timeout=10))
    for skill in skills["skills"]:
        content = subprocess.check_output([compiler, "skills", "show", skill], text=True, timeout=10)
        yield f"skills/{skill}", content


def fences(markdown):
    marker = None
    lines = markdown.splitlines(keepends=True)
    for number, line in enumerate(lines, 1):
        if marker:
            end = line.strip()
            if end.startswith(marker) and not end.strip(marker[0]):
                # Language tags are case-insensitive: `Sweat`/`Swt` fences
                # count as checked examples, never silently ignored.
                if info and info[0].lower() in ("sweat", "swt"):
                    options = [opt.lower() for opt in info[1:]]
                    if options not in ([], ["no_run"]):
                        raise ValueError(f"line {start} has unknown Sweat fence options {info[1:]}")
                    yield start, "".join(lines[start:number - 1]), "no_run" in options
                marker = None
        elif match := re.match(r"^ {0,3}(`{3,}|~{3,})(.*)", line):
            marker, info, start = match[1], match[2].split(), number
    if marker:
        raise ValueError(f"line {start} has an unclosed fence")


def check(compiler, packages, name, line, code, no_run, work):
    context = CONTEXT.get(name) if code.startswith(("let ", "var ")) else None
    if context:
        code = context + code + "}\n"
        line -= context.count("\n")
    if not code.strip():
        raise ValueError("empty Sweat example")
    # Pad the temporary source so diagnostics point at the original Markdown lines.
    main = re.search(r"^\s*(?:pub\s+)?fn\s+main\b", code, re.M)
    module = re.search(r"^\s*module\s+(\w+)(\.main)?", code, re.M)
    source = work / "src" / ("main.swt" if main or (module and module[2]) else "lib.swt")
    source.parent.mkdir()
    source.write_text("\n" * line + code)
    if name == "docs/METAPROGRAMMING.md" and "@embed_" in code:
        assets = source.parent / "assets"
        assets.mkdir()
        for filename in ("welcome.txt", "logo.png", "site.css"):
            (assets / filename).write_bytes(b"sample")
    imports = re.findall(r"^\s*use\s+(\w+)", code, re.M)
    deps = {p: {"path": packages[p]} for p in imports if p in packages}
    target = source
    if deps:
        manifest = {"name": module[1] if module else "doc_example", "dependencies": deps}
        (work / "sweat.json").write_text(json.dumps(manifest))
        target = work
    program = work / "example"

    def run(command, stdin=b""):
        proc = subprocess.run(command, cwd=work, input=stdin, capture_output=True, timeout=30)
        if proc.returncode:
            detail = (proc.stderr + proc.stdout).decode(errors="replace").replace(str(source), name)
            raise ValueError(f"{command[0].name} exited {proc.returncode}\n{detail}")
        return proc.stdout

    if not main:
        # --list type-checks @cfg(test) items without running deliberate failures.
        run([compiler, "test", target, "--list", "--no-cache", "--human"])
        return "fragments checked" if context else "checked"
    run([compiler, "build", target, "--no-cache", "--human", "-o", program])
    if no_run or "redis" in deps or name == "packages/dataframe/PARQUET.md":
        return "built only"
    if name == "packages/chart-input/README.md":
        run([program], b"category,series,value\nJan,Online,41.25\n")
    elif name == "packages/uring/README.md":
        run([program, source])
    elif name == "docs/IO_THROUGHPUT.md" or (name == "packages/pool/README.md" and "FrameBuffers" in code):
        data = b"first\x00second\xff\x00" * 5000 + b"tail"
        if run([program], data) != data:
            raise ValueError("stream copy changed the input")
    else:
        run([program])
    return "ran"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    packages = {json.loads(p.read_text())["name"]: str(p.parent)
                for p in (ROOT / "packages").rglob("sweat.json")}
    counts = Counter()
    for name, markdown in documents(compiler):
        try:
            examples = list(fences(markdown))
            if name == "README.md" and not examples:
                raise ValueError("missing Sweat example")
        except ValueError as error:
            print(f"{name}: {error}", file=sys.stderr)
            counts["failed"] += 1
            continue
        # Per-document accounting: every fenced example found must be
        # checked (or fail); a fence that yields no check is an error.
        checked = 0
        failed_here = 0
        for line, code, no_run in examples:
            try:
                with tempfile.TemporaryDirectory(prefix="sweat-doc-") as tmp:
                    result = check(compiler, packages, name, line, code, no_run, Path(tmp))
                counts[result] += 1
                checked += 1
            except (ValueError, subprocess.TimeoutExpired) as error:
                print(f"{name}:{line}: {error}", file=sys.stderr)
                counts["failed"] += 1
                failed_here += 1
        if checked + failed_here != len(examples):
            print(f"{name}: {checked}/{len(examples)} Sweat fences checked "
                  f"({len(examples) - checked - failed_here} unaccounted)", file=sys.stderr)
            counts["failed"] += 1
        elif failed_here:
            print(f"{name}: {checked}/{len(examples)} Sweat fences checked, "
                  f"{failed_here} failed", file=sys.stderr)
    summary = ", ".join(f"{n} {kind}" for kind, n in counts.items())
    print(f"Markdown Sweat examples — {summary}")
    return int(bool(counts["failed"]) or not counts["ran"])


if __name__ == "__main__":
    sys.exit(main())
