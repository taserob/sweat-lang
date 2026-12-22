#!/usr/bin/env python3
"""Bounded native sgrep/rg parity tests; all fixtures stay inside the checkout."""

import argparse
import errno
import gzip
import itertools
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import time

try:
    from compression import zstd
except ImportError:  # Python < 3.14 has no Zstandard codec.
    zstd = None


ROOT = Path(__file__).resolve().parents[1]


def run(command, cwd, data=None, timeout=10):
    return subprocess.run(
        [str(x) for x in command], cwd=cwd, input=data,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        env={**os.environ, "RIPGREP_CONFIG_PATH": "", "LC_ALL": "C"},
    )


def concurrent_fifo_check(binary, fixture):
    """A freed worker must take another job while the first FIFO stays blocked."""
    paths = [fixture / f"fifo-{index}" for index in range(5)]
    for path in paths:
        os.mkfifo(path)
    child = subprocess.Popen(
        [str(binary), "-j", "2", "-H", "alpha", *map(str, paths)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    descriptors = {}
    try:
        deadline = time.monotonic() + 5
        while len(descriptors) < 2 and time.monotonic() < deadline:
            for path in paths[:2]:
                if path in descriptors:
                    continue
                try:
                    descriptors[path] = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
                except OSError as error:
                    if error.errno != errno.ENXIO:
                        raise
            time.sleep(0.01)
        assert len(descriptors) == 2, "file searches did not run concurrently"
        tasks = list(Path(f"/proc/{child.pid}/task").iterdir())
        assert len(tasks) == 3, f"expected main plus exactly two workers, got {len(tasks)}"
        os.write(descriptors[paths[1]], b"alpha\n")
        os.close(descriptors.pop(paths[1]))
        for path in paths[2:4]:
            deadline = time.monotonic() + 5
            while path not in descriptors and time.monotonic() < deadline:
                try:
                    descriptors[path] = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
                except OSError as error:
                    if error.errno != errno.ENXIO:
                        raise
                    time.sleep(0.01)
            assert path in descriptors, "idle worker waited for the blocked first job"
            os.write(descriptors[path], b"alpha\n")
            os.close(descriptors.pop(path))
        for _ in range(10):
            try:
                fd = os.open(paths[4], os.O_WRONLY | os.O_NONBLOCK)
            except OSError as error:
                if error.errno != errno.ENXIO:
                    raise
            else:
                os.close(fd)
                raise AssertionError("scheduler exceeded its bounded reorder frontier")
            time.sleep(0.01)
        os.write(descriptors[paths[0]], b"alpha\n")
        os.close(descriptors.pop(paths[0]))
        deadline = time.monotonic() + 5
        while paths[4] not in descriptors and time.monotonic() < deadline:
            try:
                descriptors[paths[4]] = os.open(paths[4], os.O_WRONLY | os.O_NONBLOCK)
            except OSError as error:
                if error.errno != errno.ENXIO:
                    raise
                time.sleep(0.01)
        assert paths[4] in descriptors, "scheduler did not resume after the frontier advanced"
        os.write(descriptors[paths[4]], b"alpha\n")
        os.close(descriptors.pop(paths[4]))
        stdout, stderr = child.communicate(timeout=5)
        expected = b"".join(str(path).encode() + b":alpha\n" for path in paths)
        assert child.returncode == 0 and stdout == expected and not stderr, (
            child.returncode, stdout, stderr,
        )
    finally:
        for fd in descriptors.values():
            os.close(fd)
        if child.poll() is None:
            child.kill()
            child.communicate(timeout=5)
        for path in paths:
            path.unlink()


def benchmark(binary, rg, fixture, bgrep=None):
    large = fixture / "bench-large.txt"
    with large.open("wb") as stream:
        for index in range(500_000):
            line = f"{index:06d} ordinary service event: completed request and recorded result without incident; status=ok"
            if index % 10_000 == 0:
                line += " needle_rare"
            stream.write((line + "\n").encode())

    dense = fixture / "bench-dense.txt"
    dense.write_bytes(b"abc" * 20000 + b"\n")
    tree = fixture / "bench-tree"
    tree.mkdir()
    (tree / ".ignore").write_text("ignored/\n")
    (tree / ".hidden").write_text("needle_rare\n")
    (tree / "ignored").mkdir()
    (tree / "ignored" / "ignored.txt").write_text("needle_rare\n")
    for index in range(2048):
        directory = tree / f"group{index // 32:02}" / f"dir{index // 8:04}"
        directory.mkdir(parents=True, exist_ok=True)
        body = f"{index:04d} ordinary service event completed request status=ok\n" * 200
        if index % 31 == 0:
            body += f"{index:04d} needle_rare\n"
        (directory / f"file{index:04d}.txt").write_text(body)

    compiler_src = ROOT / "compiler" / "src"
    large_label = f"{large.stat().st_size / 1e6:.1f} MB"
    cases = [
        (f"{large_label} fixed rare-hit count", fixture, ["-F", "-c", "needle_rare", str(large)]),
        (f"{large_label} fixed miss count", fixture, ["-F", "-c", "needle_absent", str(large)]),
        (f"{large_label} fixed dense-hit count", fixture, ["-F", "-c", "ordinary", str(large)]),
        ("20k matches in one line, literal count", fixture, ["-F", "--count-matches", "abc", str(dense)]),
        ("20k matches in one line, regex count", fixture, ["--count-matches", "a.c", str(dense)]),
        ("20k matches, absent pattern first", fixture,
         ["--count-matches", "-e", "z.z", "-e", "a.c", str(dense)]),
        ("20k matches, first pattern wins", fixture,
         ["--count-matches", "-e", "a.c", "-e", "b.c", "-e", "c.a", str(dense)]),
        ("compiler fixed output", ROOT, ["--no-ignore", "-n", "-F", "pub fn ", str(compiler_src)]),
        ("compiler regex count", ROOT, ["--no-ignore", "-c", r"fn [a-z_][a-z_0-9]*\(", str(compiler_src)]),
        ("compiler regex count without literal", ROOT, ["--no-ignore", "-c", r"^[ ]{0,8}[a-z_]{8}", str(compiler_src)]),
        ("compiler unanchored class count", ROOT, ["--no-ignore", "-c", r"[a-z_]{8}", str(compiler_src)]),
        ("compiler end-anchored class count", ROOT, ["--no-ignore", "-c", r"^[a-z_]{16}$", str(compiler_src)]),
        (f"{large_label} unanchored class dense count", fixture, ["-c", r"[0-9]{6}", str(large)]),
        (f"{large_label} unanchored class miss count", fixture, ["-c", r"[0-9]{7}", str(large)]),
        (f"{large_label} unanchored class miss spans", fixture, ["-o", r"[0-9]{7}", str(large)]),
        ("2048-file ignore-aware fixed count", fixture, ["--no-require-git", "-F", "-c", "needle_rare", str(tree)]),
        ("2048-file ignore-aware listing", fixture, ["--no-require-git", "--files", str(tree)]),
        ("2048-file unsorted fixed count", fixture, ["--sort=none", "--no-require-git", "-F", "-c", "needle_rare", str(tree)]),
        ("2048-file unsorted listing", fixture, ["--sort=none", "--no-require-git", "--files", str(tree)]),
    ]
    tools = [("sgrep", binary), ("rg", rg)]
    if bgrep is not None:
        tools.append(("bgrep", bgrep))

    for title, cwd, base_args in cases:
        thread_counts = [1, 8] if "2048-file" in title else [1]
        for threads in thread_counts:
            commands = {
                name: [exe, "--color=never", "--no-heading", "-j", str(threads), *base_args]
                for name, exe in tools
            }

            def checked_result(command, result):
                assert result.returncode in (0, 1) and not result.stderr, (
                    title, command, result.returncode, result.stderr,
                )
                return result.returncode, sorted(result.stdout.splitlines())

            expected = {
                name: checked_result(command, run(command, cwd, timeout=30))
                for name, command in commands.items()
            }
            reference = expected["sgrep"]
            for name, actual in expected.items():
                assert actual == reference, (title, threads, name, actual, reference)

            samples = {name: [] for name, _ in tools}
            for iteration in range(8):
                order = list(commands)
                # Rotate order to reduce systematic cache or thermal bias.
                order = order[iteration % len(order):] + order[:iteration % len(order)]
                for name in order:
                    command = commands[name]
                    start = time.perf_counter()
                    result = run(command, cwd, timeout=30)
                    elapsed = time.perf_counter() - start
                    actual = checked_result(command, result)
                    assert actual == reference, (title, threads, name, actual, reference)
                    if iteration >= 2:
                        samples[name].append(elapsed)
            medians = {
                name: statistics.median(values) * 1000
                for name, values in samples.items()
            }
            detail = " | ".join(
                f"{name} {medians[name]:.2f} ms" for name, _ in tools
            )
            ratio = ""
            if bgrep is not None:
                ratio = f" | sgrep/bgrep {medians['sgrep'] / medians['bgrep']:.2f}x"
            print(f"{title} -j{threads}: {detail}{ratio}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="./build/sweat-stage2")
    parser.add_argument("--binary", default="./build/sgrep")
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--bgrep", help="optional bgrep executable for head-to-head benchmarks")
    args = parser.parse_args()
    compiler = (ROOT / args.compiler).resolve()
    binary = (ROOT / args.binary).resolve()
    leak_binary = ROOT / "build" / "sgrep-leakcheck"
    rg = shutil.which("rg")
    if not rg:
        raise SystemExit("rg must be installed for parity validation")
    if not args.no_build:
        result = run(
            [compiler, "build", "apps/sgrep", "--no-cache", "--release",
             "--strip", "-o", binary], ROOT, timeout=120,
        )
        if result.returncode:
            raise SystemExit(result.stderr.decode(errors="replace"))
    result = run(
        [compiler, "build", "apps/sgrep", "--no-cache", "--release", "--strip",
         "--features", "leak-check", "-o", leak_binary], ROOT, timeout=120,
    )
    if result.returncode:
        raise SystemExit(result.stderr.decode(errors="replace"))
    fixture = ROOT / "build" / f"sgrep-fixtures-{os.getpid()}"
    fixture.mkdir(parents=True)
    passed = 0
    try:
        files = {
            "one.txt": b"alpha\nBeta\nalpha beta\n123\n\nlast alpha",
            "other.txt": b"nothing\nBETA\nbeta42\n",
            "empty.txt": b"",
            "odd.txt": b"-dash\n[a]\nfoo.bar\ncaf\xc3\xa9\n",
            "patterns": b"alpha\nBETA\n",
            "no-patterns": b"",
            "crlf.txt": b"alpha\r\nBeta\r\n",
            "crlf-patterns": b"alpha\r\n",
            "tree/.git/config": b"",
            "tree/.gitignore": b"*.log\nignored/\n",
            "tree/.ignore": b"*.skip\n!keep.skip\n",
            "tree/.rgignore": b"rg-only.txt\n",
            "tree/a.txt": b"alpha\nbeta\n",
            "tree/z.txt": b"alpha\n",
            "tree/a-dir/a.txt": b"alpha\n",
            "tree/a-dir.txt": b"alpha\n",
            "tree/.secret": b"alpha\n",
            "tree/.hidden/a.txt": b"alpha\n",
            "tree/no.log": b"alpha\n",
            "tree/drop.skip": b"alpha\n",
            "tree/keep.skip": b"alpha\n",
            "tree/rg-only.txt": b"alpha\n",
            "tree/ignored/a.txt": b"alpha\n",
            "tree/nested/.ignore": b"local.txt\n",
            "tree/nested/a.txt": b"alpha\n",
            "tree/nested/local.txt": b"alpha\n",
            "tree/nested/no.log": b"alpha\n",
            "outside/.gitignore": b"skip.txt\n",
            "outside/skip.txt": b"alpha\n",
            "outside/good.txt": b"alpha\n",
            "binary.dat": b"alpha\0beta\n",
            "long-line.txt": b"a" * 100000 + b"\n",
            "stream.txt": b"x" * (1048576 - 3) + b"alpha\nALPHA\n" + b"x\n" * 524288 + b"alpha",
            "stream-long.txt": b"x" * 2097152 + b"alpha",
            "stream-binary.dat": b"alpha\n" + b"x\n" * 1048576 + b"\0",
            # The longer first needle is incomplete at the first read boundary.
            # Taking the short match too early would count "abab" twice.
            "stream-spans.txt": b"." * (262144 - 2) + b"abab" + b"." * 1048576 + b"ababab",
            "dense-spans.txt": b"abc" * 20000 + b"\n",
            "wide-literal.txt": b"x" * 5000 + b"\ny\n",
            "span-unicode.txt": "B Bαb B\n中!B!B語\né..abc\n".encode(),
            "mixed-ranges.txt": b"aZA z_123@^~\t\n",
            "anchors.txt": b".\n \n\nfoo.\n.$.\na \n.aa\n",
            "words.txt": (
                b"foo\nfoofoo foo\nxfoo foox\nfoo_bar foo.bar\n-x a-x x-\n"
                b"caf\xc3\xa9 caf\nfoo bar foo\nFoo FOO\n(foo)\nbarfoo\n"
            ),
            "ctx.txt": b"a\nb\nmatch1\nc\nd\ne\nf\nmatch2\nmatch3\ng\nh\n",
            "ctx2.txt": b"match\nx\ny\nz\nmatch\n",
            "types/a.py": b"needle py\n",
            "types/b.rs": b"needle rs\n",
            "types/c.js": b"needle js\n",
            "types/d.md": b"needle md\n",
            "types/e.txt": b"needle txt\n",
            "types/f.swt": b"needle swt\n",
            "types/g.c": b"needle c\n",
            "types/h.hpp": b"needle hpp\n",
            "types/Makefile": b"needle make\n",
            "types/sub/i.py": b"needle sub py\n",
            "types/sub/j.toml": b"needle toml\n",
            "zip/data.txt.gz": gzip.compress(b"hello\nworld wide\nHELLO again\nalpha\n"),
            "zip/plain.txt": b"hello plain\nalpha\n",
            "zip/nested/more.gz": gzip.compress(b"alpha nested\nhello nested\n" * 3),
            "bad.gz": b"this is not gzip data\n",
            # Inner-literal regex cuts: hits that fail before one that matches,
            # anchors on both sides of the literal, and reversed groups.
            "split.txt": (
                b"a_b c_d e_f g_h i_j k_l m_n o_p q_r s_t x_1\n"
                b"_9 9_ __ a__1 Z_1\n"
                b"foo_x bar_x baz_y\n"
                b"key_value = key_val(x)\n"
                b"]b ab xb\n"
                b"q_1_q_2_q_3_q_4_q_5_q_6_q_7_q_8_q_9_q_0_tail\n"
            ),
            "stream-regex.txt": b"plain line\n" * 120000 + b"id_42 tail\n" + b"name_x = 1;\n" * 3,
            "class-runs.txt": b"123456789\n123456\nx1234567z\n\nabc_\nzabc_\nabc_!\n!!!\n1234567",
            "class-start.txt": b"123456 a\n.123456\n12345\n67890\n123x123456\n\x00123456\nx123456",
            "rich-prefilter-hit.txt": b"x" * (262144 - 3) + b"1234567\n" + b"x" * 1048576,
            "rich-prefilter-case.txt": b"x" * 1048576 + b" ABCDEFG\n",
            "rich-prefilter-miss.txt": b"x" * 1048576 + b"\n",
            "rich-prefilter-runs.txt": b"123\n4567\n" * 120000 + b"12345678 9876543",
            "dfa-fallback.txt": b"\n".join(
                bytes(word) for word in itertools.product(b"ab", repeat=12)
            ) + b"\n",
        }
        for name, content in files.items():
            path = fixture / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        if zstd is not None:
            (fixture / "zip" / "data.zst").write_bytes(zstd.compress(b"hello zstd\nalpha zstd\n"))
        (fixture / "tree" / "link.txt").symlink_to("a.txt")
        (fixture / "tree" / "loop").symlink_to(".", target_is_directory=True)
        cases = [
            ["-c", "[a-z]_[0-9]", "split.txt"], ["-n", "[a-z]_[0-9]", "split.txt"],
            ["-c", "[0-9]{7}", "class-runs.txt"], ["-c", "^[0-9]{7}", "class-runs.txt"],
            ["-ac", "[0-9]{6}", "class-start.txt"], ["-acm2", "[0-9]{6}", "class-start.txt"],
            ["-aon", "[0-9]{6}", "class-start.txt"], ["-ac", "[0-9]{7}", "class-start.txt"],
            ["-o", "[0-9]{7}", "class-runs.txt"], ["--count-matches", "[0-9]{3}", "class-runs.txt"],
            ["-c", "^[0-9]{7}$", "class-runs.txt"],
            ["-n", "[0-9]{7}$", "class-runs.txt"],
            ["-o", "[a-z_]{4}$", "class-runs.txt"],
            ["-c", "^[a-z_]{4}$", "class-runs.txt"],
            ["-cm1", "[a-z_]{4}$", "class-runs.txt"],
            ["-o", "([a-z_]{4}$|!!!)", "class-runs.txt"],
            ["-o", "[0-9]{7}", "rich-prefilter-hit.txt"], ["-o", "[0-9]{7}", "rich-prefilter-miss.txt"],
            ["-on", "[0-9]{7}", "rich-prefilter-runs.txt"],
            ["--count-matches", "[0-9]{7}", "rich-prefilter-runs.txt"],
            ["-o", "[0-9]{9}", "rich-prefilter-runs.txt"],
            ["-io", "[a-g]{7}", "rich-prefilter-case.txt"],
            ["-io", "[A-z]", "mixed-ranges.txt"],
            ["-io", "[Z-a]", "mixed-ranges.txt"],
            ["-io", "[0-Z]", "mixed-ranges.txt"],
            ["-io", "[^A-z]", "mixed-ranges.txt"],
            ["-io", r"[\t-Z]", "mixed-ranges.txt"],
            ["-o", "[a-z]+_[0-9]", "split.txt"], ["^_[0-9]", "split.txt"], ["[0-9]_$", "split.txt"],
            ["(foo|baz)_[a-z]", "split.txt"], ["(ba(r|z))_y", "split.txt"],
            ["^[a-z]+_val", "split.txt"], ["_val\\([a-z]\\)$", "split.txt"], ["[]a]b", "split.txt"],
            ["[^]a]b", "split.txt"], ["-c", "[a-z]+_[0-9]_tail", "split.txt"], ["q.*_0_tail$", "split.txt"],
            ["-c", "[a-z]+_[0-9]+ tail", "stream-regex.txt"], ["-c", "^[a-z]+_x = [0-9]", "stream-regex.txt"],
            ["-l", "[a-z]_[0-9]", "stream-regex.txt"], ["--files-without-match", "z_[0-9]", "stream-regex.txt"],
            ["alpha", "one.txt"],
            ["absent", "one.txt"],
            ["-n", "alpha", "one.txt"],
            ["-Hn", "alpha", "one.txt"],
            ["-i", "beta", "one.txt", "other.txt"],
            ["-S", "beta", "one.txt"],
            ["-S", "Beta", "one.txt"],
            ["-is", "Beta", "one.txt"],
            ["-Si", "BETA", "one.txt"],
            ["-Ss", "beta", "one.txt"],
            ["-v", "alpha", "one.txt"],
            ["-x", "alpha", "one.txt"],
            ["-Fx", "alpha", "one.txt"],
            ["-F", "[a]", "odd.txt"],
            ["-F", "café", "odd.txt"],
            ["-Fi", "BETA", "one.txt", "other.txt"],
            ["-Fix", "BETA", "other.txt"],
            ["-Fiv", "alpha", "one.txt"],
            ["-Fix", "", "empty.txt"],
            ["-F", "", "one.txt"],
            ["", "empty.txt"],
            ["--", "-dash", "odd.txt"],
            ["-e", "alpha", "-e", "BETA", "one.txt", "other.txt"],
            ["alpha|BETA|absent", "one.txt", "other.txt"],
            ["-cn", "alpha|BETA|absent", "one.txt", "other.txt"],
            ["-m1", "alpha|BETA", "one.txt", "other.txt"],
            ["-e", "alpha|BETA", "-e", "eta", "one.txt", "other.txt"],
            ["alpha|B.TA", "one.txt", "other.txt"],
            ["-f", "patterns", "one.txt", "other.txt"],
            ["-f", "no-patterns", "one.txt"],
            ["-f", "crlf-patterns", "one.txt"],
            [r"alpha\r$", "crlf.txt"],
            [r"alpha[\r]$", "crlf.txt"],
            ["-c", "alpha", "one.txt", "other.txt"],
            ["-c", "absent", "one.txt"],
            ["-c", "--include-zero", "alpha", "one.txt", "other.txt", "empty.txt"],
            ["-c", "--include-zero", "absent", "one.txt"],
            ["-c", "--include-zero", "--no-include-zero", "absent", "one.txt"],
            ["-c", "--include-zero", "-m0", "alpha", "one.txt"],
            ["-cH0", "--include-zero", "-x", "absent", "one.txt"],
            ["-c", "--include-zero", "-F", "absent", "stream-long.txt"],
            ["--count-matches", "--include-zero", "alpha", "one.txt", "other.txt", "empty.txt"],
            ["--count-matches", "--include-zero", "[0-9]{7}", "rich-prefilter-miss.txt"],
            ["--include-zero", "-zoc", "absent", "zip/data.txt.gz"],
            ["--include-zero", "-c", "absent", "tree"],
            ["-l", "alpha", "one.txt", "other.txt"],
            ["--files-without-match", "alpha", "one.txt", "other.txt"],
            ["--files-without-match", "absent", "empty.txt"],
            ["-q", "alpha", "one.txt"],
            ["-q", "absent", "one.txt"],
            ["-m", "1", "-n", "alpha", "one.txt"],
            ["-m", "0", "alpha", "one.txt"],
            ["-0l", "alpha", "one.txt"],
            ["-H0n", "alpha", "one.txt"],
            ["--no-filename", "alpha", "one.txt", "other.txt"],
            ["--color", "never", "--no-heading", "alpha", "one.txt"],
            ["^alpha$", "one.txt"],
            ["alpha|Beta", "one.txt"],
            ["B.*", "one.txt"],
            ["a?Beta", "one.txt"],
            ["z{0,2}Beta", "one.txt"],
            [r"\.", "odd.txt"],
            ["[0-9]+", "one.txt"],
            [r"\d{3}", "one.txt"],
            ["b.ta", "other.txt"],
            ["(alpha)+", "one.txt"],
            ["(a?)*b", "long-line.txt"],
            ["(a|b)*a(a|b){8}", "dfa-fallback.txt"],
            ["[a-z]{4,5}", "one.txt"],
            ["alpha", "tree"],
            ["alpha", "tree/"],
            ["alpha", "./tree"],
            ["--hidden", "alpha", "tree"],
            ["--no-ignore", "alpha", "tree"],
            ["--hidden", "--no-ignore", "alpha", "tree"],
            ["-g", "*.txt", "alpha", "tree"],
            ["-g", "**/*.txt", "alpha", "tree"],
            ["-g", "tree/**/*.txt", "alpha", "tree"],
            ["-g", "!z.txt", "alpha", "tree"],
            ["-g", "*.txt", "-g", "!z.txt", "alpha", "tree"],
            ["--files", "tree"],
            ["--files", "--hidden", "tree"],
            ["--files", "-g", "*.txt", "tree"],
            ["--sort", "path", "alpha", "tree"],
            ["--sort=path", "alpha", "other.txt", "one.txt"],
            ["alpha", "tree/no.log"],
            ["alpha", "tree/.secret"],
            ["alpha", "tree/link.txt"],
            ["alpha", "outside"],
            ["--no-require-git", "alpha", "outside"],
            ["-a", "-F", "alpha", "binary.dat"],
            ["-Fc", "alpha", "stream.txt"],
            ["-Fic", "alpha", "stream.txt"],
            ["-Fc", "-e", "alpha", "-e", "ALPHA", "stream.txt"],
            ["-Fc", "-m", "1", "alpha", "stream.txt"],
            ["-Fl", "alpha", "stream.txt"],
            ["-F", "--files-without-match", "alpha", "stream.txt"],
            ["-F", "--files-without-match", "absent", "stream.txt"],
            ["-Fq", "alpha", "stream.txt"],
            ["-Fc", "alpha", "stream-long.txt"],
            ["-Fc", "absent", "stream-long.txt"],
            ["-Fac", "alpha", "stream-binary.dat"],
            # -w / --word-regexp
            ["-w", "foo", "words.txt"],
            ["-wn", "foo", "words.txt"],
            ["-wo", "foo", "words.txt"],
            ["-won", "foo", "words.txt"],
            ["-wi", "foo", "words.txt"],
            ["-woi", "FOO", "words.txt"],
            ["-wo", "B", "span-unicode.txt"],
            ["-w", "--vimgrep", "[A-Z]", "span-unicode.txt"],
            ["-wF", "foo.bar", "words.txt"],
            ["-wFo", "foo", "words.txt"],
            ["-wFi", "FOO", "words.txt"],
            ["-wo", "fo*", "words.txt"],
            ["-w", "-o", "-e", "foo", "-e", "bar", "words.txt"],
            ["-wo", "-e", "-x", "words.txt"],
            ["-w", "x", "words.txt"],
            ["-w", "caf", "words.txt"],
            ["-wc", "foo", "words.txt"],
            ["-wv", "foo", "words.txt"],
            ["-wx", "foo", "words.txt"],
            ["-w", "^foo", "words.txt"],
            ["-w", "foo$", "words.txt"],
            ["-w", "--vimgrep", "$", "anchors.txt"],
            ["-w", "--count-matches", "a*$", "anchors.txt"],
            ["-w", "--vimgrep", "-e", "foo", "-e", "a|$", "anchors.txt"],
            ["-w", "--vimgrep", r"\$", "anchors.txt"],
            ["-w", "--vimgrep", "[$]", "anchors.txt"],
            ["-wn", "alpha", "one.txt"],
            ["-wF", "alpha", "one.txt", "other.txt"],
            ["-w", "beta", "one.txt", "other.txt"],
            ["-wl", "beta", "one.txt", "other.txt"],
            ["-w", "alpha", "tree"],
            ["--word-regexp", "-n", "[a-z]+", "words.txt"],
            # -o / --only-matching
            ["-o", "alpha", "one.txt"],
            ["-on", "a", "one.txt"],
            ["-o", "[0-9]", "one.txt"],
            ["-oi", "BETA", "one.txt", "other.txt"],
            ["-oF", "a", "one.txt"],
            ["-oF", "café", "odd.txt"],
            ["-oF", "x" * 5000, "wide-literal.txt"],
            ["-oF", "abc", "dense-spans.txt"],
            ["-o", ".", "span-unicode.txt"],
            ["-o", "^.|.$", "span-unicode.txt"],
            ["-oiF", "-e", "a", "-e", "alpha", "one.txt"],
            ["-oiF", "-e", "alpha", "-e", "a", "one.txt"],
            ["-o", "-e", "alpha", "-e", "beta", "one.txt"],
            ["-o", "^.", "one.txt"],
            ["-o", "a*", "one.txt"],
            ["-o", "", "ctx2.txt"],
            ["-ov", "alpha", "one.txt"],
            ["-ox", "alpha", "one.txt"],
            ["-o", "-m", "1", "a", "one.txt"],
            ["-oc", "a", "one.txt"],
            ["-o0", "alpha", "one.txt", "other.txt"],
            ["-oH", r"b.", "odd.txt"],
            ["-o", "alpha", "tree"],
            ["--only-matching", "-n", "t[a-z]", "one.txt", "other.txt"],
            # -A / -B / -C
            ["-C1", "match", "ctx.txt"],
            ["-n", "-C1", "match", "ctx.txt"],
            ["-A1", "match", "ctx.txt"],
            ["-B2", "-n", "match", "ctx.txt"],
            ["-A", "1", "-n", "match", "ctx.txt"],
            ["--context=1", "match", "ctx.txt"],
            ["--context", "2", "-n", "match", "ctx.txt"],
            ["--after-context", "1", "--before-context=1", "-n", "match2", "ctx.txt"],
            ["-C1", "-A0", "-n", "match", "ctx.txt"],
            ["-A0", "-C1", "-n", "match", "ctx.txt"],
            ["-C0", "-n", "match", "ctx.txt"],
            ["-n", "-C1", "match", "ctx.txt", "ctx2.txt"],
            ["-C1", "match", "ctx.txt", "ctx2.txt"],
            ["-C1", "--no-filename", "-n", "match", "ctx.txt", "ctx2.txt"],
            ["-H", "-B1", "match", "ctx.txt"],
            ["-0", "-n", "-C1", "match", "ctx.txt", "ctx2.txt"],
            ["-v", "-n", "-C1", "^[a-f]$", "ctx.txt"],
            ["-n", "-A2", "-m2", "match", "ctx.txt"],
            ["-B1", "-m1", "match2", "ctx.txt"],
            ["-C1", "-c", "match", "ctx.txt"],
            ["-C1", "-l", "match", "ctx.txt", "ctx2.txt"],
            ["-C5", "-n", "alpha", "one.txt"],
            ["-nB1", "match", "ctx.txt"],
            ["-nC2", "match", "ctx2.txt"],
            ["-A1", "-i", "MATCH3", "ctx.txt"],
            ["-F", "-C1", "-n", "match2", "ctx.txt"],
            ["-o", "-n", "-C1", "atch", "ctx.txt"],
            ["-w", "-C1", "-n", "match", "ctx2.txt"],
            ["-n", "-C1", "alpha", "tree"],
            # --count-matches
            ["--count-matches", "a", "one.txt", "other.txt"],
            ["--count-matches", "a*", "one.txt"],
            ["--count-matches", "-v", "alpha", "one.txt"],
            ["--count-matches", "-F", "alpha", "one.txt"],
            ["--count-matches", "-F", "x" * 5000, "wide-literal.txt"],
            ["--count-matches", "-F", "-e", "abab", "-e", "ab", "stream-spans.txt"],
            ["--count-matches", "-F", "-e", "ab", "-e", "abab", "stream-spans.txt"],
            ["--count-matches", "-i", "ABAB", "stream-spans.txt"],
            ["--count-matches", "-F", "abc", "dense-spans.txt"],
            ["--count-matches", "a.c", "dense-spans.txt"],
            # Keep an absent pattern and a later hit across earlier matches.
            ["--count-matches", "-e", "z.z", "-e", "a.c", "dense-spans.txt"],
            ["--count-matches", "-e", "a.c", "-e", "b.c", "-e", "c.a", "dense-spans.txt"],
            ["--count-matches", "-F", "-m1", "a", "one.txt"],
            ["-ioc", "a", "one.txt"],
            ["--count-matches", "-i", "-F", "BETA", "one.txt", "other.txt"],
            ["--count-matches", "-w", "foo", "words.txt"],
            ["--count-matches", "-m", "1", "a", "one.txt"],
            ["--count-matches", "absent", "one.txt"],
            ["--count-matches", "alpha", "tree"],
            ["-l", "--count-matches", "a", "one.txt"],
            ["--count-matches", "-l", "a", "one.txt"],
            # --vimgrep
            ["--vimgrep", "a", "one.txt"],
            ["--vimgrep", "-i", "beta", "one.txt", "other.txt"],
            ["--vimgrep", "--no-filename", "a", "one.txt"],
            ["--vimgrep", "", "ctx2.txt"],
            ["--vimgrep", "-w", "foo", "words.txt"],
            ["--vimgrep", "-F", "caf", "words.txt"],
            ["--vimgrep", "-0", "match", "ctx2.txt"],
            ["--vimgrep", "-C1", "match", "ctx.txt"],
            ["--vimgrep", "alpha", "tree"],
            # -t / -T
            ["-t", "py", "needle", "types"],
            ["-tpy", "needle", "types"],
            ["--type", "rust", "needle", "types"],
            ["--type=md", "needle", "types"],
            ["-t", "markdown", "needle", "types"],
            ["-T", "py", "needle", "types"],
            ["--type-not=py", "-T", "txt", "needle", "types"],
            ["-t", "py", "-t", "rust", "needle", "types"],
            ["-t", "make", "needle", "types"],
            ["-t", "c", "needle", "types"],
            ["-t", "cpp", "needle", "types"],
            ["-t", "toml", "-n", "needle", "types"],
            ["-t", "js", "--files", "types"],
            ["-T", "js", "--files", "types"],
            ["-t", "py", "needle", "types/b.rs"],
            ["-t", "py", "-g", "*.rs", "needle", "types"],
            ["-t", "txt", "alpha", "tree"],
            # -z / --search-zip
            ["-z", "hello", "zip/data.txt.gz"],
            ["-zn", "hello", "zip/data.txt.gz"],
            ["-zi", "HELLO", "zip/data.txt.gz"],
            ["--search-zip", "-c", "hello", "zip/data.txt.gz", "one.txt"],
            ["-z", "-o", "wor", "zip/data.txt.gz"],
            ["-z", "-C1", "-n", "world", "zip/data.txt.gz"],
            ["-z", "alpha", "zip"],
            ["-z", "-l", "hello", "zip"],
            ["-zF", "-c", "nested", "zip/nested/more.gz"],
        ]
        if zstd is not None:
            cases += [["-z", "-n", "zstd", "zip/data.zst"], ["-z", "-c", "alpha", "zip"]]
        for case in cases:
            # rg normally searches directory results concurrently. Compare line multisets
            # there, while preserving exact bytes/order for explicit files and stdin.
            actual = run([binary, *case], fixture)
            expected = run([rg, "--threads=1", "--color=never", "--no-heading", *case], fixture)
            directory = any((fixture / x).is_dir() for x in case if not x.startswith("-"))
            a, e = actual.stdout, expected.stdout
            if directory and "--sort" not in case and "--sort=path" not in case:
                a, e = sorted(a.splitlines()), sorted(e.splitlines())
            assert (actual.returncode, a) == (expected.returncode, e), (
                case, actual.returncode, actual.stdout, actual.stderr,
                expected.returncode, expected.stdout, expected.stderr,
            )
            assert not actual.stderr, (case, actual.stderr)
            passed += 1
        for mode in ["-Fc", "-Fl", "-Fq", "--files-without-match", "--count-matches"]:
            actual = run([leak_binary, mode, "-F", "alpha", "stream-binary.dat"], fixture)
            assert actual.returncode == 1 and not actual.stdout and not actual.stderr, (
                mode, actual.returncode, actual.stdout, actual.stderr,
            )
            passed += 1
        for ordering in ["--sort=none", "--sort=path", "--sort"]:
            for threads in ["1", "4"]:
                flags = [ordering] if ordering != "--sort" else ["--sort", "none"]
                actual = run([leak_binary, "-j", threads, *flags, "--files", "tree"], fixture)
                expected = run([rg, "--threads=1", *flags, "--files", "tree"], fixture)
                assert (actual.returncode, sorted(actual.stdout.splitlines())) == (
                    expected.returncode, sorted(expected.stdout.splitlines()),
                ), (flags, threads, actual.stderr)
                assert not actual.stderr, (flags, threads, actual.stderr)
                passed += 1
        parallel_cases = [
            ["alpha", "tree"], ["--hidden", "--no-ignore", "alpha", "tree"],
            ["--files", "tree"], ["--sort=path", "alpha", "tree"],
            ["-g", "**/*.txt", "alpha", "tree"], ["-l", "alpha", "tree"],
            ["-c", "alpha", "tree"], ["--files-without-match", "alpha", "tree"],
            ["-0l", "alpha", "tree"], ["-Hn", "alpha", "one.txt", "other.txt"],
            ["-q", "alpha", "one.txt", "other.txt"],
            ["-q", "absent", "tree"], ["alpha", "tree/", "one.txt"],
            ["alpha", "missing", "one.txt"], ["-q", "alpha", "missing", "one.txt"],
            ["(a|b)*a(a|b){8}", "dfa-fallback.txt"],
            ["-Fc", "alpha", "stream.txt", "stream-long.txt"],
            ["-n", "-C1", "alpha", "tree"], ["-C1", "match", "ctx.txt", "ctx2.txt", "one.txt"],
            ["-B1", "-n", "alpha", "tree", "one.txt"], ["-o", "-n", "alpha", "tree"],
            ["--vimgrep", "alpha", "tree"], ["--count-matches", "a", "tree"],
            ["-w", "alpha", "tree"], ["-wo", "foo", "words.txt", "one.txt"],
            ["-t", "txt", "alpha", "tree"], ["-T", "py", "needle", "types"],
            ["-z", "alpha", "zip"],
            ["-zc", "--sort=path", "alpha", "zip"],
            ["-z", "--files", "zip"],
            ["-zq", "hello", "zip"],
        ]
        for threads in ["1", "2", "4", "0"]:
            for case in parallel_cases:
                serial = run([binary, *case], fixture)
                actual = run([leak_binary, "-j", threads, *case], fixture)
                assert (actual.returncode, actual.stdout, actual.stderr) == (
                    serial.returncode, serial.stdout, serial.stderr
                ), (threads, case, actual.stdout, actual.stderr, serial.stdout, serial.stderr)
                passed += 1
        for flag in ["-j2", "--threads=2"]:
            actual = run([leak_binary, flag, "alpha", "tree"], fixture)
            serial = run([binary, "alpha", "tree"], fixture)
            assert (actual.returncode, actual.stdout, actual.stderr) == (
                serial.returncode, serial.stdout, serial.stderr
            ), (flag, actual.stderr)
            passed += 1
        # sgrep's glob dialect keeps brackets literal. Rules in a child
        # directory can anchor names locally and override earlier rules.
        glob_tree = fixture / "glob-tree"
        (glob_tree / "sub/deep").mkdir(parents=True)
        (glob_tree / "sub/.ignore").write_text("/root.txt\r\n*.tmp\n!deep/keep.tmp\n[a].txt\n")
        for name in ["root.txt", "deep/root.txt", "drop.tmp", "deep/keep.tmp", "[a].txt", "a.txt"]:
            (glob_tree / "sub" / name).write_text("test\n")
        for flags, expected in [
            ([], ["a.txt", "deep/keep.tmp", "deep/root.txt"]),
            (["-g", "*.txt", "-g", "!a.txt"], ["[a].txt", "deep/root.txt", "root.txt"]),
            (["-g", "[a].txt"], ["[a].txt"]),
        ]:
            actual = run([binary, "--files", *flags, "glob-tree"], fixture)
            assert actual.returncode == 0 and not actual.stderr, (flags, actual.stderr)
            assert sorted(actual.stdout.decode().splitlines()) == [
                "glob-tree/sub/" + path for path in expected
            ], (flags, actual.stdout)
            passed += 1
        # Exercise many more jobs than workers, including output larger than one buffer.
        many = fixture / "many"
        many.mkdir()
        for index in range(144):
            directory = many / f"d{index:03}"
            directory.mkdir()
            (directory / "a.txt").write_bytes(b"alpha long matching line\n" * 3000)
            (directory / "drop.skip").write_bytes(b"alpha\n")
        (many / ".ignore").write_text("*.skip\n")
        serial = run([binary, "alpha", many], fixture)
        for attempt in range(3):
            actual = run([leak_binary, "-j4", "alpha", many], fixture)
            assert (actual.returncode, actual.stdout, actual.stderr) == (
                serial.returncode, serial.stdout, serial.stderr
            ), (attempt, actual.returncode, actual.stderr)
            passed += 1
        concurrent_fifo_check(leak_binary, fixture)
        passed += 1
        for case, data in [
            (["-n", "alpha"], b"alpha\nother\nalpha"),
            (["-H", "alpha", "-"], b"alpha\n"),
            (["-c", "alpha", "-"], b"alpha\nalpha\n"),
            (["-H", "--count-matches", "-F", "-e", "abab", "-e", "ab", "-"],
             b"." * 8190 + b"abab" + b"ab" * 10000),
            (["-ioc", "a", "-"], b"Alpha\nA\nA"),
            (["--include-zero", "--count-matches", "xyz", "-"], b"abc\n"),
            (["-e", "alpha", "-", "other.txt"], b"alpha\n"),
            (["-f", "-", "one.txt"], b"alpha\n"),
        ]:
            actual = run([leak_binary, "-j4", *case], fixture, data)
            expected = run([rg, "--color=never", *case], fixture, data)
            assert (actual.returncode, actual.stdout) == (expected.returncode, expected.stdout), (
                case, actual.stdout, actual.stderr, expected.stdout,
            )
            passed += 1
        for case in [["alpha"], ["--files"]]:
            actual = run([binary, *case], fixture / "tree")
            expected = run([rg, "--threads=1", *case], fixture / "tree")
            assert (actual.returncode, sorted(actual.stdout.splitlines())) == (
                expected.returncode, sorted(expected.stdout.splitlines())
            ), (case, actual.stdout, actual.stderr, expected.stdout)
            passed += 1
        for case in [
            ["["], ["("], ["*"], ["?"], ["{2}"], ["[z-a]"], ["\\"],
            ["x{99999999999999999999999}"],
            ["-i", "[a-Z]"],
            ["-e", "alpha\nBETA", "one.txt"], ["-F", "alpha\nBeta", "one.txt"],
            ["-e"], ["-m", "no", "alpha"], ["alpha", "missing"],
            ["alpha", "missing", "one.txt"], ["--not-an-option", "alpha"],
            ["-t", "nope", "alpha", "one.txt"], ["-A"], ["-C", "x", "alpha", "one.txt"],
        ]:
            actual = run([binary, *case], fixture, b"alpha\n")
            expected = run([rg, *case], fixture, b"alpha\n")
            assert actual.returncode == expected.returncode == 2, (case, actual.stderr)
            assert actual.stderr, case
            passed += 1
        for value in ["33", "-1", "not-a-number"]:
            actual = run([binary, "--threads", value, "alpha", "one.txt"], fixture)
            assert actual.returncode == 2 and actual.stderr, (value, actual.stderr)
            passed += 1
        for case in [
            ["-P", "alpha"], ["--json", "-c", "alpha"], ["-L", "alpha"],
            [r"\bword\b"], ["(?i)word"], ["a+?"], ["é"],
            ["-i", r"\D"], ["-i", r"\W"], ["-i", r"\S"],
            ["(" * 70 + "x" + ")" * 70 + "literal"],
        ]:
            actual = run([binary, *case], fixture, b"alpha\n")
            assert actual.returncode == 2 and actual.stderr, (case, actual.stderr)
            passed += 1
        # Corrupt compressed input is an error for that file only, as in rg.
        actual = run([binary, "-z", "-H", "hello", "zip/data.txt.gz", "bad.gz"], fixture)
        expected = run([rg, "--threads=1", "-z", "-H", "hello", "zip/data.txt.gz", "bad.gz"], fixture)
        assert (actual.returncode, actual.stdout) == (expected.returncode, expected.stdout) == (
            2, b"zip/data.txt.gz:hello\n"
        ), (actual.returncode, actual.stdout, actual.stderr)
        assert actual.stderr and b"bad.gz" in actual.stderr, actual.stderr
        passed += 1
        # rg has no built-in sweat type; sgrep adds one for *.swt.
        actual = run([binary, "-t", "sweat", "needle", "types"], fixture)
        assert (actual.returncode, actual.stdout) == (0, b"types/f.swt:needle swt\n"), actual
        passed += 1
        actual = run([binary, "--type-list"], fixture)
        assert actual.returncode == 0 and b"py: *.py, *.pyi\n" in actual.stdout, actual
        passed += 1
        # Quiet success takes precedence over earlier read failures, just like rg.
        actual = run([binary, "-q", "alpha", "missing", "one.txt"], fixture)
        assert actual.returncode == 0 and not actual.stdout
        passed += 1
        # --json structured NDJSON parity with rg (ignoring wall-clock elapsed fields).
        import json as _json
        def norm_json_stream(raw_bytes):
            recs = [_json.loads(line) for line in raw_bytes.decode("utf-8").splitlines() if line.strip()]
            out = []
            for r in recs:
                t = r["type"]
                if t == "summary":
                    out.append({"type": "summary"})
                elif t == "end":
                    st = r["data"]["stats"]
                    out.append({"type": "end", "path": r["data"]["path"], "matched_lines": st["matched_lines"], "matches": st["matches"], "bytes_searched": st["bytes_searched"]})
                else:
                    out.append(r)
            return out
        for case, stdin_data in [
            (["--json", "alpha", "one.txt"], None),
            (["--json", "-A", "1", "alpha"], b"alpha beta alpha\ngamma\ndelta\n"),
            (["--json", "-v", "alpha"], b"alpha\nbeta\n"),
            (["--json", "-r", "[$0]", "alpha"], b"alpha beta alpha\n"),
            (["--json", "-r", 'name="${1}"\t$$:$2', "([a-z]+)=([0-9]+)"], b"foo=42 bar=7\n"),
            (["--json", "alpha", "one.txt", "other.txt"], None),
            (["--json", "-e", "z.z", "-e", "a.c", "-e", "a."], b"abcabczazabc\nabc\n"),
            (["--json", "-e", "a+", "-e", "$"], "aaé🙂aa\n".encode()),
        ]:
            actual = run([binary, *case], fixture, stdin_data)
            expected = run([rg, "--threads=1", *case], fixture, stdin_data)
            assert actual.returncode == expected.returncode == 0, (case, actual.stderr)
            assert norm_json_stream(actual.stdout) == norm_json_stream(expected.stdout), (
                case, norm_json_stream(actual.stdout), norm_json_stream(expected.stdout)
            )
            passed += 1
        # -r / --replace parity with rg (including $0, $$, capture groups $1/$2, -o, -n, --vimgrep).
        for case, stdin_data in [
            (["-r", "[$0]", "alpha"], b"alpha beta alpha\ngamma\n"),
            (["-r", "[$0]", "-e", "a.", "-e", "a.c", "-e", "c.a"], b"abcabcaca\n"),
            (["--replace=$$$0", "alpha"], b"alpha\n"),
            (["-r", "$2:$1", "([a-z]+)=([0-9]+)"], b"foo=42 bar=7\n"),
            (["-o", "-r", "${2}_${1}", "([a-z]+)=([0-9]+)"], b"foo=42 bar=7\n"),
            (["-n", "-r", "X", "alpha", "one.txt"], None),
            (["--vimgrep", "-r", "X", "alpha", "one.txt"], None),
            (["-F", "-r", "Z", "alpha"], b"alpha beta\n"),
            (["-F", "-r", "", "alpha"], b"alpha beta alpha\n"),
            (["-F", "-o", "-m1", "-n", "-r", "long" * 80 + "[$0]", "alpha"],
             b"miss\nalpha beta alpha\nalpha\n"),
            (["-F", "-o", "-i", "-H", "-0", "alpha", "one.txt"], None),
            (["-F", "-o", "-r", "$$$0", "-e", "a", "-e", "ab"], b"ababa\n"),
            (["-r", "[$0]", "-m1", "-A2", "alpha"], b"alpha\nx alpha alpha z\nlast\n"),
            (["--vimgrep", "-r", "[$0]", "alpha"], b"alpha beta alpha\n"),
            (["--vimgrep", "-o", "alpha"], b"alpha beta alpha\n"),
            (["--vimgrep", "-o", "-r", "[$0]", "alpha"], b"alpha beta alpha\n"),
            (["--vimgrep", "-o", "-F", "-r", "", "alpha"], b"alpha beta alpha\n"),
            (["--vimgrep", "-o", "-r", "$2", "([a-z]+)=([0-9]+)"], b"foo=42 bar=7\n"),
            (["--vimgrep", "-v", "-r", "[$0]", "abc"], b"abc\nother\n"),
            (["--vimgrep", "-F", "-r", "", "alpha"], b"alpha beta alpha\n"),
            (["--vimgrep", "-r", "$2", "([a-z]+)=([0-9]+)"], b"foo=42 bar=7\n"),
            (["-i", "-o", "-r", "$2 $$ ${1} ${0} $3", "([a-z]+)=([0-9]+)"], b"Foo=42 BAR=7\n"),
            (["-r", "π${0}☂", "-F", "ab"], b"ab a ab\n"),
        ]:
            actual = run([binary, *case], fixture, stdin_data)
            expected = run([rg, "--threads=1", *case], fixture, stdin_data)
            assert (actual.returncode, actual.stdout) == (expected.returncode, expected.stdout), (
                case, actual.stdout, expected.stdout, actual.stderr
            )
            passed += 1
        # Deliberate binary policy is tested independently, not misrepresented as parity.
        actual = run([binary, "alpha", "binary.dat"], fixture)
        assert actual.returncode == 1 and not actual.stdout
        passed += 1
        elf = run(["readelf", "-l", binary], ROOT)
        assert elf.returncode == 0 and b"INTERP" not in elf.stdout and b"RWE" not in elf.stdout
        print(f"sgrep: {passed} focused cases passed; native ELF has no interpreter/RWX segment")
        if args.benchmark:
            bgrep = Path(args.bgrep).resolve() if args.bgrep else None
            if bgrep is not None and not bgrep.is_file():
                raise SystemExit(f"bgrep executable not found: {bgrep}")
            benchmark(binary, Path(rg), fixture, bgrep)
    finally:
        shutil.rmtree(fixture)


if __name__ == "__main__":
    main()
