#!/usr/bin/env python3
"""Focused tests for std.regex large-text scanning paths.

Exercises word boundaries, multiline/full anchors, UTF-8 fallback, the
hoisted batch literal finder, the batch cut-vertex loop, and the multiline
newline-skip scan.  Checks exact spans, offsets, full-match semantics,
empty-match progress, Unicode and byte behavior, zero leaks, and a
deterministic differential against Python's re (ASCII shorthand classes)
for whole-match spans and booleans.
"""

import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name} {detail}")


def run_cmd(cmd, timeout=120):
    return subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout
    )


def build_and_run(td, name, src, extra_flags=None, runner=None):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    cmd = [SWEAT, "build", fpath, "-o", bpath, "--human"]
    if extra_flags:
        cmd += extra_flags
    b = run_cmd(cmd)
    if b.returncode != 0:
        return None, f"build failed ({b.returncode}): {b.stderr}{b.stdout}"
    r = run_cmd((runner or []) + [bpath])
    if r.returncode != 0:
        return r, f"exit {r.returncode}: stdout={r.stdout!r} stderr={r.stderr!r}"
    return r, None


def sweat_str(s):
    out = []
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


API_SRC = r"""module regex_search_paths_api
use std.io (println)
use std.regex (Regex)
use std.rt (heap_live_count, to_usize)

fn spans_str(pat: String, text: String) -> String {
  let re = Regex.compile(pat)
  var out = ""
  for sp in re.find_all_spans(text) { out = out + "{sp.0}:{sp.1} " }
  out
}

fn span_at_str(pat: String, text: String, from: USize) -> String {
  let re = Regex.compile(pat)
  match re.find_span_at(text, from) {
    .some(sp) { return "{sp.0}:{sp.1}" }
    .none { return "none" }
  }
  "none"
}

fn flags_str(pat: String, text: String) -> String {
  let re = Regex.compile(pat)
  "{re.is_match(text) ? 1 : 0}/{re.is_full_match(text) ? 1 : 0}"
}

fn build_lines(n: Int) -> String {
  var b = Bytes.with_capacity(to_usize(n) * 20usize)
  for i in n {
    if i > 0 { b.push(10u8) }
    b.extend("alpha")
    if i % 3 == 0 { b.extend(" beta") }
    if i % 7 == 0 { b.extend(" needle") }
  }
  b.as_string()
}

fn run() -> Unit {
  /* Literal batch scans: single byte, repeated/overlapping, Unicode, gaps. */
  assert spans_str("a", "aaaaa") == "0:1 1:2 2:3 3:4 4:5 "
  assert spans_str("aa", "aaaaa") == "0:2 2:4 "
  assert spans_str("aba", "ababaaba") == "0:3 5:8 "
  assert spans_str("é", "xééyé") == "1:3 3:5 6:8 "
  assert spans_str("éé", "xééyééé") == "1:5 6:10 "
  assert spans_str("x@a", "x@a@x@a") == "0:3 4:7 "
  assert spans_str("zzz", "ababa") == ""
  assert spans_str("a", "éaéa") == "2:3 5:6 "
  assert span_at_str("aa", "aaaaa", 1usize) == "1:3"
  assert span_at_str("aa", "aaaaa", 2usize) == "2:4"
  assert span_at_str("aa", "aaaaa", 3usize) == "3:5"
  assert span_at_str("éé", "xééyééé", 3usize) == "6:10"
  assert span_at_str("éé", "xééyééé", 2usize) == "none"

  /* Word boundaries, anchors, Unicode/byte edges, and empty matches. */
  assert spans_str("\\b[a-z]+\\b", "  hi there  ") == "2:4 5:10 "
  assert spans_str("\\b[a-z]+\\b", "abc-def_ghi 123") == "0:3 "
  assert spans_str("\\b[a-z]+\\b", "éabcé xyz") == "2:5 8:11 "
  assert spans_str("\\b[a-z]", "xb22éy2_ 12_β ay") == "0:1 6:7 16:17 "
  assert span_at_str("\\b[a-z]", "xb22éy2_ 12_β ay", 1usize) == "6:7"
  assert span_at_str("\\b[a-z]", "xb22éy2_ 12_β ay", 7usize) == "16:17"
  assert spans_str("(?m)^[a-z]+$", "é\nabc\n") == "3:6 "
  assert span_at_str("(?m)^[a-z]+$", "é\nabc\n", 0usize) == "3:6"
  assert span_at_str("(?m)^[a-z]+$", "é\nabc\n", 1usize) == "none"
  assert span_at_str("(?m)^[a-z]+$", "é\nabc\n", 3usize) == "3:6"
  assert span_at_str("(?m)^[a-z]+$", "é\nabc\n", 7usize) == "none"
  assert spans_str("(?m)^.*", "a\nb\nc") == "0:1 2:3 4:5 "
  assert spans_str("(?m)^", "a\nb\n") == "0:0 2:2 4:4 "
  assert spans_str("(?m)$", "a\nb\n") == "1:1 3:3 4:4 "
  assert spans_str("^a+$", "aaab") == ""
  assert span_at_str("^a+$", "aaa", 0usize) == "0:3"
  assert span_at_str("^a+$", "aaa", 1usize) == "none"
  assert spans_str("\\b\\s{0,2}|\\.?.+?\\b\\W?", "yy@0. z@_") ==
    "0:0 1:3 3:3 4:4 5:6 6:6 7:7 8:8 9:9 "
  assert flags_str("\\b\\s{0,2}|\\.?.+?\\b\\W?", "yy@0. z@_") == "1/1"
  assert spans_str("a\\b", "aé a") == "0:1 4:5 "
  assert spans_str("\\ba", "éa a") == "2:3 4:5 "
  assert spans_str("\\B", "hello") == "1:1 2:2 3:3 4:4 "
  assert flags_str("^abc$", "abc") == "1/1"
  assert flags_str("^abc$", "abcd") == "0/0"
  assert flags_str("(?m)^abc$", "x\nabc\ny") == "1/0"
  assert flags_str("(?m)^abc$", "abc") == "1/1"
  assert flags_str("a\\b", "aé") == "1/0"
  assert flags_str("\\ba", "éa") == "1/0"

  /* Capture-bearing pattern spans still use the DFA without capture data. */
  assert spans_str("(?m)^([a-z]+)$", "ab\ncd\n") == "0:2 3:5 "
  assert spans_str("\\b(\\w+)@(\\w+)\\b", "x a@b y") == "2:5 "

  /* Large-text batch paths: multiline line scan, word boundaries, literal. */
  let text = build_lines(700)
  let n = text.len()
  let line_spans = Regex.compile("(?m)^alpha").find_all_spans(text)
  assert line_spans.len() == 700usize
  assert line_spans[0usize].0 == 0usize && line_spans[0usize].1 == 5usize
  assert line_spans[699usize].1 < n
  assert Regex.compile("^alpha").find_all_spans(text).len() == 1usize
  let word_spans = Regex.compile("\\b[a-z]+\\b").find_all_spans(text)
  assert word_spans.len() == 1034usize
  let lit_spans = Regex.compile("needle").find_all_spans(text)
  assert lit_spans.len() == 100usize
  assert lit_spans[0usize].0 == 11usize
  assert lit_spans[99usize].0 < n
  let line_anchored = Regex.compile("(?m)^alpha beta$").find_all_spans(text)
  assert line_anchored.len() == 200usize
  assert Regex.compile("needle").is_match(text)
  assert !Regex.compile("(?m)^needle").is_match(text)
  assert !Regex.compile("needle").is_full_match(text)
  assert spans_str("needle", "needle needle") == "0:6 7:13 "
}

fn main() io -> Unit {
  run()
  assert heap_live_count() == 0u64
  println("regex-search-dfa-ok")
}
"""


FIXED_DIFF = [
    (r"\b[a-z]+\b", "  hi there  "),
    (r"\b[a-z]+\b", "abc-def_ghi 123"),
    (r"\b[a-z]+\b", "éabcé xyz"),
    (r"\b[a-z]", "xb22éy2_ 12_β ay"),
    (r"\b\w+\b", "héllo wörld"),
    (r"(?m)^[a-z]+$", "é\nabc\n"),
    (r"(?m)^.*$", "a\n\nbc\n"),
    (r"(?m)^.*", "a\nb\nc"),
    (r"(?m)^", "a\nb\n"),
    (r"(?m)$", "a\nb\n"),
    (r"^$", ""),
    (r"^$", "a"),
    (r"\b", "hi there"),
    (r"\B", "hello"),
    (r"a\b", "a ba ab a"),
    (r"\ba", "a ba ab a"),
    (r"a\b", "aé a"),
    (r"\ba", "éa a"),
    (r"^a+$", "aaa"),
    (r"^a+$", "aaab"),
    (r"^a+$", "baaa"),
    (r"(?i)^abc$", "AbC"),
    (r"\b\s{0,2}|\.?.+?\b\W?", "yy@0. z@_"),
    (r"aa", "aaaaa"),
    (r"éé", "xééyééé"),
    (r"x@a", "x@a@x@a"),
    (r"\b\w+@\w+\b", "x a@b y"),
    (r"(?m)^([a-z]+)$", "ab\ncd\n"),
    (r"(?s)^.*$", "a\nb\nc"),
    (r"\b[a-z]+@[a-z]+\.[a-z]+\b", "x a@b.com y z@q.org"),
]


def random_cases():
    rng = random.Random(4242)
    atoms = [
        "a", "b", "c", "x", "0", "1", " ", "_", "-", "@", r"\.", r"\n",
        "[a-z]", "[0-9]", "[^a-z]", "[a-c0-3]", r"\w", r"\W", r"\s", r"\S",
        r"\d", ".", "(?:ab)", "(?:a|b)", "(?:[a-z]+)",
    ]
    asserts = [r"\b", r"\B", "^", "$"]
    quants = ["", "*", "+", "?", "*?", "+?", "??", "{2}", "{1,3}", "{0,2}", "{2,}"]
    flags = ["", "(?m)", "(?s)", "(?i)", "(?m)(?i)", "(?m)(?s)"]
    chars = list("abcxyz0123 _-@.\n") + ["é", "β"]

    def gen_pat():
        parts = []
        if rng.random() < 0.15:
            parts.append(rng.choice(flags))
        for _ in range(rng.randint(1, 4)):
            if rng.random() < 0.25:
                parts.append(rng.choice(asserts))
            parts.append(rng.choice(atoms) + rng.choice(quants))
            if rng.random() < 0.15:
                parts.append("|")
                parts.append(rng.choice(atoms) + rng.choice(quants))
        p = "".join(parts)
        try:
            re.compile(p, re.ASCII)
        except re.error:
            return None
        if any(x in p for x in ["(?x", "(?P", "(?=", "(?!", "(?<", "\\1"]):
            return None
        return p

    cases = []
    while len(cases) < 120:
        p = gen_pat()
        if not p:
            continue
        t = "".join(rng.choice(chars) for _ in range(rng.randint(0, 25)))
        cases.append((p, t))
    return cases


def expected_line(idx, pat, text):
    r = re.compile(pat, re.ASCII)
    bytepos = [0]
    for ch in text:
        bytepos.append(bytepos[-1] + len(ch.encode()))
    spans = []
    pos = 0
    while pos <= len(text):
        m = r.search(text, pos)
        if not m:
            break
        s, e = m.span()
        spans.append((bytepos[s], bytepos[e]))
        if e > s:
            pos = e
        elif e >= len(text):
            break
        else:
            pos = e + 1
    out = str(idx)
    for s, e in spans:
        out += f" {s}:{e}"
    out += f" full={1 if r.fullmatch(text) else 0} match={1 if r.search(text) else 0}"
    return out


def diff_program(cases):
    lines = [
        "module regex_search_paths_diff",
        "use std.io (println)",
        "use std.regex (Regex)",
        "fn run(idx: Int, pat: String, text: String) io -> Unit {",
        "  let re = Regex.compile(pat)",
        "  if !re.is_valid() { println(\"{idx} INVALID\"); return }",
        "  var out = \"{idx}\"",
        "  for sp in re.find_all_spans(text) { out = out + \" {sp.0}:{sp.1}\" }",
        "  out = out + \" full={re.is_full_match(text) ? 1 : 0} match={re.is_match(text) ? 1 : 0}\"",
        "  println(out)",
        "}",
        "fn main() io -> Unit {",
    ]
    for idx, (pat, text) in enumerate(cases):
        lines.append(f"  run({idx}, {sweat_str(pat)}, {sweat_str(text)})")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main():
    global SWEAT
    if len(sys.argv) >= 3 and sys.argv[1] == "--compiler":
        SWEAT = os.path.abspath(sys.argv[2])
    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}")
        return 1
    print(f"Running test_regex_search_dfa.py using {SWEAT}")

    with tempfile.TemporaryDirectory() as td:
        r, err = build_and_run(td, "regex_search_paths_api", API_SRC)
        check(
            err is None and r.stdout.strip() == "regex-search-dfa-ok",
            "literal/cut batch scans, multiline skip, large text, Unicode edges (0 leaks)",
            err or repr(r.stdout if r else ""),
        )
        if err is None and QEMU_A64:
            r2, err2 = build_and_run(
                td,
                "regex_search_paths_api_a64",
                API_SRC,
                extra_flags=["--target", "aarch64-linux"],
                runner=[QEMU_A64],
            )
            check(
                err2 is None and r2.stdout.strip() == "regex-search-dfa-ok",
                "search paths suite runs on aarch64-linux under qemu",
                err2 or repr(r2.stdout if r2 else ""),
            )

        cases = FIXED_DIFF + random_cases()
        r, err = build_and_run(td, "regex_search_dfa_diff", diff_program(cases))
        if err is not None:
            check(False, "differential vs Python re (build/run)", err)
        else:
            lines = r.stdout.strip().splitlines()
            bad = []
            for idx, (pat, text) in enumerate(cases):
                exp = expected_line(idx, pat, text)
                got = lines[idx] if idx < len(lines) else "missing"
                if got != exp:
                    bad.append((idx, pat, text, exp, got))
            check(
                not bad,
                f"differential vs Python re ({len(cases)} spans/full/match cases)",
                repr(bad[:5]),
            )

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
