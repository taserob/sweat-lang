#!/usr/bin/env python3
"""Focused tests for std.regex capture groups and inline flags (GAP-09).

Covers Match.group_count/group_span/group_text/group with group 0,
nonparticipating and empty groups, nested and repeated groups, (?:...)
and (?i)/(?m)/(?s) front and scoped flags, find_at offsets, the
RX_MAX_GROUPS bound, streaming RegexMatcher equivalence for the new
ops, adversarial bounded-Pike cases, bounded capture-template
replacement ($0/$1/$$, invalid references, output/match/work limits,
zero-length progress, Match.expand), and a small differential check
against Python's stdlib `re` for compatible patterns. Byte spans are
compared: Python codepoint spans are converted to UTF-8 byte offsets.
"""

import os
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


def run_cmd(cmd, timeout=60):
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


API_SRC = r"""module regex_caps_api
use std.io (println)
use std.regex (Regex, Match, RX_MAX_GROUPS)
use std.rt (heap_live_count)

fn repeat_str(s: String, n: Int) -> String {
  var out = ""
  var i = 0
  while i < n { out = out + s; i += 1 }
  out
}

fn span_ok(m: Match, i: USize, s: USize, e: USize) -> Bool {
  match m.group_span(i) {
    .some(pair) { let (a, b) = pair; return a == s && b == e }
    .none { return false }
  }
}

fn grp(m: Match, ref hay: String, i: USize) -> Option[String] {
  m.group_text(ref hay, i)
}

fn stream_eq(pat: String, text: String) -> Bool {
  var re = Regex.compile(pat)
  var m = match re.matcher() { .ok(v) { v } .err(_) { return false } }
  let expected = re.is_match(text)
  let _ = (inout m).reset()
  for byte in text.as_bytes() { let _ = (inout m).advance(byte) }
  (inout m).finish() == expected
}

fn detached_match() -> Match {
  let hay = "xaaabbz"
  Regex.compile("(a+)(b*)").find(hay).unwrap_or(Match(start: 99usize, end: 99usize, text: ""))
}

fn run() -> Unit {
  assert RX_MAX_GROUPS == 64
  /* Basic, nested, repeated and nonparticipating groups. */
  var re = Regex.compile("(a+)(b*)")
  let hay = "xaaabbz"
  let m = re.find(hay).unwrap_or(Match(start: 99usize, end: 99usize, text: ""))
  assert m.group_count() == 3usize
  assert span_ok(m, 0usize, 1usize, 6usize) && grp(m, ref hay, 0usize) == Option.some("aaabb")
  assert span_ok(m, 1usize, 1usize, 4usize) && grp(m, ref hay, 1usize) == Option.some("aaa")
  assert span_ok(m, 2usize, 4usize, 6usize) && grp(m, ref hay, 2usize) == Option.some("bb")
  assert m.group_span(3usize).is_none() && grp(m, ref hay, 3usize).is_none()
  assert m.group(1usize) == Option.some("aaa")
  assert m.group(2usize) == Option.some("bb")
  assert m.group(0usize) == Option.some("aaabb")
  assert m.group(3usize).is_none()
  /* group() reads only the stored whole-match text (relative offsets),
     so it stays correct after the original haystack is gone and is
     unaffected by later haystack values. */
  let detached = detached_match()
  let later_haystack = "zzzzzzzzzz"
  assert detached.group(1usize) == Option.some("aaa")
  assert detached.group(2usize) == Option.some("bb")
  assert grp(detached, ref later_haystack, 1usize) == Option.some("zzz")

  let alt = Regex.compile("((a)|(b))+")
  let hab = "ab"
  let ma = alt.find(hab).unwrap_or(Match(start: 99usize, end: 99usize, text: ""))
  assert ma.group_count() == 4usize
  assert span_ok(ma, 1usize, 1usize, 2usize)
  assert span_ok(ma, 2usize, 0usize, 1usize)
  assert span_ok(ma, 3usize, 1usize, 2usize)

  let opt = Regex.compile("(a+)(b+)?")
  let hoa = "aa"
  let mo = opt.find(hoa).unwrap_or(Match(start: 99usize, end: 99usize, text: ""))
  assert mo.group_span(2usize).is_none() && grp(mo, ref hoa, 2usize).is_none()

  /* Empty participating group is Some with an empty span/text. */
  let emp = Regex.compile("(a*)")
  let mb = emp.find("b").unwrap_or(Match(start: 99usize, end: 99usize, text: ""))
  assert span_ok(mb, 1usize, 0usize, 0usize) && grp(mb, ref mb.text, 1usize) == Option.some("")

  /* Non-capturing and scoped-flag groups do not consume a group number. */
  let nc = Regex.compile("(?:x)(a)(?i:b)(c)")
  let hnc = "xaBc"
  let mn = nc.find(hnc).unwrap_or(Match(start: 99usize, end: 99usize, text: ""))
  assert mn.group_count() == 3usize && grp(mn, ref hnc, 1usize) == Option.some("a")
  assert grp(mn, ref hnc, 2usize) == Option.some("c")

  /* Flags: front (?i)/(?m)/(?s), scoped (?i:...) and negation (?-i). */
  let hci = "xABCy"
  assert grp(Regex.compile("(?i)(abc)").find(hci).unwrap_or(Match(start: 9usize, end: 9usize, text: "")), ref hci, 1usize) == Option.some("ABC")
  assert Regex.compile("(?i:ab)c").is_match("ABc")
  assert Regex.compile("(?i:ab)C").is_match("ABC") && !Regex.compile("(?i:ab)C").is_match("ABc")
  assert Regex.compile("(?m)^b").is_match("a\nb")
  assert Regex.compile("(?m)(a$)").is_match("a\nb")
  assert Regex.compile("(?m)^(a+)$").is_match("aa\nbb")
  assert Regex.compile("(?s)(a.*b)").is_match("a\nb")
  assert !Regex.compile("(a.c)").is_match("a\nc")
  assert Regex.compile("(?s)(a.c)").is_match("a\nc")
  assert Regex.compile("(?i)^(abc)$").is_full_match("ABC")
  assert Regex.compile("(?s)^(.+)$").is_full_match("a\nb")
  assert Regex.compile("(?-i)(a)").is_match("a") && !Regex.compile("(?-i)(a)").is_match("A")

  /* find_at keeps absolute byte offsets; UTF-8 spans are byte based. */
  let off = Regex.compile("(b+)(c*)")
  let hoff = "aabbcc"
  let mf = off.find_at(hoff, 3usize).unwrap_or(Match(start: 99usize, end: 99usize, text: ""))
  assert span_ok(mf, 1usize, 3usize, 4usize) && grp(mf, ref hoff, 2usize) == Option.some("cc")
  let uni = Regex.compile("(é)(x)")
  let huni = "ééx"
  let mu = uni.find_at(huni, 2usize).unwrap_or(Match(start: 99usize, end: 99usize, text: ""))
  assert span_ok(mu, 1usize, 2usize, 4usize) && grp(mu, ref huni, 2usize) == Option.some("x")
  assert grp(mu, ref huni, 1usize) == Option.some("é")

  /* Manually built Match: group 0 synthesizes from start/end, other
     groups are None, and out-of-haystack spans yield None (no trap). */
  let manual = Match(start: 99usize, end: 99usize, text: "")
  assert manual.group_count() == 1usize
  assert span_ok(manual, 0usize, 99usize, 99usize)
  assert manual.group_span(1usize).is_none()
  assert manual.group_text(ref manual.text, 0usize).is_none()
  assert manual.group(0usize) == Option.some("")
  assert manual.group(1usize).is_none()
  let manual2 = Match(start: 2usize, end: 5usize, text: "abc")
  assert manual2.group(0usize) == Option.some("abc")

  /* Group bound: 64 groups compile and match, 65 are a clean Err. */
  var p64 = ""
  var i = 0
  while i < 64 { p64 = p64 + "(a)"; i += 1 }
  let a64 = repeat_str("a", 64)
  match Regex.compile(p64).find(a64) {
    .some(mm) { assert mm.group_count() == 65usize && span_ok(mm, 64usize, 63usize, 64usize) }
    .none { assert false }
  }
  match Regex.try_compile(p64 + "(a)") {
    .ok(_) { assert false }
    .err(_) {}
  }

  /* Graceful failures at every size limit: clean Err / invalid Regex,
     find yields none, never a trap or silent truncation. */
  match Regex.try_compile(repeat_str("a", 5000)) {
    .ok(_) { assert false }
    .err(_) {}
  }
  match Regex.try_compile(repeat_str("(?:abc)", 1000)) {
    .ok(_) { assert false }
    .err(_) {}
  }
  match Regex.try_compile("(a{256}){17}") {
    .ok(_) { assert false }
    .err(_) {}
  }
  match Regex.try_compile("a{9999999}") {
    .ok(_) { assert false }
    .err(_) {}
  }
  let deep_rx = repeat_str("(", 200) + "a" + repeat_str(")", 200)
  match Regex.try_compile(deep_rx) {
    .ok(_) { assert false }
    .err(_) {}
  }
  let bad_long = Regex.compile(repeat_str("a", 5000))
  assert !bad_long.is_valid() && bad_long.error().len() > 0usize
  assert bad_long.find("aaaa").is_none() && !bad_long.is_match("aaaa")
  assert !Regex.compile("(a{256}){17}").is_valid()

  /* Unsupported extensions stay clean errors, never silent literals. */
  assert !Regex.compile("(?x)a").is_valid()
  assert !Regex.compile("(?P<n>a)").is_valid()
  assert !Regex.compile("(a)\\1").is_valid()

  /* Streaming RegexMatcher agrees with is_match for the new ops. */
  var pats: List[String] = List.empty()
  pats.push("(a+)(b*)")
  pats.push("(?m)^b")
  pats.push("(?m)a$")
  pats.push("(?s)(.)")
  pats.push("(?i)(abc)")
  pats.push("(a?)*b")
  pats.push("(?m)^(a+)$")
  var texts: List[String] = List.empty()
  texts.push("")
  texts.push("a")
  texts.push("aaabbb")
  texts.push("a\nb\nc")
  texts.push("ABC")
  texts.push("\n")
  for pat in pats {
    for text in texts { assert stream_eq(pat, text) }
  }

  /* Adversarial patterns stay bounded (Pike VM, no backtracking blowup). */
  let t1 = repeat_str("a", 2000) + "!"
  assert Regex.compile("(a+)+b").find(t1).is_none()
  let t2 = repeat_str("a", 5000) + "!"
  assert Regex.compile("(a|a)*b").find(t2).is_none()
  let t3 = repeat_str("ab", 1000) + "!"
  assert Regex.compile("((a|b)*)*c").find(t3).is_none()
  assert !Regex.compile("^((a+)+)+b$").is_full_match(repeat_str("a", 500) + "c")
}

fn main() io -> Unit {
  run()
  assert heap_live_count() == 0u64
  println("regex-caps-ok")
}
"""


REPLACE_SRC = r"""module regex_replace_api
use std.io (println)
use std.regex (Regex, Match, RX_MAX_TEMPLATE_LEN, RX_MAX_REPLACE_OUTPUT, RX_MAX_REPLACE_MATCHES, RX_MAX_REPLACE_WORK)
use std.rt (heap_alloc_count, heap_live_count, to_usize)

fn repeat_str(s: String, n: Int) -> String {
  var out = ""
  var i = 0
  while i < n { out = out + s; i += 1 }
  out
}

fn repeat_to(s: String, n: Int) -> String {
  var out = s
  while out.len() < to_usize(n) { out = out + out }
  out.slice(0usize, to_usize(n))
}

fn rep_all(pat: String, text: String, tmpl: String, expected: String) -> Bool {
  var re = Regex.compile(pat)
  match re.replace_all(text, tmpl) {
    .ok(v) { return v == expected }
    .err(_) { return false }
  }
  false
}

fn rep_first(pat: String, text: String, tmpl: String, expected: String) -> Bool {
  var re = Regex.compile(pat)
  match re.replace_first(text, tmpl) {
    .ok(v) { return v == expected }
    .err(_) { return false }
  }
  false
}

fn rep_all_err(pat: String, text: String, tmpl: String) -> Bool {
  var re = Regex.compile(pat)
  match re.replace_all(text, tmpl) {
    .ok(_) { return false }
    .err(_) { return true }
  }
  false
}

fn rep_first_err(pat: String, text: String, tmpl: String) -> Bool {
  var re = Regex.compile(pat)
  match re.replace_first(text, tmpl) {
    .ok(_) { return false }
    .err(_) { return true }
  }
  false
}

fn rep_bounded(pat: String, text: String, tmpl: String, max_output: USize, max_matches: USize, max_work: USize, expected: String) -> Bool {
  var re = Regex.compile(pat)
  match re.replace_all_bounded(text, tmpl, max_output, max_matches, max_work) {
    .ok(v) { return v == expected }
    .err(_) { return false }
  }
  false
}

fn rep_bounded_err(pat: String, text: String, tmpl: String, max_output: USize, max_matches: USize, max_work: USize) -> Bool {
  var re = Regex.compile(pat)
  match re.replace_all_bounded(text, tmpl, max_output, max_matches, max_work) {
    .ok(_) { return false }
    .err(_) { return true }
  }
  false
}

fn exp_of(pat: String, text: String, tmpl: String, expected: String) -> Bool {
  var re = Regex.compile(pat)
  match re.find(text) {
    .some(m) {
      match m.expand(tmpl) {
        .ok(v) { return v == expected }
        .err(_) { return false }
      }
    }
    .none { return false }
  }
  false
}

fn exp_err(pat: String, text: String, tmpl: String) -> Bool {
  var re = Regex.compile(pat)
  match re.find(text) {
    .some(m) {
      match m.expand(tmpl) {
        .ok(_) { return false }
        .err(_) { return true }
      }
    }
    .none { return false }
  }
  false
}

fn run() -> Unit {
  assert RX_MAX_TEMPLATE_LEN == 4096usize
  assert RX_MAX_REPLACE_OUTPUT == 1048576usize
  assert RX_MAX_REPLACE_MATCHES == 65536usize
  assert RX_MAX_REPLACE_WORK == 67108864usize

  /* $1/$2 swap, $0 whole match, $$ literal dollar, braced form. */
  assert rep_all("(\\w+)@(\\w+)", "user@host x@y", "$2/$1", "host/user y/x")
  assert rep_all("\\d+", "a12b3", "[$0]", "a[12]b[3]")
  assert rep_all("a", "aaa", "$$x", "$x$x$x")
  assert rep_all("a", "aaa", "$$$$", "$$$$$$")
  assert rep_all("a", "a", "$$0", "$0")
  assert rep_all("a", "a", "${0}${0}", "aa")
  assert rep_all("a", "a", "$$", "$")

  /* Unmatched groups expand empty; participating empty groups too. */
  assert rep_all("(a+)(b+)?", "aa", "<$1|$2>", "<aa|>")
  assert rep_all("(a+)(b+)?", "aabb", "<$1|$2>", "<aa|bb>")
  assert rep_all("(a*)(b)", "b", "[$1]", "[]")

  /* No match copies the text unchanged; a backslash is ordinary. */
  assert rep_all("z+", "abc", "[$0]", "abc")
  assert rep_all("a", "a", "\\$0!", "\\a!")

  /* UTF-8 groups and literals are sliced on byte boundaries. */
  assert rep_all("(é+)", "xééy", "«$1»", "x«éé»y")
  assert rep_all("(é)(x)", "ééx", "$2$1", "éxé")

  /* Anchors stay relative to the original text; matches do not overlap. */
  assert rep_all("^(\\w+)", "abc def", "[$1]", "[abc] def")
  assert rep_all("aa", "aaaaa", "-", "--a")

  /* Zero-length matches progress one UTF-8 character at a time and
     are replaced at every position, including the end. */
  assert rep_all("x*", "abxd", "-", "-a-b--d-")
  assert rep_all("a*", "aba", "-", "--b--")
  assert rep_all("", "ab", "-", "-a-b-")
  assert rep_all("", "", "-", "-")
  assert rep_all("x*", "éxé", "-", "-é--é-")
  assert rep_all("", "é界🌍", "-", "-é-界-🌍-")
  assert rep_all("\\b", "hi there", "|", "|hi| |there|")
  assert rep_all("(?m)^", "a\nb", "-", "-a\n-b")
  assert rep_all("^", "abc", "-", "-abc")
  assert rep_all("$", "abc", "-", "abc-")

  /* Digits are greedy: $12 is group 12, ${1}2 is group 1 plus "2". */
  var p12 = ""
  var i = 0
  while i < 12 { p12 = p12 + "(a)"; i += 1 }
  assert rep_all(p12, repeat_str("a", 12), "$12", "a")
  assert rep_all(p12, repeat_str("a", 12), "${1}2", "a2")
  assert rep_all_err(p12, repeat_str("a", 12), "$13")

  /* Invalid references and $-escapes fail explicitly, including
     when the pattern would not match at all. */
  assert rep_all_err("(a)", "a", "$9")
  assert rep_all_err("(a)(b)", "ab", "$12")
  assert rep_all_err("(a)(b)", "ab", "${12}")
  assert rep_all_err("z+", "abc", "$1")
  assert rep_all_err("z+", "abc", "$x")
  assert rep_first_err("(a)", "a", "$2")
  var bad_tmpls: List[String] = List.empty()
  bad_tmpls.push("$")
  bad_tmpls.push("$x")
  bad_tmpls.push("$ ")
  bad_tmpls.push("$-1")
  bad_tmpls.push("${}")
  bad_tmpls.push(r"${x}")
  bad_tmpls.push("${1")
  bad_tmpls.push("${1x}")
  bad_tmpls.push("$999999999999999999999")
  for tmpl in bad_tmpls { assert rep_all_err("a", "a", tmpl) }
  assert rep_first_err("a", "a", "$x")

  /* replace_first stops after the first match. */
  assert rep_first("a", "aaa", "b", "baa")
  assert rep_first("\\d+", "a1b22", "[$0]", "a[1]b22")
  assert rep_first("z+", "abc", "x", "abc")
  assert rep_first("x*", "abxd", "-", "-abxd")
  assert rep_first("(a+)(b+)?", "aa", "<$2|$1>", "<|aa>")

  /* Caller bounds: exact limits pass, one over fails; 0 is the default. */
  assert rep_bounded("(a+)", "aa", "$1", 2usize, 0usize, 0usize, "aa")
  assert rep_bounded_err("(a+)", "aa", "$1", 1usize, 0usize, 0usize)
  assert rep_bounded("a", "aaa", "b", 3usize, 3usize, 0usize, "bbb")
  assert rep_bounded_err("a", "aaa", "b", 2usize, 0usize, 0usize)
  assert rep_bounded_err("a", "aaa", "b", 0usize, 2usize, 0usize)
  assert rep_bounded("a", "aaa", "b", 0usize, 0usize, 0usize, "bbb")
  assert rep_bounded_err("z", "abcdef", "x", 3usize, 0usize, 0usize)
  assert rep_bounded_err("x*", "abxd", "-", 0usize, 3usize, 0usize)
  assert rep_bounded_err("z+", "abc", "$x", 0usize, 0usize, 1usize)

  /* Cumulative work budget: searches charge visited positions
     (including lookahead past the match) times the NFA state count,
     expansion charges template and copied bytes. The exact minimum
     succeeding budget is found by probing; one unit less must fail. */
  var rexact = Regex.compile("a")
  var exact_work = 0usize
  var probe_work = 1usize
  while probe_work < 100000usize {
    match rexact.replace_all_bounded("aaa", "b", 0usize, 0usize, probe_work) {
      .ok(v) { assert v == "bbb"; exact_work = probe_work; break }
      .err(_) {}
    }
    probe_work += 1usize
  }
  assert exact_work > 0usize
  assert rep_bounded("a", "aaa", "b", 0usize, 0usize, exact_work, "bbb")
  assert rep_bounded_err("a", "aaa", "b", 0usize, 0usize, exact_work - 1usize)

  /* Stop inside the first scan. A budget boundary is neither an end
     anchor nor permission to return a lower-priority match. */
  let long_input = repeat_to("a", 200000)
  for pattern in ["a+b|a", "(a+)b|a", "[0-9]{4}", "[a-z]{4}$", "a+$"] {
    let re = Regex.compile(pattern)
    let before = heap_alloc_count()
    match re.replace_all_bounded(long_input, "", 0usize, 1usize, 256usize) {
      .ok(_) { assert false }
      .err(msg) { assert msg == "regex replacement work limit exceeded" }
    }
    // A full Pike scan would allocate fresh thread lists at each byte.
    assert heap_alloc_count() - before < 4096u64
  }

  /* Many small matches charge only positions actually scanned, so a
     finite budget far below a whole-suffix charge still succeeds. */
  assert rep_bounded("a", repeat_to("a", 60000), "b", 0usize, 0usize, 10000000usize, repeat_to("b", 60000))

  /* A preferred alternative that rescans to the end on every match
     exhausts the cumulative budget instead of running quadratically,
     while the plain pattern succeeds under the same budget. */
  assert rep_bounded_err("(a+)b|a", repeat_to("a", 5000), "-", 0usize, 0usize, 1000000usize)
  assert rep_bounded("a", repeat_to("a", 5000), "-", 0usize, 0usize, 1000000usize, repeat_to("-", 5000))

  /* Library bounds: template length, output size, match count.
     Requesting more than the library bound clamps to it. */
  assert rep_all_err("a", "a", repeat_str("$0", 2100))
  assert rep_all("a", "a", repeat_str("$0", 2048), repeat_str("a", 2048))
  assert rep_all_err("(a+)", repeat_str("a", 2000), repeat_str("$1", 600))
  let many = repeat_to("a", 70000)
  assert rep_bounded_err("a", many, "b", 0usize, 999999999usize, 0usize)
  assert rep_all_err("a", many, "b")

  /* An invalid pattern fails with its compile error; pattern
     backreferences remain unsupported. */
  assert !Regex.compile("(a)\\1").is_valid()
  var bad = Regex.compile("(a")
  assert !bad.is_valid()
  match bad.replace_all("a", "$0") {
    .ok(_) { assert false }
    .err(e) { assert e == bad.error() }
  }

  /* Match.expand works on a detached match and a manual match. */
  assert exp_of("(\\w+)@(\\w+)", "u@h", "$2/$1 $$ $0", "h/u $ u@h")
  assert exp_of("(a+)(b+)?", "aa", "<$2>", "<>")
  assert exp_of("(a*)(b)", "b", "[$1]", "[]")
  assert exp_of("a", "a", "$$0", "$0")
  assert exp_err("(a)", "a", "$2")
  assert exp_err("(a)", "a", "$x")
  assert exp_err("(a)", "a", "$")
  assert exp_err("(a)", "a", "${}")
  let manual = Match(start: 2usize, end: 5usize, text: "abc")
  match manual.expand("[$0]") {
    .ok(v) { assert v == "[abc]" }
    .err(_) { assert false }
  }
  match manual.expand("$1") {
    .ok(_) { assert false }
    .err(_) {}
  }
}

fn main() io -> Unit {
  run()
  assert heap_live_count() == 0u64
  println("regex-replace-ok")
}
"""


DIFF_CASES = [
    (r"(a+)(b*)", "xaaabbz"), (r"((a)|(b))+", "ab"), (r"(a*)", "b"), (r"(a|)", ""),
    (r"()", "xy"), (r"(?i)(abc)", "xABCy"), (r"(?m)^b", "a\nb"),
    (r"(?m)(a$)", "a\nb"), (r"(?s)(.)", "\n"), (r"(a?)*", ""), (r"(a*)*", "aa"),
    (r"(a|)*", "a"), (r"(a+?)(a+)", "aaa"), (r"(a|ab)(c|bcd)", "abcd"),
    (r"((a)|b)+", "ab"), (r"(a(b)?)+", "aba"), (r"((a)(b))+", "abab"),
    (r"(?:(a)|(b))+", "ab"), (r"(x(y)?z)+", "xzxyz"), (r"(a{2,3})", "aaaa"),
    (r"(ab){1,2}", "ababab"), (r"(\d+)-(\d+)", "x123-45y"),
    (r"\b(\w+)\b", "  hi there"), (r"(.+)", "héllo"), (r"(é+)", "xééy"),
    (r"(.)(.)", "éx"), (r"(?i)(é)", "É"), (r"([α-ω]+)", "xβγy"),
    (r"((a+)(b+))", "aabb"), (r"(a+)(b+)?", "aa"), (r"(a)(b)?(c)", "ac"),
    (r"(?s)(a.c)", "a\nc"), (r"((a?)*)", "a"), (r"(a*?)*", "aa"),
    (r"(?m)^(\w+)$", "ab\ncd"), (r"(a*)(a*)", "aa"), (r"(\s+)(\S+)", "  hi"),
]


def expected_spans(pat, text):
    m = re.search(pat, text)
    if m is None:
        return "NONE"
    spans = []
    for i in range(m.re.groups + 1):
        s, e = m.span(i)
        if s < 0:
            spans.append(None)
        else:
            spans.append((len(text[:s].encode()), len(text[:e].encode())))
    return spans


def diff_program():
    lines = [
        "module regex_caps_diff",
        "use std.io (println)",
        "use std.regex (Regex)",
        "fn check(idx: Int, pat: String, hay: String) io -> Unit {",
        "  var re = Regex.compile(pat)",
        '  if !re.is_valid() { println("{idx} INVALID") }',
        "  match re.find(hay) {",
        "    .some(m) {",
        '      var out = "{idx} {m.start} {m.end} {m.group_count()}"',
        "      var i = 0usize",
        "      while i < m.group_count() {",
        "        match m.group_span(i) {",
        '          .some(pair) { let (s, e) = pair; out = out + " {s}:{e}" }',
        '          .none { out = out + " -1:-1" }',
        "        }",
        "        i += 1usize",
        "      }",
        "      println(out)",
        "    }",
        '    .none { println("{idx} NONE") }',
        "  }",
        "}",
        "fn main() io -> Unit {",
    ]
    for idx, (pat, text) in enumerate(DIFF_CASES):
        lines.append(f"  check({idx}, {sweat_str(pat)}, {sweat_str(text)})")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main():
    global SWEAT
    if len(sys.argv) >= 3 and sys.argv[1] == "--compiler":
        SWEAT = os.path.abspath(sys.argv[2])
    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}")
        return 1
    print(f"Running test_regex_captures.py using {SWEAT}")

    with tempfile.TemporaryDirectory() as td:
        api_src = API_SRC
        r, err = build_and_run(td, "regex_caps_api", api_src)
        check(
            err is None and r.stdout.strip() == "regex-caps-ok",
            "capture API, flags, find_at, bounds, streaming equivalence, adversarial bounds (0 leaks)",
            err or repr(r.stdout if r else ""),
        )
        if err is None and QEMU_A64:
            r2, err2 = build_and_run(
                td,
                "regex_caps_api_a64",
                api_src,
                extra_flags=["--target", "aarch64-linux"],
                runner=[QEMU_A64],
            )
            check(
                err2 is None and r2.stdout.strip() == "regex-caps-ok",
                "capture API suite runs on aarch64-linux under qemu",
                err2 or repr(r2.stdout if r2 else ""),
            )

        r, err = build_and_run(td, "regex_replace_api", REPLACE_SRC)
        check(
            err is None and r.stdout.strip() == "regex-replace-ok",
            "capture-template replacement: $0/$1/$$/braced, greedy digits, unmatched groups, UTF-8 and zero-length progress, invalid refs/templates, output/match/work/template bounds, exact work-budget exhaustion, many-small-matches and quadratic-rescan rejection, replace_first, Match.expand (0 leaks)",
            err or repr(r.stdout if r else ""),
        )
        if err is None and QEMU_A64:
            r2, err2 = build_and_run(
                td,
                "regex_replace_api_a64",
                REPLACE_SRC,
                extra_flags=["--target", "aarch64-linux"],
                runner=[QEMU_A64],
            )
            check(
                err2 is None and r2.stdout.strip() == "regex-replace-ok",
                "capture-template replacement suite runs on aarch64-linux under qemu",
                err2 or repr(r2.stdout if r2 else ""),
            )

        r, err = build_and_run(td, "regex_caps_diff", diff_program())
        if err is not None:
            check(False, "differential vs Python re (build/run)", err)
        else:
            lines = r.stdout.strip().splitlines()
            bad = []
            for idx, (pat, text) in enumerate(DIFF_CASES):
                exp = expected_spans(pat, text)
                if idx >= len(lines):
                    bad.append((idx, pat, text, exp, "missing"))
                    continue
                parts = lines[idx].split()
                if exp == "NONE":
                    if parts[1] != "NONE":
                        bad.append((idx, pat, text, exp, parts))
                    continue
                if parts[1] == "NONE" or parts[1] == "INVALID":
                    bad.append((idx, pat, text, exp, parts))
                    continue
                spans = []
                for tok in parts[4:]:
                    a, b = tok.split(":")
                    a, b = int(a), int(b)
                    spans.append(None if a < 0 else (a, b))
                if spans != exp or (int(parts[1]), int(parts[2])) != exp[0] or int(parts[3]) != len(exp):
                    bad.append((idx, pat, text, exp, parts))
            check(not bad, f"differential vs Python re ({len(DIFF_CASES)} compatible cases)", repr(bad[:5]))

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
