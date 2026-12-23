#!/usr/bin/env python3
"""GAP-21 local account lookups (std.os getpwnam/getgrnam family).

Builds the Sweat fixture below with --compiler (default SWEAT_BIN,
build/sweat-stage2, or build/sweat) and runs it against synthetic
passwd/group fixtures in a disposable tempdir. The runtime fixture
only ever calls the by-path variants (getpwnam_at/getpwuid_at/
getgrnam_at/getgrgid_at) plus sentinel-ID calls against missing
synthetic paths, so the real /etc/passwd and /etc/group are never read
and no user management takes place. That the default wrappers read
exactly /etc/passwd and /etc/group is verified by extracting those
wrapper bodies from compiler/src/stdlib_linux.swt. The fixture also
counts /proc/self/fd before and after to prove descriptors are closed
on success and error paths, and the same binary is cross-built for
aarch64-linux and run under qemu when available.
"""
import argparse
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STDLIB_LINUX = ROOT / "compiler" / "src" / "stdlib_linux.swt"

FIXTURE = r"""@forbid(unsafe)
module local_accounts

use std.env (args)
use std.fs (read_dir)
use std.io (println)
use std.os (
  getpwnam_at, getpwuid_at, getgrnam_at, getgrgid_at,
  PasswdEntry, GroupEntry
)
use std.rt (to_int, to_u64)

fn check(cond: Bool, label: String, inout bad: Int) io -> Unit {
  if cond { println("PASS " + label) } else { println("FAIL " + label); bad += 1 }
}

fn pwn(path: String, name: String) io -> String {
  match getpwnam_at(path, name) {
    .ok(v) {
      match v {
        .some(e) { return "some:" + e.name + "|" + String.from_u64(to_u64(e.uid)) + "|" + String.from_u64(to_u64(e.gid)) + "|" + e.gecos + "|" + e.home_dir + "|" + e.shell }
        .none { return "none" }
      }
    }
    .err(e) { return "err" + String.from_int(e.code) + ":" + e.message }
  }
  return "unreachable"
}

fn pwu(path: String, uid: U32) io -> String {
  match getpwuid_at(path, uid) {
    .ok(v) {
      match v {
        .some(e) { return "some:" + e.name + "|" + String.from_u64(to_u64(e.uid)) + "|" + String.from_u64(to_u64(e.gid)) + "|" + e.gecos + "|" + e.home_dir + "|" + e.shell }
        .none { return "none" }
      }
    }
    .err(e) { return "err" + String.from_int(e.code) + ":" + e.message }
  }
  return "unreachable"
}

fn gr_members(e: GroupEntry) -> String {
  var joined = ""
  var i: USize = 0usize
  while i < e.members.len() {
    if i > 0usize { joined = joined + "," }
    joined = joined + e.members[i]
    i += 1usize
  }
  joined
}

fn grn(path: String, name: String) io -> String {
  match getgrnam_at(path, name) {
    .ok(v) {
      match v {
        .some(e) { return "some:" + e.name + "|" + String.from_u64(to_u64(e.gid)) + "|" + gr_members(e) }
        .none { return "none" }
      }
    }
    .err(e) { return "err" + String.from_int(e.code) + ":" + e.message }
  }
  return "unreachable"
}

fn grg(path: String, gid: U32) io -> String {
  match getgrgid_at(path, gid) {
    .ok(v) {
      match v {
        .some(e) { return "some:" + e.name + "|" + String.from_u64(to_u64(e.gid)) + "|" + gr_members(e) }
        .none { return "none" }
      }
    }
    .err(e) { return "err" + String.from_int(e.code) + ":" + e.message }
  }
  return "unreachable"
}

fn fd_count() io -> Int {
  match read_dir("/proc/self/fd") {
    .ok(names) { return to_int(names.len()) }
    .err(_) { return -1 }
  }
  return -2
}

fn main() io {
  var bad: Int = 0
  let base = args()[1]
  let pw_ok = base + "/pw_ok"
  let pw_crlf = base + "/pw_crlf"
  let pw_bom = base + "/pw_bom"
  let pw_dup = base + "/pw_dup"
  let pw_dupuid = base + "/pw_dupuid"
  let pw_sentinel = base + "/pw_sentinel"
  let pw_sentinel_gid = base + "/pw_sentinel_gid"
  let pw_baduid = base + "/pw_baduid"
  let pw_overflow = base + "/pw_overflow"
  let pw_badfields = base + "/pw_badfields"
  let pw_extra = base + "/pw_extra"
  let pw_badshell = base + "/pw_badshell"
  let pw_badhome = base + "/pw_badhome"
  let pw_badname = base + "/pw_badname"
  let pw_compat = base + "/pw_compat"
  let pw_utf8 = base + "/pw_utf8"
  let pw_longline = base + "/pw_longline"
  let pw_big = base + "/pw_big"
  let pw_empty = base + "/pw_empty"
  let pw_missing = base + "/pw_missing"
  let gr_ok = base + "/gr_ok"
  let gr_dup = base + "/gr_dup"
  let gr_dupgid = base + "/gr_dupgid"
  let gr_sentinel = base + "/gr_sentinel"
  let gr_badgid = base + "/gr_badgid"
  let gr_badmembers = base + "/gr_badmembers"
  let gr_dupmember = base + "/gr_dupmember"
  let gr_badfields = base + "/gr_badfields"
  let gr_many = base + "/gr_many"

  let fds_before = fd_count()

  // Valid lookups by name and by ID; password field never surfaces.
  check(pwn(pw_ok, "alice") == "some:alice|1000|1000|Alice Example,Room 1|/home/alice|/bin/bash", "alice by name", inout bad)
  check(pwn(pw_ok, "root") == "some:root|0|0|System Administrator|/root|/bin/bash", "root by name", inout bad)
  check(pwn(pw_ok, "bob") == "some:bob|1001|1001||/home/bob|/usr/sbin/nologin", "bob empty gecos", inout bad)
  check(pwu(pw_ok, 1000u32) == "some:alice|1000|1000|Alice Example,Room 1|/home/alice|/bin/bash", "alice by uid", inout bad)
  check(pwu(pw_ok, 999u32).starts_with("some:svc_user|999|999|"), "svc_user by uid", inout bad)
  check(pwn(pw_ok, "ghost") == "none", "missing user none", inout bad)
  check(pwu(pw_ok, 424242u32) == "none", "missing uid none", inout bad)
  check(pwn(pw_empty, "alice") == "none", "empty file none", inout bad)

  // CRLF line, unterminated final line, and a UTF-8 BOM are tolerated.
  check(pwn(pw_crlf, "carol").starts_with("some:carol|1003|1003|"), "crlf entry", inout bad)
  check(pwn(pw_crlf, "dave").ends_with("|/bin/sh"), "unterminated final line", inout bad)
  check(pwn(pw_bom, "erin").starts_with("some:erin|1004|1004|"), "bom entry", inout bad)

  // NIS compatibility lines are skipped, never merged.
  check(pwn(pw_compat, "alice") == "none", "compat lines skipped", inout bad)
  check(pwn(pw_compat, "bob").starts_with("some:bob|"), "real entry after compat lines", inout bad)
  check(pwu(pw_compat, 1000u32) == "none", "compat uid not matched", inout bad)

  // Ambiguous duplicates fail instead of returning the first match.
  let dup = pwn(pw_dup, "alice")
  check(dup.starts_with("err22:") && dup.contains("duplicate"), "duplicate name rejected got=" + dup, inout bad)
  let dupuid = pwu(pw_dupuid, 1000u32)
  check(dupuid.starts_with("err22:") && dupuid.contains("duplicate"), "duplicate uid rejected got=" + dupuid, inout bad)
  check(pwn(pw_dupuid, "alice").starts_with("some:alice|1000|"), "distinct names sharing uid ok by name", inout bad)

  // Sentinel and out-of-range IDs in matching entries are malformed.
  let sent = pwn(pw_sentinel, "eve")
  check(sent.starts_with("err22:") && sent.contains("sentinel"), "sentinel uid entry rejected got=" + sent, inout bad)
  let sentgid = pwn(pw_sentinel_gid, "eve")
  check(sentgid.starts_with("err22:") && sentgid.contains("sentinel"), "sentinel gid entry rejected got=" + sentgid, inout bad)
  let baduid = pwn(pw_baduid, "frank")
  check(baduid.starts_with("err22:") && baduid.contains("invalid uid"), "non-numeric uid rejected got=" + baduid, inout bad)
  let over = pwn(pw_overflow, "grace")
  check(over.starts_with("err22:") && over.contains("out of range"), "overflow uid rejected got=" + over, inout bad)

  // Other malformed matching entries fail with a precise message;
  // the same malformations on non-matching lines are ignored above.
  let few = pwn(pw_badfields, "heidi")
  check(few.starts_with("err22:") && few.contains("expected 7 fields"), "short passwd entry rejected got=" + few, inout bad)
  let many = pwn(pw_extra, "ivan")
  check(many.starts_with("err22:") && many.contains("expected 7 fields"), "extra passwd field rejected got=" + many, inout bad)
  let shell = pwn(pw_badshell, "judy")
  check(shell.starts_with("err22:") && shell.contains("invalid shell"), "relative shell rejected got=" + shell, inout bad)
  let home = pwn(pw_badhome, "karl")
  check(home.starts_with("err22:") && home.contains("invalid home"), "relative home rejected got=" + home, inout bad)
  let badname = pwu(pw_badname, 1005u32)
  check(badname.starts_with("err22:") && badname.contains("invalid user name"), "invalid entry name rejected got=" + badname, inout bad)
  let utf8 = pwn(pw_utf8, "mallory")
  check(utf8.starts_with("err22:") && utf8.contains("UTF-8"), "invalid UTF-8 matching entry rejected got=" + utf8, inout bad)

  // Invalid lookup names: EINVAL, except over-long names (ENAMETOOLONG).
  for bad_name in ["", ".", "..", "-root", "+root", "a b", "a/b", "a:b"] {
    let got = pwn(pw_ok, bad_name)
    check(got.starts_with("err22:"), "invalid user name rejected [" + bad_name + "] got=" + got, inout bad)
  }
  check(pwn(pw_ok, "a\nb").starts_with("err22:"), "newline user name rejected", inout bad)
  check(pwn(pw_ok, "a\rb").starts_with("err22:"), "cr user name rejected", inout bad)
  check(pwn(pw_ok, "a\0b").starts_with("err22:"), "nul user name rejected", inout bad)
  var long_name = ""
  var li: Int = 0
  while li < 65 {
    long_name = long_name + "a"
    li += 1
  }
  let long_got = pwn(pw_ok, long_name)
  check(long_got.starts_with("err36:"), "over-long user name ENAMETOOLONG got=" + long_got, inout bad)
  check(grn(gr_ok, long_name).starts_with("err36:"), "over-long group name ENAMETOOLONG", inout bad)
  check(grn(gr_ok, "bad:name").starts_with("err22:"), "invalid group name rejected", inout bad)

  // Sentinel ID arguments are rejected before the file is opened.
  let arg_sent = pwu(pw_missing, 4294967295u32)
  check(arg_sent.starts_with("err22:") && arg_sent.contains("sentinel"), "sentinel uid argument rejected got=" + arg_sent, inout bad)
  let garg_sent = grg(base + "/gr_missing", 4294967295u32)
  check(garg_sent.starts_with("err22:") && garg_sent.contains("sentinel"), "sentinel gid argument rejected got=" + garg_sent, inout bad)

  // Missing and non-regular files surface precise errno values.
  let missing = pwn(pw_missing, "alice")
  check(missing.starts_with("err2:"), "missing passwd ENOENT got=" + missing, inout bad)
  let dirgot = pwn(base, "alice")
  check(dirgot.starts_with("err22:") && dirgot.contains("not a regular file"), "directory passwd rejected got=" + dirgot, inout bad)

  // Size caps: an over-long later line and an oversize file both fail.
  let longline = pwn(pw_longline, "alice")
  check(longline.starts_with("err27:") && longline.contains("line exceeds"), "long line rejected got=" + longline, inout bad)
  let big = pwn(pw_big, "alice")
  check(big.starts_with("err27:") && big.contains("file exceeds"), "oversize file rejected got=" + big, inout bad)

  // Groups by name and by ID, including member lists.
  check(grn(gr_ok, "wheel") == "some:wheel|10|alice,bob", "wheel by name", inout bad)
  check(grn(gr_ok, "operators") == "some:operators|1001|alice,svc_user", "operators members", inout bad)
  check(grn(gr_ok, "emptygroup") == "some:emptygroup|1002|", "empty members", inout bad)
  check(grg(gr_ok, 10u32) == "some:wheel|10|alice,bob", "wheel by gid", inout bad)
  check(grn(gr_ok, "ghost") == "none", "missing group none", inout bad)
  check(grg(gr_ok, 424242u32) == "none", "missing gid none", inout bad)

  let gdup = grn(gr_dup, "wheel")
  check(gdup.starts_with("err22:") && gdup.contains("duplicate"), "duplicate group rejected got=" + gdup, inout bad)
  let gdupgid = grg(gr_dupgid, 10u32)
  check(gdupgid.starts_with("err22:") && gdupgid.contains("duplicate"), "duplicate gid rejected got=" + gdupgid, inout bad)
  let gsent = grn(gr_sentinel, "team")
  check(gsent.starts_with("err22:") && gsent.contains("sentinel"), "sentinel gid group rejected got=" + gsent, inout bad)
  let gbadgid = grn(gr_badgid, "team")
  check(gbadgid.starts_with("err22:") && gbadgid.contains("invalid gid"), "non-numeric gid group rejected got=" + gbadgid, inout bad)
  let gmem = grn(gr_badmembers, "team")
  check(gmem.starts_with("err22:") && gmem.contains("invalid member"), "empty member rejected got=" + gmem, inout bad)
  let gdupm = grn(gr_dupmember, "team")
  check(gdupm.starts_with("err22:") && gdupm.contains("duplicate member"), "duplicate member rejected got=" + gdupm, inout bad)
  let gfew = grn(gr_badfields, "team")
  check(gfew.starts_with("err22:") && gfew.contains("expected 4 fields"), "short group entry rejected got=" + gfew, inout bad)
  let gmany = grn(gr_many, "big")
  check(gmany.starts_with("err22:") && gmany.contains("too many members"), "member cap rejected got=" + gmany, inout bad)

  let fds_after = fd_count()
  check(fds_before >= 0 && fds_after == fds_before, "no leaked fds before=" + String.from_int(fds_before) + " after=" + String.from_int(fds_after), inout bad)

  if bad > 0 { panic(String.from_int(bad) + " failures") }
  println("ALL_PASS")
}"""


def write_fixtures(base: Path) -> None:
    (base / "pw_ok").write_text(
        "# synthetic comment\n"
        "\n"
        "root:x:0:0:System Administrator:/root:/bin/bash\n"
        "alice:secret-hash-do-not-return:1000:1000:Alice Example,Room 1:/home/alice:/bin/bash\n"
        "bob:!:1001:1001::/home/bob:/usr/sbin/nologin\n"
        "malformed-nonmatching-line\n"
        "mallory:not-a-number:zz:1002:Bad:/home/mallory:/bin/sh\n"
        "svc_user:x:999:999:Service:/var/lib/svc:/bin/false\n"
    )
    (base / "pw_crlf").write_bytes(
        b"carol:x:1003:1003:Carol:/home/carol:/bin/bash\r\n"
        b"dave:x:1001:1001:Dave:/home/dave:/bin/sh"
    )
    (base / "pw_bom").write_bytes(
        b"\xef\xbb\xbferin:x:1004:1004:Erin:/home/erin:/bin/bash\n"
    )
    (base / "pw_dup").write_text(
        "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
        "alice:x:1009:1000:A Again:/home/alice2:/bin/bash\n"
    )
    (base / "pw_dupuid").write_text(
        "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
        "alice2:x:1000:1000:A Two:/home/alice2:/bin/bash\n"
    )
    (base / "pw_sentinel").write_text(
        "eve:x:4294967295:1000:Eve:/home/eve:/bin/bash\n"
    )
    (base / "pw_sentinel_gid").write_text(
        "eve:x:1000:4294967295:Eve:/home/eve:/bin/bash\n"
    )
    (base / "pw_baduid").write_text(
        "frank:x:10x0:1000:Frank:/home/frank:/bin/bash\n"
    )
    (base / "pw_overflow").write_text(
        "grace:x:99999999999999999999:1000:Grace:/home/grace:/bin/bash\n"
    )
    (base / "pw_badfields").write_text("heidi:x:1000:1000:Heidi\n")
    (base / "pw_extra").write_text(
        "ivan:x:1000:1000:Ivan:/home/ivan:/bin/bash:extra\n"
    )
    (base / "pw_badshell").write_text(
        "judy:x:1000:1000:Judy:/home/judy:bin/sh\n"
    )
    (base / "pw_badhome").write_text(
        "karl:x:1000:1000:Karl:home/karl:/bin/bash\n"
    )
    (base / "pw_badname").write_text(
        "bad name:x:1005:1005:Bad:/home/bad:/bin/bash\n"
    )
    (base / "pw_compat").write_text(
        "+alice:x:1000:\n"
        "-alice:x:1000:\n"
        "bob:x:1001:1001::/home/bob:/usr/sbin/nologin\n"
    )
    (base / "pw_utf8").write_bytes(
        b"mallory:x:1006:1006:\xff\xfe:/home/mallory:/bin/sh\n"
    )
    (base / "pw_longline").write_text(
        "alice:x:1000:1000:A:/home/alice:/bin/bash\n" + "x" * 9000 + "\n"
    )
    (base / "pw_big").write_text(
        "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
        + ("# comment padding line to pass the one mebibyte cap\n" * 22000)
    )
    (base / "pw_empty").write_text("")
    (base / "gr_ok").write_text(
        "root:x:0:\n"
        "alice:x:1000:\n"
        "wheel:x:10:alice,bob\n"
        "operators:!?:1001:alice,svc_user\n"
        "emptygroup:x:1002:\n"
    )
    (base / "gr_dup").write_text(
        "wheel:x:10:alice\nwheel:x:11:bob\n"
    )
    (base / "gr_dupgid").write_text(
        "wheel:x:10:alice\nsudo:x:10:bob\n"
    )
    (base / "gr_sentinel").write_text("team:x:4294967295:alice\n")
    (base / "gr_badgid").write_text("team:x:ten:alice\n")
    (base / "gr_badmembers").write_text("team:x:1003:alice,,bob\n")
    (base / "gr_dupmember").write_text("team:x:1003:alice,alice\n")
    (base / "gr_badfields").write_text("team:x:1003\n")
    members = ",".join(f"m{i}" for i in range(1025))
    (base / "gr_many").write_text(f"big:x:1004:{members}\n")


def check_default_wrapper_paths() -> None:
    """The public wrappers must read exactly the local account files.

    Runtime cases only exercise the by-path variants with synthetic
    fixtures; the default paths are pinned here by extraction so the
    real /etc/passwd and /etc/group are never touched by this test.
    """
    text = STDLIB_LINUX.read_text()
    for fn_name, path in [
        ("getpwnam", "/etc/passwd"),
        ("getpwuid", "/etc/passwd"),
        ("getgrnam", "/etc/group"),
        ("getgrgid", "/etc/group"),
    ]:
        pattern = (
            r"pub fn " + fn_name + r"\([^)]*\) io fails IoError -> Option\[[^\]]+\] \{\n"
            r"  let found = \w+\(\"" + re.escape(path) + r"\","
        )
        assert re.search(pattern, text), f"{fn_name} must default to {path}"
    entry = re.search(r"pub struct PasswdEntry \{([^}]*)\}", text)
    assert entry, "PasswdEntry struct missing"
    fields = re.findall(r"pub (\w+):", entry.group(1))
    assert fields == ["name", "uid", "gid", "gecos", "home_dir", "shell"], fields
    assert "password" not in fields and "passwd" not in fields


def build_case(compiler: Path, work: Path, name: str, target: str) -> Path:
    src = work / (name + ".swt")
    exe = work / name
    subprocess.run(
        [str(compiler), "build", str(src), "--release", "--strip", "--no-cache",
         "--forbid-unsafe", "--deny-unused-must-use", "--target", target,
         "-o", str(exe), "--human"],
        check=True, timeout=300,
    )
    return exe


def run_case(compiler: Path, work: Path, fixtures: Path, target: str, prefix: list) -> str:
    name = f"case_{target.replace('-', '_')}"
    src = work / (name + ".swt")
    src.write_text(FIXTURE)
    exe = build_case(compiler, work, name, target)
    run = subprocess.run([*prefix, str(exe), str(fixtures)], text=True,
                         capture_output=True, timeout=60, check=True)
    assert "ALL_PASS" in run.stdout, run.stdout + run.stderr
    assert "FAIL " not in run.stdout, run.stdout
    return run.stdout


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    default = os.environ.get("SWEAT_BIN")
    if not default:
        stage2 = ROOT / "build" / "sweat-stage2"
        default = str(stage2 if stage2.exists() else ROOT / "build" / "sweat")
    parser.add_argument("--compiler", type=Path, default=Path(default))
    compiler = parser.parse_args().compiler.resolve()
    assert compiler.exists(), f"compiler not found: {compiler} (build first or pass --compiler)"
    check_default_wrapper_paths()
    with tempfile.TemporaryDirectory(prefix="sweat-local-accounts-") as td:
        work = Path(td)
        fixtures = work / "fixtures"
        fixtures.mkdir()
        write_fixtures(fixtures)
        native_out = run_case(compiler, work, fixtures, "x86_64-linux", [])
        print(f"native x86_64-linux: {native_out.count(chr(10))} lines, ALL_PASS")
        build_case_src = work / "case_aarch64_linux.swt"
        build_case_src.write_text(FIXTURE)
        a64_exe = build_case(compiler, work, "case_aarch64_linux", "aarch64-linux")
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            run = subprocess.run([qemu, str(a64_exe), str(fixtures)], text=True,
                                 capture_output=True, timeout=120, check=True)
            assert "ALL_PASS" in run.stdout, run.stdout + run.stderr
            assert "FAIL " not in run.stdout, run.stdout
            print(f"aarch64-linux under {qemu}: {run.stdout.count(chr(10))} lines, ALL_PASS")
        else:
            print("[SKIP] aarch64-linux cross-built; qemu-aarch64 not found, run skipped")


if __name__ == "__main__":
    main()
