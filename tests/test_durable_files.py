"""GAP-19/GAP-24 durable std.fs tests: atomic_write_mode (exact mode,
O_TMPFILE publish), realpath, stat_identity_follow and the streaming
iterative remove_dir_all_bounded.

Builds the Sweat fixture below with --compiler (default SWEAT_BIN,
build/sweat-stage2, or build/sweat), runs it with the throwaway tempdir
as cwd, and asserts ALL_PASS plus the outside-symlink sentinel surviving
every removal. Only scratch paths are touched, plus self procfs
(/proc/self/exe and /proc/self/fd/N). System-root spellings (``//etc``,
relative ``etc`` under ``/``) are never passed to remove_dir_all_bounded;
they are covered by extracting the pure lexical guard helpers from
``stdlib_extra.swt`` into a synthetic fixture that touches no paths, plus
structural checks on the pinned-parent identity guard. The fixture runs
under umask 077 so an exact 0644 mode proves fchmod-on-unnamed semantics. Native-only
by design for /proc/self/exe identity under qemu-user (the guest stat
resolves to the qemu binary); realpath equality is checked instead.
"""
import argparse
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""@forbid(unsafe)
module durable_files

use std.env (current_dir, current_exe)
use std.fs (atomic_write_mode, exists, file_identity, is_symlink, mkdir_all, read_bounded, read_dir, realpath, remove_dir_all_bounded, remove_file, stat_identity_follow, symlink_metadata)
use std.io (println)
use std.os (TempFile, symlink)
use std.path (join)
use std.rt (to_int, to_u64)

fn check(cond: Bool, label: String, inout bad: Int) io -> Unit {
  if cond { println("PASS " + label) } else { println("FAIL " + label); bad += 1 }
}
fn mode_of(path: String) io -> U32 {
  match symlink_metadata(path) { .ok(m) { m.mode & 511u32 } .err(_) { 9999u32 } }
}
fn content_of(path: String) io -> String {
  match read_bounded(path, 100usize) { .ok(v) { v } .err(_) { "ERR" } }
}
fn awm_code(path: String, data: String, mode: U32) io -> Int {
  match atomic_write_mode(path, data.as_bytes(), mode) { .ok(_) { 0 } .err(e) { e.code } }
}
fn rp_code(path: String) io -> Int {
  match realpath(path) { .ok(_) { 0 } .err(e) { e.code } }
}
fn rp_value(path: String) io -> String {
  match realpath(path) { .ok(v) { v } .err(e) { "ERR" + String.from_int(e.code) } }
}
fn rda_code(path: String, depth: U32, entries: U64) io -> Int {
  match remove_dir_all_bounded(path, depth, entries) { .ok(_) { 0 } .err(e) { e.code } }
}
fn rda_value(path: String, depth: U32, entries: U64) io -> U64 {
  match remove_dir_all_bounded(path, depth, entries) { .ok(n) { n } .err(e) { 900000u64 + to_u64(e.code) } }
}
fn has_pub_leftovers(dir: String) io -> Bool {
  match read_dir(dir) {
    .ok(names) { var f = false; for n in names { if n.starts_with(".sweat-pub-") { f = true } }; f }
    .err(_) { true }
  }
}

fn main() io {
  var bad: Int = 0
  let base = current_dir() else { panic("current_dir") }
  let w = join(base, "work")
  mkdir_all(w) else { panic("mkdir work") }
  let aw = join(w, "aw")
  mkdir_all(aw) else { panic("mkdir aw") }

  // A1: basic write at mode 0644 under umask 077 (proves exact fchmod).
  let a1 = join(aw, "a.txt")
  check(awm_code(a1, "hello", 420u32) == 0, "A1 write ok", inout bad)
  check(content_of(a1) == "hello", "A1 content", inout bad)
  check(mode_of(a1) == 420u32, "A1 exact 0644 got=" + String.from_int(to_int(mode_of(a1))), inout bad)
  check(!has_pub_leftovers(aw), "A1 no transient leftovers", inout bad)

  // A2: overwrite replaces inode and mode; mode 0000 is exact too.
  let (_, ino_before) = file_identity(a1) else { panic("id before") }
  check(awm_code(a1, "v2", 493u32) == 0, "A2 overwrite ok", inout bad)
  check(mode_of(a1) == 493u32 && content_of(a1) == "v2", "A2 0755 content", inout bad)
  let (_, ino_after) = file_identity(a1) else { panic("id after") }
  check(ino_before != ino_after, "A2 inode replaced", inout bad)
  check(awm_code(a1, "z", 0u32) == 0 && mode_of(a1) == 0u32, "A2b exact 0000", inout bad)
  check(awm_code(a1, "v2", 420u32) == 0 && content_of(a1) == "v2", "A2c rewrite after 0000", inout bad)

  // A3: invalid modes refused before any change.
  check(awm_code(a1, "x", 512u32) == 22, "A3 mode 512 EINVAL", inout bad)
  check(awm_code(a1, "x", 2548u32) == 22, "A3 setuid mode EINVAL", inout bad)
  check(content_of(a1) == "v2", "A3 content preserved", inout bad)

  // A4: destination symlink replaced itself; target untouched.
  let victim = join(aw, "victim.txt")
  check(awm_code(victim, "victim", 384u32) == 0, "A4 seed victim", inout bad)
  let link = join(aw, "link.txt")
  symlink(victim, link) else { panic("symlink A4") }
  check(awm_code(link, "new", 420u32) == 0, "A4 write over link ok", inout bad)
  check(content_of(victim) == "victim" && !is_symlink(link) && content_of(link) == "new", "A4 link replaced, victim intact", inout bad)

  // A5/A6: symlinked parent refused (ELOOP); missing parent ENOENT.
  let realparent = join(base, "realparent")
  mkdir_all(realparent) else { panic("mkdir realparent") }
  let linkparent = join(base, "linkparent")
  symlink(realparent, linkparent) else { panic("symlink A5") }
  check(awm_code(join(linkparent, "x.txt"), "x", 420u32) == 40, "A5 symlinked parent ELOOP", inout bad)
  check(!exists(join(realparent, "x.txt")), "A5 nothing created", inout bad)
  check(awm_code(join(join(base, "nope"), "x.txt"), "x", 420u32) == 2, "A6 missing parent ENOENT", inout bad)

  // A7/A8: directory destination fails without leftovers; lexical rules.
  let destdir = join(aw, "destdir")
  mkdir_all(destdir) else { panic("mkdir destdir") }
  match atomic_write_mode(destdir, "x".as_bytes(), 420u32) {
    .ok(_) { check(false, "A7 dest dir must fail", inout bad) }
    .err(e) { check(e.code == 21 || e.code == 39 || e.code == 17, "A7 dest dir errno got=" + String.from_int(e.code), inout bad) }
  }
  check(!has_pub_leftovers(aw), "A7 transient cleaned", inout bad)
  check(awm_code(aw + "/", "x", 420u32) == 22, "A8 trailing slash EINVAL", inout bad)
  check(awm_code(join(aw, ".."), "x", 420u32) == 22, "A8 dotdot basename EINVAL", inout bad)
  check(awm_code(a1, "", 420u32) == 0 && content_of(a1) == "", "A8 empty data ok", inout bad)
  let pubnamed = join(aw, ".sweat-pub-1-0")
  check(awm_code(pubnamed, "pub", 420u32) == 0 && content_of(pubnamed) == "pub", "A9 transient-pattern dest ok", inout bad)

  // R: realpath kernel resolution + identity check.
  let realtxt = join(w, "real.txt")
  check(awm_code(realtxt, "real", 384u32) == 0, "R0 seed", inout bad)
  check(rp_value(realtxt) == realtxt, "R1 plain", inout bad)
  let abslink = join(w, "abs_link")
  symlink(realtxt, abslink) else { panic("symlink R2") }
  check(rp_value(abslink) == realtxt, "R2 abs link", inout bad)
  let rellink = join(w, "rel_link")
  symlink("../work/real.txt", rellink) else { panic("symlink R3") }
  check(rp_value(rellink) == realtxt, "R3 relative link", inout bad)
  let rdir = join(w, "rdir")
  mkdir_all(rdir) else { panic("mkdir rdir") }
  check(awm_code(join(rdir, "f.txt"), "f", 384u32) == 0, "R4 seed", inout bad)
  let dirlink = join(w, "dir_link")
  symlink(rdir, dirlink) else { panic("symlink R4") }
  check(rp_value(join(dirlink, "f.txt")) == join(rdir, "f.txt"), "R4 dir link", inout bad)
  check(rp_value(rdir + "/") == rdir, "R9 trailing slash dir", inout bad)
  let exe = current_exe() else { panic("current_exe") }
  check(rp_value("/proc/self/exe") == exe, "R5 proc self exe got=" + rp_value("/proc/self/exe"), inout bad)
  check(rp_code(join(w, "missing.txt")) == 2, "R6 missing ENOENT", inout bad)
  let dangling = join(w, "dangling_link")
  symlink(join(w, "ghost.txt"), dangling) else { panic("symlink R6") }
  check(rp_code(dangling) == 2, "R6 dangling ENOENT", inout bad)
  let loop_a = join(w, "loop_a")
  let loop_b = join(w, "loop_b")
  symlink(loop_b, loop_a) else { panic("symlink loop a") }
  symlink(loop_a, loop_b) else { panic("symlink loop b") }
  check(rp_code(loop_a) == 40, "R6 loop ELOOP", inout bad)
  check(rp_value("work/real.txt") == realtxt, "R8 cwd-relative", inout bad)
  let delnamed = join(w, "gone (deleted)")
  check(awm_code(delnamed, "live", 384u32) == 0 && rp_value(delnamed) == delnamed, "R10 live deleted-suffix name", inout bad)
  let tf = TempFile.new("durable-del") else { panic("tempfile R11") }
  remove_file(tf.path) else { panic("remove tempfile R11") }
  let fdp = "/proc/self/fd/" + String.from_int(to_int(tf.as_raw_fd()))
  check(rp_code(fdp) == 2, "R11 deleted open fd ENOENT got=" + String.from_int(rp_code(fdp)), inout bad)

  // S: followed identity equals target, differs from the link's own.
  let (vd, vi) = file_identity(victim) else { panic("victim identity") }
  let slink = join(aw, "slink")
  symlink(victim, slink) else { panic("symlink S1") }
  let (sd, si) = stat_identity_follow(slink) else { panic("follow slink") }
  let (sd2, si2) = file_identity(slink) else { panic("slink identity") }
  check(sd == vd && si == vi, "S1 follow(slink) == victim", inout bad)
  check(si2 != vi || sd2 != vd, "S1 nofollow differs", inout bad)

  // D0/D1: outside sentinel survives; symlinks unlinked, never followed.
  let outside = join(w, "outside")
  mkdir_all(outside) else { panic("mkdir outside") }
  let sentinel = join(outside, "sentinel.txt")
  check(awm_code(sentinel, "keep", 384u32) == 0, "D0 seed sentinel", inout bad)
  let tree1 = join(w, "tree1")
  mkdir_all(join(tree1, "sub/deep")) else { panic("mkdir tree1 deep") }
  mkdir_all(join(tree1, "sub2")) else { panic("mkdir tree1 sub2") }
  check(awm_code(join(tree1, "a.txt"), "a", 384u32) == 0, "D1 seed a", inout bad)
  check(awm_code(join(tree1, "sub/b.txt"), "b", 384u32) == 0, "D1 seed b", inout bad)
  check(awm_code(join(tree1, "sub/deep/c.txt"), "c", 384u32) == 0, "D1 seed c", inout bad)
  symlink(sentinel, join(tree1, "link_out")) else { panic("symlink D1 out") }
  symlink("a.txt", join(tree1, "sub/link_in")) else { panic("symlink D1 in") }
  check(rda_value(tree1, 8u32, 100u64) == 9u64, "D1 removed 8 entries + root", inout bad)
  check(!exists(tree1) && content_of(sentinel) == "keep", "D1 tree gone, sentinel intact", inout bad)

  // D2: entry budget is root-inclusive; exact fit succeeds, one short ELOOP.
  let tree2 = join(w, "tree2")
  mkdir_all(tree2) else { panic("mkdir tree2") }
  check(awm_code(join(tree2, "f1"), "1", 384u32) == 0, "D2 seed1", inout bad)
  check(awm_code(join(tree2, "f2"), "2", 384u32) == 0, "D2 seed2", inout bad)
  check(rda_code(tree2, 4u32, 2u64) == 40, "D2 one-short budget ELOOP", inout bad)
  check(exists(tree2), "D2 root remains (partial removal)", inout bad)
  match read_dir(tree2) {
    .ok(names) { check(names.len() == 1usize, "D2 one file remains count=" + String.from_int(to_int(names.len())), inout bad) }
    .err(_) { check(false, "D2 read_dir", inout bad) }
  }
  check(rda_value(tree2, 4u32, 100u64) == 2u64, "D2 cleanup (1 file + root)", inout bad)
  let tree2c = join(w, "tree2c")
  mkdir_all(tree2c) else { panic("mkdir tree2c") }
  check(awm_code(join(tree2c, "h1"), "1", 384u32) == 0, "D2c seed1", inout bad)
  check(awm_code(join(tree2c, "h2"), "2", 384u32) == 0, "D2c seed2", inout bad)
  check(rda_value(tree2c, 4u32, 3u64) == 3u64, "D2c exact-fit (2 files + root == budget)", inout bad)

  // D3: depth budget fails fast; root remains.
  let tree3 = join(w, "tree3")
  mkdir_all(join(tree3, "l1/l2/l3")) else { panic("mkdir tree3") }
  check(awm_code(join(tree3, "l1/l2/l3/d.txt"), "d", 384u32) == 0, "D3 seed", inout bad)
  check(rda_code(tree3, 1u32, 100u64) == 40, "D3 depth budget ELOOP", inout bad)
  check(exists(tree3), "D3 root remains", inout bad)
  check(rda_value(tree3, 8u32, 100u64) == 5u64, "D3 cleanup count", inout bad)

  // D4/D5: symlinked/file/missing roots and invalid budgets refused.
  let rootlink = join(w, "root_link")
  symlink(outside, rootlink) else { panic("symlink D4") }
  check(rda_code(rootlink, 4u32, 100u64) == 20, "D4 symlinked root ENOTDIR", inout bad)
  check(content_of(sentinel) == "keep", "D4 sentinel intact", inout bad)
  check(rda_code(".", 4u32, 100u64) == 22, "D5 dot refused", inout bad)
  check(rda_code("..", 4u32, 100u64) == 22, "D5 dotdot refused", inout bad)
  check(rda_code(join(w, "tree2/../tree2"), 4u32, 100u64) == 22, "D5 dotdot component refused", inout bad)
  check(rda_code(realtxt, 4u32, 100u64) == 20 && exists(realtxt), "D5 file root ENOTDIR intact", inout bad)
  check(rda_code(join(w, "ghost"), 4u32, 100u64) == 2, "D5 missing ENOENT", inout bad)
  check(rda_code(w, 4u32, 0u64) == 22, "D5 zero entries EINVAL", inout bad)
  check(rda_code(w, 0u32, 100u64) == 22, "D5 zero depth EINVAL", inout bad)
  check(rda_code(w, 129u32, 100u64) == 22, "D5 depth 129 EINVAL", inout bad)

  // D6: cwd-relative root.
  let relroot = join(w, "relroot")
  mkdir_all(relroot) else { panic("mkdir relroot") }
  check(rda_value("work/relroot", 4u32, 10u64) == 1u64 && !exists(relroot), "D6 relative root", inout bad)

  // D7: 40-deep tree removed iteratively (O(1) call stack).
  var deep = join(w, "deep")
  mkdir_all(deep) else { panic("mkdir deep base") }
  var di: Int = 0
  while di < 40 {
    deep = join(deep, "d")
    mkdir_all(deep) else { panic("mkdir deep level") }
    di += 1
  }
  check(awm_code(join(deep, "bottom.txt"), "x", 384u32) == 0, "D7 seed bottom", inout bad)
  check(rda_value(join(w, "deep"), 64u32, 1000u64) == 42u64, "D7 deep count (40 dirs + file + root)", inout bad)
  check(!exists(join(w, "deep")), "D7 deep gone", inout bad)

  // D8: 120 siblings stream through with an exact root-inclusive budget.
  let many = join(w, "many")
  mkdir_all(many) else { panic("mkdir many") }
  var seed_ok = true
  var si: Int = 0
  while si < 120 {
    if awm_code(join(many, "s" + String.from_int(si)), "x", 384u32) != 0 { seed_ok = false }
    si += 1
  }
  check(seed_ok, "D8 seeded 120 siblings", inout bad)
  check(rda_value(many, 4u32, 121u64) == 121u64 && !exists(many), "D8 120 siblings + root == budget", inout bad)

  // D9: system-root names under a verified non-root pinned parent are
  // disposable and removable (no blanket name ban), including absolute
  // spellings with repeated leading slashes and trailing slashes. These
  // only ever target trees inside the disposable tempdir cwd; the actual
  // system-root refusal (cwd "/" + relative name, "//etc") is covered by
  // the synthetic pure-guard tests in the Python harness, never by calling
  // remove_dir_all_bounded on a real system directory.
  let etc_named = join(w, "etc")
  mkdir_all(etc_named) else { panic("mkdir etc_named") }
  check(awm_code(join(etc_named, "seed.txt"), "x", 384u32) == 0, "D9 seed etc_named", inout bad)
  check(rda_value("/" + etc_named, 4u32, 10u64) == 2u64 && !exists(etc_named), "D9 repeated-leading-slash etc-named disposable", inout bad)
  let var_named = join(w, "var")
  mkdir_all(var_named) else { panic("mkdir var_named") }
  check(awm_code(join(var_named, "seed.txt"), "x", 384u32) == 0, "D9 seed var_named", inout bad)
  check(rda_value("//" + var_named + "//", 4u32, 10u64) == 2u64 && !exists(var_named), "D9 triple-slash var-named + trailing slashes", inout bad)

  // D9b: relative system-root names with a disposable non-root cwd/parent.
  // The pinned parent identity differs from pinned "/", so removal proceeds.
  let bin_named = join(base, "bin")
  mkdir_all(bin_named) else { panic("mkdir bin_named") }
  check(awm_code(join(bin_named, "seed.txt"), "x", 384u32) == 0, "D9b seed bin_named", inout bad)
  check(rda_value("bin", 4u32, 10u64) == 2u64 && !exists(bin_named), "D9b relative bin-named in disposable cwd", inout bad)
  let usr_named = join(w, "usr")
  mkdir_all(usr_named) else { panic("mkdir usr_named") }
  check(awm_code(join(usr_named, "seed.txt"), "x", 384u32) == 0, "D9b seed usr_named", inout bad)
  check(rda_value("work/usr", 4u32, 10u64) == 2u64 && !exists(usr_named), "D9b relative work/usr disposable", inout bad)
  check(content_of(sentinel) == "keep", "D9 sentinel intact", inout bad)

  if bad > 0 { panic(String.from_int(bad) + " failures") }
  println("ALL_PASS")
}"""


def _extract_sweat_fn(source: str, marker: str) -> str:
    """Extract one top-level Sweat fn (to its column-0 closing brace)."""
    start = source.index(marker)
    line_start = source.rfind("\n", 0, start) + 1
    end = source.index("\n}\n", start) + len("\n}\n")
    text = source[line_start:end]
    kept = [ln for ln in text.splitlines() if not ln.lstrip().startswith("@cfg")]
    return "\n".join(kept).strip()


PURE_GUARD_MAIN = r"""
fn check(cond: Bool, label: String, inout bad: Int) io -> Unit {
  if cond { println("PASS " + label) } else { println("FAIL " + label); bad += 1 }
}
fn main() io {
  var bad: Int = 0
  check(fs_is_system_root("/"), "P1 slash root", inout bad)
  check(fs_is_system_root("//"), "P1 double slash root", inout bad)
  check(fs_is_system_root("////"), "P1 repeated slashes root", inout bad)
  check(fs_is_system_root("/etc"), "P1 /etc", inout bad)
  check(fs_is_system_root("//etc"), "P1 //etc", inout bad)
  check(fs_is_system_root("///usr"), "P1 ///usr", inout bad)
  check(fs_is_system_root("/bin/"), "P1 /bin/ trailing", inout bad)
  check(fs_is_system_root("//var//"), "P1 //var// trailing", inout bad)
  check(fs_is_system_root("///lib64"), "P1 ///lib64", inout bad)
  check(fs_is_system_root("/proc"), "P1 /proc", inout bad)
  check(!fs_is_system_root("etc"), "P2 relative etc lexical false (pinned check decides)", inout bad)
  check(!fs_is_system_root("bin"), "P2 relative bin lexical false", inout bad)
  check(!fs_is_system_root("/tmp/etc"), "P2 /tmp/etc not root", inout bad)
  check(!fs_is_system_root("/etc/passwd"), "P2 /etc/passwd not root", inout bad)
  check(!fs_is_system_root("//etc/passwd"), "P2 //etc/passwd not root", inout bad)
  check(!fs_is_system_root("/etcx"), "P2 /etcx not root", inout bad)
  check(!fs_is_system_root(""), "P2 empty not root", inout bad)
  check(!fs_is_system_root("/unknown"), "P2 /unknown not root", inout bad)
  check(fs_is_system_root_name("etc"), "P3 name etc", inout bad)
  check(fs_is_system_root_name("lib64"), "P3 name lib64", inout bad)
  check(fs_is_system_root_name("var"), "P3 name var", inout bad)
  check(!fs_is_system_root_name("etcx"), "P3 name etcx false", inout bad)
  check(!fs_is_system_root_name(""), "P3 name empty false", inout bad)
  check(!fs_is_system_root_name("etc/"), "P3 name with slash false", inout bad)
  if bad > 0 { panic(String.from_int(bad) + " failures") }
  println("ALL_PASS")
}"""


def _check_guard_structure(source: str) -> None:
    """Structural checks: pinned-parent guard ordering and file recheck.

    The cwd="/" + "etc" refusal cannot be exercised against a real system
    directory safely, so assert (a) the name guard runs on the pinned parent
    descriptor before the root is opened for deletion, (b) it fails closed
    when verification fails and never resolves the caller path, and (c) the
    pinned-root helper compares device+inode of two open descriptors.
    """
    remove_fn = _extract_sweat_fn(
        source, "pub fn remove_dir_all_bounded(path: String")
    root_helper = _extract_sweat_fn(
        source, "fn fs_pinned_parent_is_filesystem_root")
    root_fn = _extract_sweat_fn(source, "fn fs_is_system_root(path: String)")
    pdir_open = remove_fn.index("Directory.open(parent)")
    name_guard = remove_fn.index("fs_is_system_root_name(base)")
    helper_call = remove_fn.index("fs_pinned_parent_is_filesystem_root(pdir)")
    root_open_child = remove_fn.index("var root = pdir.open_child(base)?")
    assert pdir_open < name_guard < helper_call < root_open_child
    assert "cannot verify pinned parent identity" in remove_fn
    assert "refusing system root under pinned filesystem root" in remove_fn
    assert "realpath(" not in remove_fn
    assert "realpath(" not in root_helper
    assert 'Directory.open("/")' in root_helper
    assert root_helper.count(".identity()") >= 2
    assert "parent_dev == root_dev" in root_helper
    assert "parent_ino == root_ino" in root_helper
    # Lexical guard collapses repeated leading slashes before name lookup.
    assert "path.byte_at(start) == 47u8" in root_fn
    assert "fs_is_system_root_name(path.slice(start, end))" in root_fn
    # Non-directory entries are reverified before unlink, like directories.
    recheck = remove_fn.index("fr.dir.child_identity(entry.name)")
    unlink = remove_fn.index("fr.dir.unlink(entry.name)")
    assert recheck < unlink
    assert "entry changed before removal" in remove_fn
    assert "cannot reverify entry" in remove_fn


def _run_pure_guard_tests(compiler: Path, tmp: Path) -> None:
    """Execute the extracted pure guards on synthetic strings only.

    No path is opened, stat'ed or removed: the fixture only calls the two
    pure lexical helpers copied verbatim from stdlib_extra.swt.
    """
    source = (ROOT / "compiler" / "src" / "stdlib_extra.swt").read_text()
    _check_guard_structure(source)
    name_fn = _extract_sweat_fn(source, "fn fs_is_system_root_name")
    root_fn = _extract_sweat_fn(source, "fn fs_is_system_root(path: String)")
    fixture = (
        '@forbid(unsafe)\nmodule pure_system_root_guard\n\n'
        'use std.io (println)\n\n'
        + name_fn + "\n\n" + root_fn + "\n\n" + PURE_GUARD_MAIN + "\n"
    )
    src, exe = tmp / "pure_guard.swt", tmp / "pure_guard"
    src.write_text(fixture)
    subprocess.run([str(compiler), "build", str(src), "--release",
                    "--no-cache", "--human", "-o", str(exe)],
                   check=True, timeout=180)
    run = subprocess.run([str(exe)], cwd=tmp, text=True,
                         capture_output=True, timeout=60, check=True)
    assert "ALL_PASS" in run.stdout, run.stdout + run.stderr
    assert "FAIL " not in run.stdout, run.stdout
    print("pure system-root guard: ALL_PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    default = os.environ.get("SWEAT_BIN")
    if not default:
        stage2 = ROOT / "build" / "sweat-stage2"
        default = str(stage2 if stage2.exists() else ROOT / "build" / "sweat")
    parser.add_argument("--compiler", type=Path, default=Path(default))
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-durable-") as td:
        tmp = Path(td)
        (tmp / "work").mkdir()
        _run_pure_guard_tests(compiler, tmp)
        src, exe = tmp / "case.swt", tmp / "case"
        src.write_text(FIXTURE)
        subprocess.run([str(compiler), "build", str(src), "--release", "--no-cache",
                        "--human", "-o", str(exe)], check=True, timeout=180)
        old_umask = os.umask(0o077)
        try:
            run = subprocess.run([str(exe)], cwd=tmp, text=True,
                                 capture_output=True, timeout=60, check=True)
        finally:
            os.umask(old_umask)
        assert "ALL_PASS" in run.stdout, run.stdout + run.stderr
        assert "FAIL " not in run.stdout, run.stdout
        assert (tmp / "work" / "outside" / "sentinel.txt").read_text() == "keep"
        assert not (tmp / "work" / "tree1").exists()
        assert not (tmp / "work" / "many").exists()
        assert not (tmp / "work" / "etc").exists()
        assert not (tmp / "work" / "var").exists()
        assert not (tmp / "bin").exists()
        assert not (tmp / "work" / "usr").exists()
        print(f"{run.stdout.count(chr(10))} fixture lines, ALL_PASS")


if __name__ == "__main__":
    main()
