"""GAP-19 streaming exclusive buffered writes: std.fs.buf_writer_create_
exclusive (O_CREAT|O_EXCL|O_NOFOLLOW, exact fchmod mode), File.
into_buf_writer ownership transfer, and std.io BufWriter/StackBufWriter
sync_all (flush + fsync, EBADF after close), move-only FileWriter
ownership (move/value-pass/assign-over/drop discard exactly once, no
raw-fd constructors or dup), low-fd (0/1/2) close/drop, permission and
path error codes with no fd leaks, /dev/full write errors, and borrowed
stdio writers not closing 0..2. FileWriter compile-fail cases (use after
move, double consume, raw constructors, private take_fd) must not build.

Builds the Sweat fixture below with --compiler (default SWEAT_BIN,
build/sweat-stage2, or build/sweat), runs it in a throwaway tempdir under
umask 077 so an exact 0644 proves fchmod-on-open semantics, and asserts
ALL_PASS plus the symlink victim surviving. Linux-only by design (the
new APIs publish ENOSYS stubs off Linux).
"""
import argparse
import os
import resource
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""@forbid(unsafe)
module bufwriter_exclusive_main

use std.env (current_dir)
use std.fs (Directory, File, atomic_write_mode, buf_writer_create_exclusive, exists, is_symlink, mkdir_all, open_append_nofollow, open_create_excl_nofollow, open_rw, read_bounded, read_dir, remove_file, symlink_metadata, write_string)
use std.io (BufWriter, BufReader, FileWriter, SeekFrom, StackBufWriter, println)
use std.os (symlink)
use std.path (join)
use std.rt (to_int)

fn check(cond: Bool, label: String, inout bad: Int) io -> Unit {
  if cond { println("PASS " + label) } else { println("FAIL " + label); bad += 1 }
}
fn mode_of(path: String) io -> U32 {
  match symlink_metadata(path) { .ok(m) { m.mode & 511u32 } .err(_) { 9999u32 } }
}
fn content_of(path: String) io -> String {
  match read_bounded(path, 4096usize) { .ok(v) { v } .err(_) { "ERR" } }
}
fn excl_code(path: String, mode: U32, cap: USize) io -> Int {
  match buf_writer_create_exclusive(path, mode, cap) {
    .ok(w0) {
      var w = w0
      let _ = w.close()
      0
    }
    .err(e) { e.code }
  }
}
fn count_open_fds() io -> USize {
  match read_dir("/proc/self/fd") { .ok(files) { files.len() } .err(e) { panic(e.message) } }
}
fn create_or_panic(path: String, mode: U32, cap: USize) io -> FileWriter {
  match buf_writer_create_exclusive(path, mode, cap) {
    .ok(w) { w }
    .err(e) { panic("create failed code=" + String.from_int(e.code) + " " + e.message) }
  }
}
fn consume_value(w: FileWriter) io -> Unit {
  var x = w
  x.write("inside") else { panic("consume write") }
  println("consumed_val")
}
fn move_reuse(p1: String, p2: String) io -> File {
  var a = create_or_panic(p1, 384u32, 64usize)
  a.write("one") else { panic("move_reuse write1") }
  var b = a
  b.write("two") else { panic("move_reuse write2") }
  b.close() else { panic("move_reuse close") }
  var c = open_create_excl_nofollow(p2, 384u32) else { panic("move_reuse open c") }
  c
}
fn cond_create(pa: String, pb: String, flag: Bool) io -> FileWriter {
  if flag {
    create_or_panic(pa, 384u32, 64usize)
  } else {
    create_or_panic(pb, 384u32, 64usize)
  }
}
fn drop_noflush(path: String, text: String) io -> Int {
  var dw = create_or_panic(path, 384u32, 64usize)
  dw.write(text) else { panic("drop_noflush write") }
  to_int(dw.buffered())
}
fn drop_after_sync(path: String, first: String, second: String) io -> Int {
  var dw = create_or_panic(path, 384u32, 64usize)
  dw.write(first) else { panic("drop_after_sync write1") }
  dw.sync_all() else { panic("drop_after_sync sync") }
  dw.write(second) else { panic("drop_after_sync write2") }
  to_int(dw.buffered())
}
fn borrowed_stdio() io -> Unit {
  var borrowed = BufWriter.new(1)
  borrowed.write("BORROWED_STDOUT_LINE\n") else { panic("borrowed write") }
  borrowed.close() else { panic("borrowed close") }
  var sbw = StackBufWriter.new(2)
  sbw.write("BORROWED_STDERR_LINE\n") else { panic("stack write") }
  sbw.close() else { panic("stack close") }
  println("borrowed_stdio_done")
}
fn append_suffix(inout w: FileWriter, s: String) io -> Unit {
  w.write(s) else { panic("append_suffix write") }
}
fn read_code(path: String) io -> Int {
  match read_bounded(path, 4096usize) { .ok(_) { 0 } .err(e) { e.code } }
}

fn main() io {
  var bad: Int = 0
  let base = current_dir() else { panic("current_dir") }
  let w = join(base, "w")
  mkdir_all(w) else { panic("mkdir w") }

  // S1: exclusive buffered create, exact 0644 under umask 077, buffered
  // invisibility before flush, sync_all flushes+fsyncs, then more writes.
  let s1 = join(w, "s1.txt")
  var bw = buf_writer_create_exclusive(s1, 420u32, 64usize) else { panic("S1 create") }
  bw.write("hello") else { panic("S1 write1") }
  bw.write_line("world") else { panic("S1 write2") }
  bw.write_int(-42) else { panic("S1 write3") }
  bw.write_u64_line(7u64) else { panic("S1 write4") }
  check(content_of(s1) == "", "S1 buffered bytes not yet flushed", inout bad)
  bw.sync_all() else { panic("S1 sync_all") }
  check(content_of(s1) == "helloworld\n-427\n", "S1 sync_all flushed exact prefix", inout bad)
  bw.write_bytes("!".as_bytes()) else { panic("S1 write5") }
  bw.close() else { panic("S1 close") }
  check(content_of(s1) == "helloworld\n-427\n!", "S1 final content", inout bad)
  let m1 = mode_of(s1)
  check(m1 == 420u32, "S1 exact 0644 under umask 077 got=" + String.from_int(to_int(m1)), inout bad)
  check(bw.sync_all().is_err(), "S9 sync_all after close fails", inout bad)
  match bw.sync_all() {
    .ok(_) { check(false, "S9 sync after close must fail", inout bad) }
    .err(e) { check(e.code == 9, "S9 sync after close EBADF got=" + String.from_int(e.code), inout bad) }
  }

  // S2: second exclusive create fails EEXIST and preserves content.
  check(excl_code(s1, 420u32, 64usize) == 17, "S2 second create EEXIST", inout bad)
  check(content_of(s1) == "helloworld\n-427\n!", "S2 content preserved", inout bad)

  // S3: invalid mode fails EINVAL before creating anything.
  let s3 = join(w, "s3.txt")
  check(excl_code(s3, 512u32, 64usize) == 22, "S3 mode 512 EINVAL", inout bad)
  check(!exists(s3), "S3 nothing created", inout bad)

  // S4/S5: symlink leaf (live and dangling) is never followed or replaced.
  let victim = join(w, "victim.txt")
  write_string(victim, "victim") else { panic("seed victim") }
  let link = join(w, "link.txt")
  symlink(victim, link) else { panic("symlink S4") }
  let c4 = excl_code(link, 420u32, 64usize)
  check(c4 == 17, "S4 symlink leaf EEXIST got=" + String.from_int(c4), inout bad)
  check(content_of(victim) == "victim" && is_symlink(link), "S4 victim intact, link intact", inout bad)
  let dangling = join(w, "dangling.txt")
  let ghost = join(w, "ghost.txt")
  symlink(ghost, dangling) else { panic("symlink S5") }
  let c5 = excl_code(dangling, 420u32, 64usize)
  check(c5 == 17, "S5 dangling leaf EEXIST got=" + String.from_int(c5), inout bad)
  check(!exists(ghost), "S5 ghost target not created", inout bad)

  // S6: symlinked parent component is refused; nothing created.
  let realparent = join(base, "realparent")
  mkdir_all(realparent) else { panic("mkdir realparent") }
  let linkparent = join(base, "linkparent")
  symlink(realparent, linkparent) else { panic("symlink S6") }
  let c6 = excl_code(join(linkparent, "x.txt"), 420u32, 64usize)
  check(c6 == 40, "S6 symlinked parent ELOOP got=" + String.from_int(c6), inout bad)
  check(!exists(join(realparent, "x.txt")), "S6 nothing created through link", inout bad)

  // S7: File.into_buf_writer transfers ownership exactly once.
  let s7 = join(w, "s7.txt")
  var f7 = open_create_excl_nofollow(s7, 384u32) else { panic("S7 open") }
  var bw7 = f7.into_buf_writer(4096usize) else { panic("S7 transfer") }
  check(f7.as_raw_fd() == -1i32, "S7 source File invalidated", inout bad)
  f7.close()
  bw7.write("via-transfer") else { panic("S7 write after source close") }
  bw7.sync_all() else { panic("S7 sync") }
  bw7.close() else { panic("S7 close") }
  check(content_of(s7) == "via-transfer", "S7 content", inout bad)
  match f7.into_buf_writer(4096usize) {
    .ok(_) { check(false, "S7 second transfer must fail", inout bad) }
    .err(e) { check(e.code == 9, "S7 second transfer EBADF", inout bad) }
  }

  // S8: buffered append through open_append_nofollow + into_buf_writer.
  let slog = join(w, "app.log")
  var af = open_append_nofollow(slog, 384u32) else { panic("S8 open append") }
  var abw = af.into_buf_writer(64usize) else { panic("S8 transfer") }
  abw.write_line("a") else { panic("S8 write a") }
  abw.sync_all() else { panic("S8 sync a") }
  abw.close() else { panic("S8 close a") }
  var af2 = open_append_nofollow(slog, 384u32) else { panic("S8 reopen append") }
  var abw2 = af2.into_buf_writer(4096usize) else { panic("S8 transfer2") }
  abw2.write_line("b") else { panic("S8 write b") }
  abw2.close() else { panic("S8 close b") }
  check(content_of(slog) == "a\nb\n", "S8 append content", inout bad)

  // S10: StackBufWriter.sync_all flushes + fsyncs a borrowed descriptor.
  // The descriptor stays owned by its File here, so close only the File.
  let s10 = join(w, "s10.txt")
  var f10 = open_create_excl_nofollow(s10, 384u32) else { panic("S10 open") }
  var sw = StackBufWriter.new(to_int(f10.as_raw_fd()))
  sw.write("stack") else { panic("S10 write") }
  sw.sync_all() else { panic("S10 sync") }
  f10.close()
  check(content_of(s10) == "stack", "S10 stack sync content", inout bad)

  // S11: capacity 0 degrades to 1-byte buffered writes, still exact.
  let s11 = join(w, "s11.txt")
  var bw11 = buf_writer_create_exclusive(s11, 384u32, 0usize) else { panic("S11 create") }
  bw11.write("abc") else { panic("S11 write") }
  bw11.close() else { panic("S11 close") }
  check(content_of(s11) == "abc", "S11 cap0 content", inout bad)

  // S12: write_prefix bounds are validated before any write.
  let s12 = join(w, "s12.txt")
  var bw12 = buf_writer_create_exclusive(s12, 384u32, 64usize) else { panic("S12 create") }
  bw12.write_prefix("ab".as_bytes(), 2usize) else { panic("S12 write ok prefix") }
  match bw12.write_prefix("ab".as_bytes(), 3usize) {
    .ok(_) { check(false, "S12 over-bound prefix must fail", inout bad) }
    .err(e) { check(e.code == 22, "S12 over-bound EINVAL", inout bad) }
  }
  bw12.close() else { panic("S12 close") }
  check(content_of(s12) == "ab", "S12 content is valid prefix only", inout bad)

  // S13: existing durable protocol still works (streaming NewFile commit
  // in a pinned Directory, caller syncs the parent afterwards).
  let s13 = join(w, "s13.txt")
  var dir = Directory.open(w) else { panic("S13 dir open") }
  var nf = dir.create_file("s13.txt", 384u32) else { panic("S13 create_file") }
  nf.write_all("streamed".as_bytes()) else { panic("S13 write") }
  nf.set_permissions(420u32) else { panic("S13 chmod") }
  nf.commit() else { panic("S13 commit") }
  dir.sync_all() else { panic("S13 parent sync") }
  dir.close()
  check(content_of(s13) == "streamed" && mode_of(s13) == 420u32, "S13 NewFile+parent sync", inout bad)

  // S13b-e: NewFile.commit_replace(mode) fchmods before publish and
  // atomically replaces an existing destination (contrast commit's
  // no-replace EEXIST in S13c); a symlink destination is replaced
  // itself, never followed.
  let s13r = join(w, "s13r.txt")
  write_string(s13r, "old-content") else { panic("seed S13b") }
  var dir2 = Directory.open(w) else { panic("S13b dir open") }
  var nfr = dir2.create_file("s13r.txt", 384u32) else { panic("S13b create") }
  nfr.write_all("new-content".as_bytes()) else { panic("S13b write") }
  nfr.commit_replace(420u32) else { panic("S13b commit_replace") }
  dir2.sync_all() else { panic("S13b sync") }
  check(content_of(s13r) == "new-content" && mode_of(s13r) == 420u32, "S13b replace content+exact mode", inout bad)
  var nfr2 = dir2.create_file("s13r.txt", 384u32) else { panic("S13c create") }
  nfr2.write_all("other".as_bytes()) else { panic("S13c write") }
  match nfr2.commit() {
    .ok(_) { check(false, "S13c commit must fail EEXIST", inout bad) }
    .err(e) { check(e.code == 17, "S13c commit EEXIST got=" + String.from_int(e.code), inout bad) }
  }
  check(content_of(s13r) == "new-content", "S13c existing destination untouched", inout bad)
  var nfr3 = dir2.create_file("s13r.txt", 384u32) else { panic("S13d create") }
  nfr3.write_all("bad".as_bytes()) else { panic("S13d write") }
  match nfr3.commit_replace(512u32) {
    .ok(_) { check(false, "S13d bad mode must fail", inout bad) }
    .err(e) { check(e.code == 22, "S13d bad mode EINVAL got=" + String.from_int(e.code), inout bad) }
  }
  check(content_of(s13r) == "new-content", "S13d destination untouched after bad mode", inout bad)
  let s13victim = join(w, "s13victim.txt")
  write_string(s13victim, "victim") else { panic("seed S13e victim") }
  let s13link = join(w, "s13link.txt")
  symlink(s13victim, s13link) else { panic("S13e symlink") }
  var nfr4 = dir2.create_file("s13link.txt", 384u32) else { panic("S13e create") }
  nfr4.write_all("link-replaced".as_bytes()) else { panic("S13e write") }
  nfr4.commit_replace(384u32) else { panic("S13e commit_replace") }
  dir2.sync_all() else { panic("S13e sync") }
  dir2.close()
  check(!is_symlink(s13link) && content_of(s13link) == "link-replaced", "S13e symlink destination replaced itself", inout bad)
  check(content_of(s13victim) == "victim", "S13e symlink target untouched", inout bad)

  // S14: atomic_write_mode unchanged (whole-buffer durable replace).
  check(atomic_write_mode(s1, "replaced".as_bytes(), 384u32).is_ok(), "S14 atomic_write_mode ok", inout bad)
  check(content_of(s1) == "replaced" && mode_of(s1) == 384u32, "S14 atomic mode+content", inout bad)

  // S15: BufWriter.create_with_capacity semantics unchanged (truncating).
  let s15 = join(w, "s15.txt")
  write_string(s15, "0123456789") else { panic("seed S15") }
  var bw15 = BufWriter.create_with_capacity(s15, 4096usize) else { panic("S15 create") }
  bw15.write("xy") else { panic("S15 write") }
  bw15.sync_all() else { panic("S15 sync") }
  bw15.close() else { panic("S15 close") }
  check(content_of(s15) == "xy", "S15 legacy create still truncates", inout bad)

  // S16: no leaked descriptors across open/transfer/close/failure churn.
  let fds_before = count_open_fds()
  var churn_ok = true
  for _i in 0usize..8usize {
    let p = join(w, "churn" + String.from_int(to_int(_i)) + ".txt")
    var cw = buf_writer_create_exclusive(p, 384u32, 64usize) else { panic("churn create") }
    cw.write("z") else { panic("churn write") }
    cw.sync_all() else { panic("churn sync") }
    cw.close() else { panic("churn close") }
    if excl_code(p, 384u32, 64usize) != 17 { churn_ok = false }
    remove_file(p) else { panic("churn remove") }
  }
  check(churn_ok, "S16 churn creates refuse second create", inout bad)
  check(count_open_fds() == fds_before, "S16 no leaked fds", inout bad)

  // S17: move a->b, close b, open c reusing the fd, return c. The
  // moved-from and closed writers drop at helper exit, before the
  // caller writes through c; a double-close would break c with EBADF.
  var cf = move_reuse(join(w, "mv1.txt"), join(w, "mv2.txt"))
  cf.write_all("reused-ok".as_bytes()) else { panic("S17 caller write after helper drops") }
  cf.close()
  check(content_of(join(w, "mv1.txt")) == "onetwo", "S17 moved writer content", inout bad)
  check(content_of(join(w, "mv2.txt")) == "reused-ok", "S17 returned File survived source drops", inout bad)

  // S18: pass by value; callee drop discards buffered bytes and closes.
  let fds_s18 = count_open_fds()
  var bw18 = create_or_panic(join(w, "pass.txt"), 384u32, 64usize)
  bw18.write("pre") else { panic("S18 write") }
  consume_value(bw18)
  check(content_of(join(w, "pass.txt")) == "", "S18 value-pass drop discarded buffered", inout bad)
  check(count_open_fds() == fds_s18, "S18 no fd leak after value pass", inout bad)

  // S19: move-assign over a live writer drops the old one exactly once.
  let fds_s19 = count_open_fds()
  var aw = create_or_panic(join(w, "assign1.txt"), 384u32, 64usize)
  aw.write("old-buffered") else { panic("S19 write old") }
  aw = create_or_panic(join(w, "assign2.txt"), 384u32, 64usize)
  aw.write("new") else { panic("S19 write new") }
  aw.close() else { panic("S19 close") }
  check(content_of(join(w, "assign1.txt")) == "", "S19 overwritten writer dropped+discarded", inout bad)
  check(content_of(join(w, "assign2.txt")) == "new", "S19 new writer content", inout bad)
  check(count_open_fds() == fds_s19, "S19 no fd leak on assign-over", inout bad)

  // S20: conditional creation returns only the selected writer.
  var cw = cond_create(join(w, "condA.txt"), join(w, "condB.txt"), true)
  cw.write("cond") else { panic("S20 write") }
  cw.close() else { panic("S20 close") }
  check(content_of(join(w, "condA.txt")) == "cond" && !exists(join(w, "condB.txt")), "S20 conditional branch", inout bad)

  // S21: scope drop after sync_all keeps only the synced prefix.
  let fds_s21 = count_open_fds()
  let _ = drop_after_sync(join(w, "drop1.txt"), "synced", "tail-lost")
  check(content_of(join(w, "drop1.txt")) == "synced", "S21 drop keeps synced prefix only", inout bad)
  check(count_open_fds() == fds_s21, "S21 drop closed fd (no leak)", inout bad)

  // S22: inout borrow keeps caller ownership; Option holds one writer.
  var bw22 = create_or_panic(join(w, "borrow.txt"), 384u32, 64usize)
  append_suffix(inout bw22, "via-inout")
  bw22.close() else { panic("S22 borrow close") }
  check(content_of(join(w, "borrow.txt")) == "via-inout", "S22 inout borrow keeps ownership", inout bad)
  var opt = Option.some(create_or_panic(join(w, "opt.txt"), 384u32, 64usize))
  match opt {
    .some(ow) {
      var ow2 = ow
      ow2.write("opt-content") else { panic("S22 opt write") }
      ow2.close() else { panic("S22 opt close") }
    }
    .none { check(false, "S22 opt is some", inout bad) }
  }
  check(content_of(join(w, "opt.txt")) == "opt-content", "S22 Option move-out content", inout bad)

  // S23: post-close operations fail EBADF; second close is a no-op.
  var pw = create_or_panic(join(w, "post.txt"), 384u32, 64usize)
  pw.write("x") else { panic("S23 write") }
  pw.close() else { panic("S23 close") }
  check(pw.close().is_ok(), "S23 second close ok", inout bad)
  match pw.flush() { .ok(_) { check(false, "S23 flush after close must fail", inout bad) } .err(e) { check(e.code == 9, "S23 flush EBADF", inout bad) } }
  let empty = "".as_bytes()
  match pw.write_bytes(ref empty) { .ok(_) { check(false, "S23 empty bytes after close must fail", inout bad) } .err(e) { check(e.code == 9, "S23 empty bytes EBADF", inout bad) } }
  match pw.write("") { .ok(_) { check(false, "S23 empty write after close must fail", inout bad) } .err(e) { check(e.code == 9, "S23 empty write EBADF", inout bad) } }
  match pw.write("y") { .ok(_) { check(false, "S23 write after close must fail", inout bad) } .err(e) { check(e.code == 9, "S23 write EBADF", inout bad) } }
  match pw.write_int(3) { .ok(_) { check(false, "S23 write_int after close must fail", inout bad) } .err(e) { check(e.code == 9, "S23 write_int EBADF", inout bad) } }
  check(pw.buffered() == 0usize, "S23 buffered zero after close", inout bad)

  // S24: permission/path errors; error churn leaks no descriptors.
  let rodir = join(w, "ro")
  mkdir_all(rodir) else { panic("S24 mkdir ro") }
  var rod = Directory.open(rodir) else { panic("S24 open ro") }
  rod.set_permissions(365u32) else { panic("S24 chmod ro 0555") }
  rod.close()
  if EXPECT_DAC { check(excl_code(join(rodir, "x.txt"), 384u32, 64usize) == 13, "S24 readonly dir EACCES", inout bad) }
  var rod2 = Directory.open(rodir) else { panic("S24 reopen ro") }
  rod2.set_permissions(493u32) else { panic("S24 chmod ro 0755") }
  rod2.close()
  check(excl_code(join(w, "nope/x.txt"), 384u32, 64usize) == 2, "S24 missing parent ENOENT", inout bad)
  check(excl_code(join(join(w, "post.txt"), "x.txt"), 384u32, 64usize) == 20, "S24 parent is file ENOTDIR", inout bad)
  check(excl_code(w, 384u32, 64usize) == 17, "S24 leaf is directory EEXIST", inout bad)
  check(excl_code(join(w, "badmode.txt"), 4096u32, 64usize) == 22, "S24 mode 4096 EINVAL", inout bad)
  check(excl_code(join(w, "badmode2.txt"), 4294967295u32, 64usize) == 22, "S24 mode U32MAX EINVAL", inout bad)
  check(excl_code("", 384u32, 64usize) == 22, "S24 empty path EINVAL", inout bad)
  check(!exists(join(w, "badmode.txt")) && !exists(join(w, "badmode2.txt")), "S24 invalid modes created nothing", inout bad)
  let fds_s24 = count_open_fds()
  var churn_ok24 = true
  for _i in 0usize..8usize {
    if excl_code(join(w, "post.txt"), 384u32, 64usize) != 17 { churn_ok24 = false }
    if excl_code(join(w, "zzbad.txt"), 999u32, 64usize) != 22 { churn_ok24 = false }
    if excl_code(join(w, "nope/x.txt"), 384u32, 64usize) != 2 { churn_ok24 = false }
  }
  check(churn_ok24, "S24 error codes stable in churn", inout bad)
  check(count_open_fds() == fds_s24, "S24 no fd leak on error churn", inout bad)
  check(!exists(join(w, "zzbad.txt")), "S24 churn created nothing extra", inout bad)

  // S25: exact modes 0000 (writable via open fd, unreadable after) and 0777.
  var zw = create_or_panic(join(w, "zero.txt"), 0u32, 64usize)
  zw.write("zeromode") else { panic("S25 zero write") }
  zw.close() else { panic("S25 zero close") }
  check(mode_of(join(w, "zero.txt")) == 0u32, "S25 mode 0000 exact", inout bad)
  if EXPECT_DAC { check(read_code(join(w, "zero.txt")) == 13, "S25 mode 0000 readback EACCES", inout bad) }
  var owsch = create_or_panic(join(w, "all.txt"), 511u32, 64usize)
  owsch.write("all") else { panic("S25 all write") }
  owsch.close() else { panic("S25 all close") }
  check(mode_of(join(w, "all.txt")) == 511u32, "S25 mode 0777 exact under umask 077", inout bad)

  // S26: /dev/full surfaces ENOSPC at flush/close; suffix is retained
  // across failed flushes and the descriptor is released by close.
  match open_rw("/dev/full") {
    .ok(df0) {
      var df = df0
      match df.into_buf_writer(64usize) {
        .ok(fw0) {
          var fw = fw0
          fw.write("abc") else { panic("S26 buffered write") }
          let fc1 = match fw.flush() { .ok(_) { 0 } .err(e) { e.code } }
          check(fc1 == 28, "S26 flush ENOSPC got=" + String.from_int(fc1), inout bad)
          check(fw.buffered() == 3usize, "S26 suffix retained after failed flush", inout bad)
          let fc2 = match fw.flush() { .ok(_) { 0 } .err(e) { e.code } }
          check(fc2 == 28, "S26 second flush ENOSPC", inout bad)
          fw.write("d") else { panic("S26 append after err") }
          let ec1 = match fw.close() { .ok(_) { 0 } .err(e) { e.code } }
          check(ec1 == 28, "S26 close reports flush ENOSPC got=" + String.from_int(ec1), inout bad)
          check(fw.close().is_ok(), "S26 second close ok after failed close", inout bad)
          let sc1 = match fw.sync_all() { .ok(_) { 0 } .err(e) { e.code } }
          check(sc1 == 9, "S26 sync after close EBADF", inout bad)
        }
        .err(e) { check(false, "S26 transfer /dev/full " + String.from_int(e.code), inout bad) }
      }
    }
    .err(e) { println("SKIP S26 /dev/full open err=" + String.from_int(e.code)) }
  }

  // S27: borrowed stdio writers (BufWriter.new(1), StackBufWriter.new(2))
  // must not close descriptors 1/2; Python asserts the marker lines.
  borrowed_stdio()
  println("STDOUT_ALIVE_AFTER_BORROWED_CLOSE")

  // S28: BufReader.seek/rewind discard the staging buffer on success
  // (Start/Current/End return the new absolute position); a failed
  // seek preserves buffered input. ESPIPE on a real pipe is covered
  // by the separate seek-pipe client in main().
  let s28 = join(w, "s28.txt")
  write_string(s28, "01234\n56789\nABCDE\n") else { panic("seed S28") }
  var sr = BufReader.open(s28) else { panic("S28 open") }
  var got = ""
  match sr.read_line() {
    .ok(v) { match v { .some(s) { got = s } .none { got = "NONE" } } }
    .err(_) { got = "ERR" }
  }
  check(got == "01234", "S28 first line", inout bad)
  match sr.seek(SeekFrom.Start(0u64)) {
    .ok(p) { check(p == 0u64, "S28 seek Start returns 0", inout bad) }
    .err(e) { check(false, "S28 seek Start failed code=" + String.from_int(e.code), inout bad) }
  }
  got = ""
  match sr.read_line() {
    .ok(v) { match v { .some(s) { got = s } .none { got = "NONE" } } }
    .err(_) { got = "ERR" }
  }
  check(got == "01234", "S28 seek Start discards stale buffer", inout bad)
  match sr.seek(SeekFrom.End(-6i64)) {
    .ok(p) { check(p == 12u64, "S28 seek End returns 12 got=" + String.from_int(to_int(p)), inout bad) }
    .err(e) { check(false, "S28 seek End failed code=" + String.from_int(e.code), inout bad) }
  }
  got = ""
  match sr.read_line() {
    .ok(v) { match v { .some(s) { got = s } .none { got = "NONE" } } }
    .err(_) { got = "ERR" }
  }
  check(got == "ABCDE", "S28 seek End line", inout bad)
  match sr.seek(SeekFrom.Current(-12i64)) {
    .ok(p) { check(p == 6u64, "S28 seek Current returns 6 got=" + String.from_int(to_int(p)), inout bad) }
    .err(e) { check(false, "S28 seek Current failed code=" + String.from_int(e.code), inout bad) }
  }
  got = ""
  match sr.read_line() {
    .ok(v) { match v { .some(s) { got = s } .none { got = "NONE" } } }
    .err(_) { got = "ERR" }
  }
  check(got == "56789", "S28 seek Current line", inout bad)
  match sr.rewind() {
    .ok(_) {}
    .err(e) { check(false, "S28 rewind failed code=" + String.from_int(e.code), inout bad) }
  }
  got = ""
  match sr.read_line() {
    .ok(v) { match v { .some(s) { got = s } .none { got = "NONE" } } }
    .err(_) { got = "ERR" }
  }
  check(got == "01234", "S28 rewind line", inout bad)
  match sr.seek(SeekFrom.Start(18446744073709551615u64)) {
    .ok(_) { check(false, "S28 overflow seek must fail", inout bad) }
    .err(e) { check(e.code == 22, "S28 overflow seek EINVAL got=" + String.from_int(e.code), inout bad) }
  }
  got = ""
  match sr.read_line() {
    .ok(v) { match v { .some(s) { got = s } .none { got = "NONE" } } }
    .err(_) { got = "ERR" }
  }
  check(got == "56789", "S28 failed seek preserves buffered line", inout bad)
  match sr.seek(SeekFrom.Start(999u64)) {
    .ok(p) { check(p == 999u64, "S28 seek beyond EOF returns 999", inout bad) }
    .err(e) { check(false, "S28 seek beyond EOF failed code=" + String.from_int(e.code), inout bad) }
  }
  got = ""
  match sr.read_line() {
    .ok(v) { match v { .some(s) { got = s } .none { got = "NONE" } } }
    .err(_) { got = "ERR" }
  }
  check(got == "NONE", "S28 read beyond EOF is EOF", inout bad)

  if bad > 0 { panic(String.from_int(bad) + " failures") }
  println("ALL_PASS")
}
"""



SEEK_PIPE_FIXTURE = r"""@forbid(unsafe)
module seek_pipe_main
use std.io (BufReader, SeekFrom, println)

fn main() io {
  var r = BufReader.new(0)
  var got = ""
  match r.read_line() {
    .ok(v) { match v { .some(s) { got = s } .none { got = "NONE" } } }
    .err(_) { got = "ERR" }
  }
  if got != "abc" { panic("pipe first line got=" + got) }
  match r.seek(SeekFrom.Start(0u64)) {
    .ok(_) { panic("pipe seek accepted") }
    .err(e) { if e.code != 29 { panic("pipe seek code=" + String.from_int(e.code)) } }
  }
  match r.rewind() {
    .ok(_) { panic("pipe rewind accepted") }
    .err(e) { if e.code != 29 { panic("pipe rewind code=" + String.from_int(e.code)) } }
  }
  got = ""
  match r.read_line() {
    .ok(v) { match v { .some(s) { got = s } .none { got = "NONE" } } }
    .err(_) { got = "ERR" }
  }
  if got != "def" { panic("pipe buffered line lost got=" + got) }
  println("SEEK_PIPE_OK")
}
"""

FAIL_HEADER = r"""@forbid(unsafe)
module failcase_main
use std.fs (buf_writer_create_exclusive)
use std.io (FileWriter, println)
use std.rt (to_int)
fn create_or_panic(path: String, mode: U32, cap: USize) io -> FileWriter {
  match buf_writer_create_exclusive(path, mode, cap) {
    .ok(w) { w }
    .err(e) { panic("create " + String.from_int(e.code)) }
  }
}
fn consume_value(w: FileWriter) io -> Unit {
  var x = w
  x.write("inside") else { panic("consume write") }
  println("consumed_val")
}
fn fail_main() io {
"""

# (name, body, expect_substring_or_None)
FAIL_CASES = [
    ("use_after_move", """
  var bw = create_or_panic("x.txt", 384u32, 64usize)
  var b = bw
  bw.write("y") else { panic("w") }
  b.close() else { panic("c") }
""", "moved"),
    ("double_consume", """
  var bw = create_or_panic("x.txt", 384u32, 64usize)
  consume_value(bw)
  consume_value(bw)
""", "moved"),
    ("new_ctor", """
  var bw = FileWriter.new(1)
  bw.write("y") else { panic("w") }
""", None),
    ("with_capacity_ctor", """
  var bw = FileWriter.with_capacity(1, 64usize)
  bw.write("y") else { panic("w") }
""", None),
    ("as_raw_fd", """
  var bw = create_or_panic("x.txt", 384u32, 64usize)
  let fd = bw.as_raw_fd()
  bw.close() else { panic("c") }
  println(String.from_int(to_int(fd)))
""", None),
    ("struct_literal", """
  var bw = FileWriter(fd: 1, owns_fd: true, buf: "x".as_bytes(), len: 0usize, sent: 0usize, cap: 1usize)
  bw.write("y") else { panic("w") }
""", None),
    ("take_fd_external", """
  var bw = FileWriter.take_fd(1, 64usize)
  bw.write("y") else { panic("w") }
""", None),
]

LOW_FIXTURE = r"""@forbid(unsafe)
module lowfd_main
use std.env (current_dir)
use std.fs (buf_writer_create_exclusive, mkdir_all, read_dir)
use std.io (FileWriter)
use std.path (join)
use std.rt (to_int)
fn create_or_panic(path: String) io -> FileWriter {
  match buf_writer_create_exclusive(path, 384u32, 64usize) {
    .ok(w) { w }
    .err(e) { panic("create " + String.from_int(e.code)) }
  }
}
fn count_open_fds() io -> USize {
  match read_dir("/proc/self/fd") { .ok(files) { files.len() } .err(e) { panic(e.message) } }
}
fn drop_noflush(path: String, text: String) io -> Int {
  var dw = create_or_panic(path)
  dw.write(text) else { panic("drop write") }
  to_int(dw.buffered())
}
fn main() io {
  let base = current_dir() else { panic("cwd") }
  let w = join(base, "w")
  mkdir_all(w) else { panic("mkdir") }
  let c0 = count_open_fds()
  var bw = create_or_panic(join(w, "a.txt"))
  let c1 = count_open_fds()
  bw.write("lowfd") else { panic("low write") }
  bw.sync_all() else { panic("low sync") }
  bw.close() else { panic("low close") }
  let c2 = count_open_fds()
  let _ = drop_noflush(join(w, "drop.txt"), "lost")
  let c3 = count_open_fds()
  var rw = create_or_panic(join(w, "result.txt"))
  rw.write("c0=" + String.from_int(to_int(c0)) + " c1=" + String.from_int(to_int(c1)) + " c2=" + String.from_int(to_int(c2)) + " c3=" + String.from_int(to_int(c3))) else { panic("result write") }
  rw.close() else { panic("result close") }
}
"""


def _close_fd(n):
    def preexec():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        try:
            os.close(n)
        except OSError:
            pass
    return preexec


def _dup_stdout_close1():
    def preexec():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.dup2(1, 9)
        os.close(1)
    return preexec


def _dup_stderr_close2():
    def preexec():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.dup2(2, 9)
        os.close(2)
    return preexec


def _close012():
    def preexec():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.dup2(1, 9)
        for n in (0, 1, 2):
            try:
                os.close(n)
            except OSError:
                pass
    return preexec


def build_case(compiler, tmp, name, source):
    src, exe = tmp / f"{name}.swt", tmp / name
    src.write_text(source)
    return subprocess.run([str(compiler), "build", str(src), "--release", "--strip",
                           "--no-cache", "--forbid-unsafe", "--deny-unused-must-use",
                           "--human", "-o", str(exe)],
                          capture_output=True, text=True, timeout=300), exe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    default = os.environ.get("SWEAT_BIN")
    if not default:
        stage2 = ROOT / "build" / "sweat-stage2"
        default = str(stage2 if stage2.exists() else ROOT / "build" / "sweat")
    parser.add_argument("--compiler", type=Path, default=Path(default))
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-bufwriter-exclusive-") as td:
        tmp = Path(td)
        src, exe = tmp / "case.swt", tmp / "case"
        src.write_text(FIXTURE.replace("EXPECT_DAC", str(os.geteuid() != 0).lower()))
        subprocess.run([str(compiler), "build", str(src), "--release", "--strip",
                        "--no-cache", "--forbid-unsafe", "--deny-unused-must-use",
                        "--human", "-o", str(exe)], check=True, timeout=300)
        old_umask = os.umask(0o077)
        try:
            run = subprocess.run([str(exe)], cwd=tmp, text=True,
                                 capture_output=True, timeout=60, check=True)
        finally:
            os.umask(old_umask)
        assert "ALL_PASS" in run.stdout, run.stdout + run.stderr
        assert "FAIL " not in run.stdout, run.stdout
        assert (tmp / "w" / "victim.txt").read_text() == "victim"
        assert (tmp / "w" / "link.txt").is_symlink()
        assert (tmp / "w" / "s1.txt").read_text() == "replaced"
        assert (tmp / "w" / "s1.txt").stat().st_mode & 0o777 == 0o600
        assert "BORROWED_STDOUT_LINE" in run.stdout, run.stdout
        assert "STDOUT_ALIVE_AFTER_BORROWED_CLOSE" in run.stdout, run.stdout
        assert "BORROWED_STDERR_LINE" in run.stderr, run.stderr
        assert (tmp / "w" / "all.txt").stat().st_mode & 0o777 == 0o777
        zero = tmp / "w" / "zero.txt"
        assert zero.stat().st_mode & 0o777 == 0
        zero.chmod(0o600)
        assert zero.read_text() == "zeromode"
        print(f"{run.stdout.count(chr(10))} fixture lines, ALL_PASS")

        # BufReader.seek on a real pipe surfaces ESPIPE (29) and keeps
        # buffered bytes readable.
        pipe_built, pipe_exe = build_case(compiler, tmp, "seek_pipe", SEEK_PIPE_FIXTURE)
        assert pipe_built.returncode == 0, pipe_built.stdout + pipe_built.stderr
        pipe_run = subprocess.run([str(pipe_exe)], input=b"abc\ndef\n",
                                  capture_output=True, timeout=60)
        assert pipe_run.returncode == 0, pipe_run.stdout + pipe_run.stderr
        assert b"SEEK_PIPE_OK" in pipe_run.stdout, pipe_run.stdout
        print("seek-pipe ESPIPE case OK")

        # FileWriter cannot be duplicated, used after move, or wrapped
        # around a raw descriptor by user code: each case must fail.
        for name, body, needle in FAIL_CASES:
            built, _exe = build_case(compiler, tmp, "fail_" + name,
                                     FAIL_HEADER + body + "\n}\n")
            out = built.stdout + built.stderr
            assert built.returncode != 0, f"{name} unexpectedly built:\n{out}"
            if needle:
                assert needle in out, f"{name} diagnostic lacks {needle!r}:\n{out}"

        # Low descriptors 0/1/2 closed at exec: exclusive create must
        # own the low fd it receives (explicit close and drop both
        # free it), never a borrowed stdio descriptor. Results are
        # encoded in result.txt because stdio may be closed; counts
        # are relative (arrangement-independent).
        built, low_exe = build_case(compiler, tmp, "lowfd", LOW_FIXTURE)
        assert built.returncode == 0, built.stdout + built.stderr
        variants = [("low0", _close_fd(0)), ("low1", _dup_stdout_close1()),
                    ("low2", _dup_stderr_close2()), ("low012", _close012())]
        for name, preexec in variants:
            rundir = tmp / name
            rundir.mkdir()
            r = subprocess.run([str(low_exe)], cwd=rundir, stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=60,
                               preexec_fn=preexec)
            assert r.returncode == 0, f"{name}: {r.stdout}\n{r.stderr}"
            assert (rundir / "w" / "a.txt").read_text() == "lowfd", name
            assert (rundir / "w" / "drop.txt").read_text() == "", name
            counts = dict(part.split("=") for part in
                          (rundir / "w" / "result.txt").read_text().split())
            counts = {k: int(v) for k, v in counts.items()}
            assert counts["c1"] == counts["c0"] + 1, f"{name} {counts}"
            assert counts["c2"] == counts["c0"], f"{name} {counts}"
            assert counts["c3"] == counts["c0"], f"{name} {counts}"
        print("compile-fail + low-fd cases OK")


if __name__ == "__main__":
    main()
