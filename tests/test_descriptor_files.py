"""Descriptor-pinned std.fs.File / std.os.read_fd APIs (GAP-04/15/16/19 slice).

Builds a small safe client (--forbid-unsafe --deny-unused-must-use) with the
integrated compiler (SWEAT_BIN or build/sweat-stage2) and runs it against
temp files only. Covers OpenFlags safe defaults, RESOLVE_BENEATH
multi-component opens, create_new, bounded readlink_at, stat_at_nofollow
FileStamp sharing, in-place sysfs writes, read_fd COW detach, the pinned
GAP-19 open helpers, and leaked-fd churn.
"""
import argparse
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPILER = Path(os.environ.get("SWEAT_BIN", str(ROOT / "build" / "sweat-stage2"))).resolve()

SWEAT_SRC = r'''
module descriptor_files.main

use std.env (args)
use std.fs (Directory, File, DeviceFile, OpenFlags, metadata, open_rw, open_create_excl_nofollow, open_append_nofollow, mkdir_all, mkdir_all_nofollow, write_string, read_to_string, exists, exists_nofollow, is_dir, read_dir, symlink_metadata, LOCK_SH, LOCK_EX, LOCK_UN, LOCK_NB)
use std.io (println)
use std.os (read_fd, symlink, TempFile)
use std.rt (heap_alloc_count)

fn check(cond: Bool, msg: String) -> Unit {
  if !cond { panic(msg) }
}

fn to_bytes(s: String) -> Bytes {
  var out: Bytes = Bytes.empty()
  for i in 0usize..s.len() { (inout out).push(s.byte_at(i)) }
  out
}

fn zero_buf(n: USize) -> Bytes {
  var out: Bytes = Bytes.empty()
  for _i in 0usize..n { (inout out).push(0u8) }
  out
}

fn count_open_fds() io -> USize {
  match read_dir("/proc/self/fd") { .ok(files) { files.len() } .err(e) { panic(e.message) } }
}

fn timestamps() io fails IoError {
  var dir = Directory.open(".")?
  let short = "timestamp-extra".slice(0usize, 9usize)
  let ordinary = OpenFlags.read_only()
  let before = heap_alloc_count()
  for _ in 0..32 {
    let st = metadata(short)?
    assert st.mtime_ns == 1700000000123456789i64
    let a = dir.stat_at_nofollow(short)?
    assert a.mtime_sec == 1700000000u64 && a.mtime_nsec == 123456789u64
    let b = dir.metadata(short)?
    assert b.modified == a.mtime_sec && b.size == st.size
    var f = dir.open_at(short, ordinary)?
    let c = f.file_stamp()?
    assert a.same_as(c)
    f.close()
  }
  assert heap_alloc_count() == before
  if exists("before-epoch") { assert metadata("before-epoch")?.mtime_ns == -250000001i64 }
}

fn run(work: String) io fails IoError -> Unit {
  timestamps()?
  let root = work + "/root"
  mkdir_all(root + "/sub/deep")?
  write_string(root + "/hello.txt", "abcdefghij")?
  write_string(root + "/sub/deep/data.txt", "deep")?
  var dir = Directory.open(root)?

  // Safe OpenFlags defaults; cloexec=false is rejected pre-syscall.
  let dflt = OpenFlags(read: true)
  check(dflt.no_follow && dflt.resolve_beneath && dflt.cloexec, "safe flag defaults")
  var bad_cloexec = OpenFlags.read_only()
  bad_cloexec.cloexec = false
  match dir.open_at("hello.txt", bad_cloexec) {
    .ok(_) { panic("cloexec=false open succeeded") }
    .err(e) { check(e.code == 22, "cloexec=false EINVAL") }
  }

  // RESOLVE_BENEATH multi-component open; symlinks, absolute, .. rejected.
  var deep = dir.open_at("sub/deep/data.txt", OpenFlags.read_only())?
  var buf = zero_buf(4usize)
  check(deep.read_exact(inout buf, 0usize, 4usize)? == 4usize, "read_exact returns len")
  check(buf[0usize] == 100u8 && buf[3usize] == 112u8, "beneath read bytes")
  deep.close()
  symlink("sub", root + "/sub-link")?
  match dir.open_at("sub-link/deep/data.txt", OpenFlags.read_only()) {
    .ok(_) { panic("beneath followed symlink component") }
    .err(_) { }
  }
  match dir.open_at("/" + root + "/hello.txt", OpenFlags.read_only()) {
    .ok(_) { panic("absolute open_at succeeded") }
    .err(e) { check(e.code == 22, "absolute open_at EINVAL") }
  }
  match dir.open_at("sub/../hello.txt", OpenFlags.read_only()) {
    .ok(_) { panic("dotdot open_at succeeded") }
    .err(e) { check(e.code == 22, "dotdot open_at EINVAL") }
  }
  var plain = OpenFlags.read_only()
  plain.no_follow = false
  plain.resolve_beneath = false
  var pf = dir.open_at("sub-link/deep/data.txt", plain)?
  pf.close()
  // File.open has the same confinement as open_at, based at cwd.
  let rel = "root/sub/deep/data.txt"
  let redirect = "root/sub-link/deep/data.txt"
  var cf = File.open(rel, dflt)?
  assert cf.file_stamp()?.size == 4u64
  cf.close()
  cf.close()
  assert cf.as_raw_fd() == -1i32 && cf.file_stamp().is_err()
  assert File.open(redirect, dflt).is_err()
  assert File.open("root/sub/../hello.txt", dflt).is_err()
  assert File.open(work + "/" + rel, dflt).is_err()
  assert File.open(rel + "\0suffix", plain).is_err()
  assert File.open(rel, OpenFlags(read: true, mode: 384u32)).is_err()
  var trusted = File.open(work + "/" + redirect, plain)?
  trusted.close()
  // Simulate a device with an ordinary file, never touching /dev.
  assert open_rw(work + "/" + redirect).is_err()
  assert DeviceFile.open_rdwr(redirect).is_err()
  var rw = open_rw(work + "/" + rel)?
  let desc = rw.as_raw_fd()
  assert desc >= 0i32
  assert read_fd(desc, inout buf, 0usize, 1usize)? == 1usize
  rw.write_all("ata".as_bytes())?
  rw.close()
  assert read_to_string(rel)? == "data"

  // create_new with a partial literal (defaults fill the rest).
  var nf = dir.open_at("new.txt", OpenFlags(write: true, create_new: true, mode: 384u32))?
  nf.write_all(to_bytes("XYZ"))?
  nf.close()
  match dir.open_at("new.txt", OpenFlags(write: true, create_new: true, mode: 384u32)) {
    .ok(_) { panic("second create_new succeeded") }
    .err(e) { check(e.code == 17, "create_new EEXIST") }
  }
  let nst = dir.stat_at_nofollow("new.txt")?
  check((nst.mode & 511u32) == 384u32 && nst.size == 3u64, "create_new mode/size")

  // Symlink leaf: default no_follow rejects; stat/readlink describe the link.
  symlink("hello.txt", root + "/link.txt")?
  assert open_rw(root + "/link.txt").is_err()
  assert open_append_nofollow(root + "/link.txt", 384u32).is_err()
  assert dir.stat_at_nofollow("sub/attr").is_err()
  assert dir.readlink_at("link.txt", 0usize).is_err()
  assert dir.readlink_at("link.txt", 1048577usize).is_err()
  match dir.open_at("link.txt", OpenFlags.read_only()) {
    .ok(_) { panic("no_follow symlink open succeeded") }
    .err(e) { check(e.code == 40, "no_follow ELOOP") }
  }
  check(dir.readlink_at("link.txt", 9usize)? == "hello.txt", "readlink exact fit")
  match dir.readlink_at("link.txt", 8usize) {
    .ok(_) { panic("over-bound readlink succeeded") }
    .err(e) { check(e.code == 36, "readlink over bound ENAMETOOLONG") }
  }
  let lst = dir.stat_at_nofollow("link.txt")?
  check((lst.mode & 61440u32) == 40960u32 && lst.size == 9u64, "stat symlink nofollow")
  symlink("missing-target", root + "/dangling")?
  check(dir.stat_at_nofollow("dangling")?.size == 14u64, "stat dangling symlink")
  check(!exists(root + "/dangling"), "exists follows dangling link to missing target")
  check(exists_nofollow(root + "/dangling"), "exists_nofollow sees dangling link")
  check(exists_nofollow(root + "/link.txt"), "exists_nofollow sees symlink")
  var strictdir = dir.create_dir("strictdir", 448u32)?
  match dir.create_dir("strictdir", 448u32) {
    .ok(_) { panic("second create_dir succeeded") }
    .err(e) { check(e.code == 17, "create_dir EEXIST") }
  }
  strictdir.close()

  // read_exact EOF keeps prefix; std.os.read_fd detaches shared buffers.
  var hf = dir.open_at("hello.txt", OpenFlags.read_only())?
  var big = zero_buf(16usize)
  match hf.read_exact(inout big, 0usize, 16usize) {
    .ok(_) { panic("read_exact past EOF succeeded") }
    .err(e) { check(e.code == 5, "read_exact EOF EIO") }
  }
  check(big[0usize] == 97u8 && big[9usize] == 106u8, "read_exact prefix preserved")
  hf.close()
  var rf = dir.open_at("hello.txt", OpenFlags.read_only())?
  var shared = zero_buf(4usize)
  var alias = shared
  check(read_fd(rf.as_raw_fd(), inout alias, 0usize, 4usize)? == 4usize, "read_fd count")
  check(alias[0usize] == 97u8 && shared[0usize] == 0u8, "read_fd COW detach")
  match read_fd(rf.as_raw_fd(), inout alias, 3usize, 2usize) {
    .ok(_) { panic("read_fd overrun succeeded") }
    .err(e) { check(e.code == 22, "read_fd overrun EINVAL") }
  }
  rf.close()

  // In-place sysfs helper: multi-component, truncating, symlink-proof.
  write_string(root + "/sub/attr", "old-value")?
  var sf = dir.open_sysfs_rw_nofollow("sub/attr")?
  sf.write_all(to_bytes("z"))?
  sf.close()
  check(read_to_string(root + "/sub/attr")? == "z", "sysfs truncate rewrite")

  // GAP-19 pinned helpers: symlink parents rejected, append works.
  mkdir_all(root + "/pinned")?
  mkdir_all(work + "/real")?
  symlink(work + "/real", root + "/pinned-link")?
  match open_create_excl_nofollow(root + "/pinned-link/leak.txt", 384u32) {
    .ok(_) { panic("pinned create through symlink parent succeeded") }
    .err(_) { }
  }
  check(!exists(work + "/real/leak.txt"), "symlink parent created nothing")
  var af = open_append_nofollow(root + "/pinned/log.txt", 384u32)?
  af.write_all(to_bytes("a\n"))?
  af.close()
  var af2 = open_append_nofollow(root + "/pinned/log.txt", 384u32)?
  af2.write_all(to_bytes("b\n"))?
  af2.close()
  check(read_to_string(root + "/pinned/log.txt")? == "a\nb\n", "pinned append content")
  var cf2 = open_create_excl_nofollow(root + "/pinned/new1.txt", 384u32)?
  cf2.write_all(to_bytes("P1"))?
  cf2.close()
  match open_create_excl_nofollow(root + "/pinned/new1.txt", 384u32) {
    .ok(_) { panic("pinned create twice succeeded") }
    .err(e) { check(e.code == 17, "pinned create EEXIST") }
  }

  // GAP B1: File.pread_at short-read positional semantics.
  var pf2 = dir.open_at("hello.txt", OpenFlags.read_only())?
  var pbuf = zero_buf(16usize)
  check(pf2.pread_at(2u64, inout pbuf, 0usize, 4usize)? == 4usize, "pread_at count")
  check(pbuf[0usize] == 99u8 && pbuf[3usize] == 102u8, "pread_at bytes")
  var sbuf = zero_buf(16usize)
  check(pf2.pread_at(8u64, inout sbuf, 0usize, 16usize)? == 2usize, "pread_at short count at EOF")
  check(sbuf[0usize] == 105u8 && sbuf[1usize] == 106u8 && sbuf[2usize] == 0u8, "pread_at short prefix, suffix untouched")
  check(pf2.pread_at(10u64, inout pbuf, 0usize, 4usize)? == 0usize, "pread_at EOF zero")
  match pf2.pread_at(0u64, inout pbuf, 15usize, 2usize) {
    .ok(_) { panic("pread_at overrun accepted") }
    .err(e) { check(e.code == 22, "pread_at overrun EINVAL") }
  }
  match pf2.pread_at(18446744073709551615u64, inout pbuf, 0usize, 4usize) {
    .ok(_) { panic("pread_at overflow accepted") }
    .err(e) { check(e.code == 75, "pread_at overflow EOVERFLOW") }
  }
  var exact = zero_buf(4usize)
  let original = exact
  pf2.read_exact_at(6u64, inout exact)?
  check(exact.as_string() == "ghij" && original[0usize] == 0u8, "read_exact_at detaches and reads through EOF")
  match pf2.read_exact_at(8u64, inout exact) {
    .ok(_) { panic("read_exact_at accepted short file") }
    .err(e) { check(e.code == 5 && exact.as_string() == "ijij", "read_exact_at preserves short prefix") }
  }
  var empty_dst = Bytes.empty()
  pf2.read_exact_at(10u64, inout empty_dst)?
  match pf2.read_exact_at(18446744073709551615u64, inout empty_dst) {
    .ok(_) { panic("read_exact_at accepted invalid empty range") }
    .err(e) { check(e.code == 75, "read_exact_at checks offset even for an empty buffer") }
  }
  var seqb = zero_buf(2usize)
  check(pf2.read(inout seqb)? == 2usize && seqb[0usize] == 97u8, "pread_at keeps sequential position")
  pf2.close()
  match pf2.read_exact_at(0u64, inout empty_dst) {
    .ok(_) { panic("read_exact_at accepted a closed descriptor") }
    .err(e) { check(e.code == 9, "read_exact_at EBADF") }
  }

  // GAP B1: File.flock advisory locking across open file descriptions.
  var lf = open_append_nofollow(root + "/pinned/log.txt", 384u32)?
  lf.flock(LOCK_EX, false)?
  var lf2 = open_append_nofollow(root + "/pinned/log.txt", 384u32)?
  match lf2.flock(LOCK_EX, true) {
    .ok(_) { panic("flock conflict accepted") }
    .err(e) { check(e.code == 11, "flock conflict EWOULDBLOCK") }
  }
  match lf2.flock(LOCK_SH, true) {
    .ok(_) { panic("flock shared-vs-exclusive accepted") }
    .err(e) { check(e.code == 11, "flock shared conflict") }
  }
  match lf2.flock(99i32, false) {
    .ok(_) { panic("flock bad op accepted") }
    .err(e) { check(e.code == 22, "flock bad op EINVAL") }
  }
  lf.flock(LOCK_UN, false)?
  lf2.flock(LOCK_SH | LOCK_NB, false)?
  lf2.flock(LOCK_UN, false)?
  lf2.close()
  lf.close()
  match lf.flock(LOCK_EX, false) {
    .ok(_) { panic("flock after close accepted") }
    .err(e) { check(e.code == 9, "flock closed EBADF") }
  }

  // GAP B1: mkdir_all_nofollow dirfd-pinned walk.
  mkdir_all_nofollow(root + "/mn/a/b", 493u32)?
  check(is_dir(root + "/mn/a/b"), "mkdir_all_nofollow created chain")
  mkdir_all_nofollow(root + "/mn/a/b", 493u32)?
  check(is_dir(root + "/mn/a/b"), "mkdir_all_nofollow idempotent")
  symlink(root + "/mn", root + "/mn-link")?
  match mkdir_all_nofollow(root + "/mn-link/x", 493u32) {
    .ok(_) { panic("mkdir_all_nofollow traversed symlink") }
    .err(e) { check(e.code == 20 || e.code == 40, "mkdir_all_nofollow symlink refused") }
  }
  check(!exists(root + "/mn/x"), "mkdir_all_nofollow created nothing through symlink")
  match mkdir_all_nofollow(root + "/hello.txt/sub", 493u32) {
    .ok(_) { panic("mkdir_all_nofollow through file accepted") }
    .err(e) { check(e.code == 20, "mkdir_all_nofollow file component ENOTDIR") }
  }
  match mkdir_all_nofollow(root + "/a/../b", 493u32) {
    .ok(_) { panic("mkdir_all_nofollow dotdot accepted") }
    .err(e) { check(e.code == 22, "mkdir_all_nofollow dotdot EINVAL") }
  }
  mkdir_all_nofollow("relmn/deep", 493u32)?
  check(is_dir("relmn/deep"), "mkdir_all_nofollow relative")

  // GAP B1: TempFile.persist pinned replace publish.
  mkdir_all(work + "/tmpbase")?
  mkdir_all(work + "/vault")?
  var tf = TempFile.new_in(work + "/tmpbase", "persist")?
  tf.write_string("persisted")?
  let pdest = work + "/vault/report.txt"
  tf.persist(pdest, 420u32)?
  check(read_to_string(pdest)? == "persisted", "persist content")
  check((symlink_metadata(pdest)?.mode & 511u32) == 420u32, "persist exact mode")
  check(!exists(tf.path), "persist consumed temp path")
  write_string(pdest, "old")?
  var tf2 = TempFile.new_in(work + "/tmpbase", "persist")?
  tf2.write_string("new")?
  tf2.persist(pdest, 384u32)?
  check(read_to_string(pdest)? == "new", "persist replaces existing")
  symlink(pdest, work + "/vault/plink")?
  var tf3 = TempFile.new_in(work + "/tmpbase", "persist")?
  tf3.write_string("evil")?
  match tf3.persist(work + "/vault/plink", 384u32) {
    .ok(_) { panic("persist symlink dest accepted") }
    .err(e) { check(e.code == 40, "persist symlink dest ELOOP") }
  }
  check(read_to_string(pdest)? == "new", "persist symlink refusal left target intact")
  tf3.close()
  var tf4 = TempFile.new_in(work + "/tmpbase", "persist")?
  match tf4.persist(work + "/vault/plink", 512u32) {
    .ok(_) { panic("persist bad mode accepted") }
    .err(e) { check(e.code == 22, "persist bad mode EINVAL") }
  }
  tf4.close()
  symlink(work + "/vault", work + "/vault-link")?
  var tf5 = TempFile.new_in(work + "/tmpbase", "persist")?
  match tf5.persist(work + "/vault-link/x.txt", 384u32) {
    .ok(_) { panic("persist through symlink parent accepted") }
    .err(e) { check(e.code == 20 || e.code == 40, "persist symlink parent refused") }
  }
  check(!exists(work + "/vault/x.txt"), "persist created nothing through symlink parent")
  tf5.close()

  // No leaked descriptors after open/close churn.
  let fds_before = count_open_fds()
  for _i in 0usize..16usize {
    var d2 = Directory.open(root)?
    var xf = d2.open_at("hello.txt", OpenFlags.read_only())?
    xf.close()
    d2.close()
  }
  check(count_open_fds() == fds_before, "leaked fds after churn")
  dir.close()
  println("ALL OK")
}

fn main() io -> Unit {
  let a = args()
  if a.len() < 2usize { panic("usage: descriptor_files <workdir>") }
  match run(a[1usize]) {
    .ok(_) { }
    .err(e) { panic(e.message) }
  }
}
'''


def _run(cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=180, **kw)


class DescriptorFiles(unittest.TestCase):
    def test_descriptor_pinned_file_apis(self):
        with tempfile.TemporaryDirectory(prefix="descriptor-files-") as td:
            td = Path(td)
            pkg = td / "pkg"
            (pkg / "src").mkdir(parents=True)
            (pkg / "sweat.json").write_text(
                '{"name": "descriptor_files", "version": "0.1.0", "src": "src", '
                '"lints": {"unsafe": "forbid", "unused_must_use": "deny"}}\n'
            )
            (pkg / "src" / "main.swt").write_text(SWEAT_SRC)
            env = dict(os.environ, TMPDIR=str(td))
            flags = ["--no-cache", "--forbid-unsafe", "--deny-unused-must-use"]
            proc = _run([COMPILER, "check", pkg, "--json", *flags], env=env)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            for arch in ("x86_64", "aarch64"):
                client = td / f"client-{arch}"
                cmd = [COMPILER, "build", pkg, "--target", f"{arch}-linux", *flags,
                       "--release", "--strip", "-o", client]
                proc = _run(cmd, env=env)
                self.assertEqual(proc.returncode, 0, f"{cmd}: {proc.stdout[-2000:]} {proc.stderr[-2000:]}")
                if arch == "aarch64" and not qemu:
                    print("SKIP AArch64 execution: no QEMU")
                    continue
                work = td / arch
                work.mkdir()
                for name, ns in [("timestamp", 1700000000123456789), ("before-epoch", -250000001)]:
                    f = work / name
                    f.write_bytes(b"abcdef")
                    os.utime(f, ns=(0, ns))
                    if ns < 0 and f.stat().st_mtime_ns != ns:
                        f.unlink()  # Some scratch filesystems cannot store negative timestamps.
                cmd = ([qemu] if arch == "aarch64" else []) + [client, work]
                proc = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, f"{arch}: {proc.stdout[-2000:]} {proc.stderr[-2000:]}")
                self.assertIn("ALL OK", proc.stdout)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=COMPILER)
    opts, rest = parser.parse_known_args()
    COMPILER = opts.compiler.resolve()
    unittest.main(argv=[__file__, *rest])
