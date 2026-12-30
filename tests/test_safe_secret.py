#!/usr/bin/env python3
"""End-to-end tests for `std.safe` (SafeHtml, SafeSql + std.sqlite, SafePath, SafeUrl)
and `std.zeroize` linear secrets (SecretBytes, SecretBytes.locked, SecretString, Secret[T]).
Runs with `--forbid-unsafe` and `--check-leaks`.
"""

import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(cmd, cwd=None, timeout=30):
    return subprocess.run(
        cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout
    )


def write_text(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def test_safe_sinks(td):
    print("=== 1. std.safe (SafeHtml, SafeSql+SQLite, SafePath, SafeUrl) ===")
    root_dir = os.path.join(td, "safe_root")
    outside_dir = os.path.join(td, "outside_dir")
    os.makedirs(os.path.join(root_dir, "sub"), exist_ok=True)
    os.makedirs(outside_dir, exist_ok=True)
    write_text(os.path.join(root_dir, "hello.txt"), "safe-content")
    write_text(os.path.join(root_dir, "sub", "nested.txt"), "nested-ok")
    write_text(os.path.join(root_dir, "big.txt"), "A" * 512)
    write_text(os.path.join(outside_dir, "secret.txt"), "TOP_SECRET_OUTSIDE")
    # Create symlinks attempting escape (both file symlink and dir symlink)
    os.symlink(os.path.join(outside_dir, "secret.txt"), os.path.join(root_dir, "escape_link.txt"))
    os.symlink(outside_dir, os.path.join(root_dir, "escape_dir"))
    os.symlink(os.path.join(root_dir, "hello.txt"), os.path.join(root_dir, "internal_link.txt"))

    src = os.path.join(td, "test_safe.swt")
    bin_p = os.path.join(td, "test_safe_bin")
    write_text(
        src,
        f'''module test_safe

use std.io (println)
use std.fs (Directory)
use std.safe (SafeHtml, SafeSql, SafePath, SafeUrl)
use std.sqlite (Db)

fn test_html() -> Unit {{
  let xss = SafeHtml.escape("<script>alert('x' & \\"y\\")</script>")
  assert xss.as_str() == "&lt;script&gt;alert(&#x27;x&#x27; &amp; &quot;y&quot;)&lt;/script&gt;"
  let plain = SafeHtml.escape("hello world")
  assert plain.as_str() == "hello world"
  assert plain.len() == 11usize
  var parts: List[SafeHtml] = List.empty()
  (inout parts).push(SafeHtml.literal("<p>"))
  (inout parts).push(SafeHtml.escape("<b>hi</b>"))
  (inout parts).push(SafeHtml.literal("</p>"))
  let joined = SafeHtml.join(parts)
  assert joined.as_str() == "<p>&lt;b&gt;hi&lt;/b&gt;</p>"
  var items: List[SafeHtml] = List.empty()
  (inout items).push(SafeHtml.escape("a<b"))
  (inout items).push(SafeHtml.escape("c>d"))
  let jw = SafeHtml.join_with(items, SafeHtml.literal(","))
  assert jw.as_str() == "a&lt;b,c&gt;d"
}}

fn test_sql() io -> Unit {{
  let db = Db.open_memory() else {{ panic("open_memory failed") }}
  db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)") else {{ panic("create failed") }}
  let ins1 = SafeSql.new("INSERT INTO users (id, name, role) VALUES (?, ?, ?)")
    .bind_int(1)
    .bind_text("alice")
    .bind_text("user")
  assert ins1.param_count() == 3usize
  let _ = db.execute_safe(ins1) else {{ panic("ins1 failed") }}

  let ins2 = SafeSql.new("INSERT INTO users (id, name, role) VALUES (?, ?, ?)")
    .bind_int(2)
    .bind_text("admin")
    .bind_text("superadmin")
  let _ = db.execute_safe(ins2) else {{ panic("ins2 failed") }}

  // Attempt SQL injection via bound parameter: must match 0 rows!
  let inj = SafeSql.new("SELECT name FROM users WHERE name = ?")
    .bind_text("' OR '1'='1")
  let inj_rows = db.query_safe(inj) else {{ panic("query_safe failed") }}
  assert inj_rows.len() == 0usize

  // Legitimate parameterized query succeeds
  let good = SafeSql.new("SELECT name, role FROM users WHERE id = ? AND name = ?")
    .bind_int(1)
    .bind_text("alice")
  let row_opt = db.query_one_safe(good) else {{ panic("query_one_safe failed") }}
  assert row_opt.is_some()
  // Debug of SafeSql must not expose sensitive parameter values
  let dbg = SafeSql.new("SELECT * FROM users WHERE pw = ?").bind_text("SUPER_SECRET_PW").debug()
  assert !dbg.contains("SUPER_SECRET_PW")
}}

fn test_path() io -> Unit {{
  let root = Directory.open("{root_dir}") else {{ panic("open root failed") }}
  let sp1 = SafePath.resolve_under(root, "hello.txt") else {{ panic("resolve hello failed") }}
  assert sp1.as_str() == "hello.txt"
  let content = sp1.read_to_string_bounded(root, 64usize) else {{ panic("read hello failed") }}
  assert content == "safe-content"

  let sp2 = SafePath.resolve_under(root, "sub/nested.txt") else {{ panic("resolve nested failed") }}
  let nested = sp2.read_to_string_bounded(root, 64usize) else {{ panic("read nested failed") }}
  assert nested == "nested-ok"

  // Bounded read rejects files exceeding max_bytes
  let sp_big = SafePath.resolve_under(root, "big.txt") else {{ panic("resolve big failed") }}
  let too_big = sp_big.read_bounded(root, 64usize)
  assert too_big.is_err()

  // Reject path traversal (`..`), absolute paths, NUL bytes, backslashes, symlinks!
  assert SafePath.resolve_under(root, "../outside_dir/secret.txt").is_err()
  assert SafePath.resolve_under(root, "sub/../../outside_dir/secret.txt").is_err()
  assert SafePath.resolve_under(root, "/etc/passwd").is_err()
  assert SafePath.resolve_under(root, "hello\\x00.txt").is_err()
  assert SafePath.resolve_under(root, "sub\\\\nested.txt").is_err()
  assert SafePath.resolve_under(root, "").is_err()
  assert SafePath.resolve_under(root, "escape_link.txt").is_err()
  assert SafePath.resolve_under(root, "escape_dir/secret.txt").is_err()
  assert SafePath.resolve_under(root, "internal_link.txt").is_err()

  // resolve_new_under accepts new file in valid subdir, rejects symlink escape
  assert SafePath.resolve_new_under(root, "sub/brand_new.txt").is_ok()
  assert SafePath.resolve_new_under(root, "escape_dir/pwn.txt").is_err()
  assert SafePath.resolve_new_under(root, "escape_link.txt").is_err()
}}

fn test_url() -> Unit {{
  // Public URLs accepted
  let u1 = SafeUrl.parse_public("https://example.com/api/v1?x=1") else {{ panic("u1 failed") }}
  assert u1.scheme() == "https"
  assert u1.host() == "example.com"
  assert u1.port() == 443u32
  assert u1.path() == "/api/v1?x=1"

  let u2 = SafeUrl.parse_public("http://93.184.216.34:8080/ok") else {{ panic("u2 failed") }}
  assert u2.port() == 8080u32
  assert SafeUrl.parse_public("https://[2606:2800:220:1:248:1893:25c8:1946]/").is_ok()

  // Non-HTTP(S) schemes rejected
  assert SafeUrl.parse_public("file:///etc/passwd").is_err()
  assert SafeUrl.parse_public("gopher://127.0.0.1:70/_").is_err()
  assert SafeUrl.parse_public("ftp://example.com/a").is_err()
  assert SafeUrl.parse_public("javascript:alert(1)").is_err()

  // Embedded credentials rejected
  assert SafeUrl.parse_public("https://admin:secret@example.com/").is_err()
  assert SafeUrl.parse_public("https://user@example.com/").is_err()

  // Localhost / internal / metadata hostnames rejected
  assert SafeUrl.parse_public("http://localhost/").is_err()
  assert SafeUrl.parse_public("http://localhost./").is_err()
  assert SafeUrl.parse_public("http://api.localhost/").is_err()
  assert SafeUrl.parse_public("http://db.internal/").is_err()
  assert SafeUrl.parse_public("http://printer.local/").is_err()
  assert SafeUrl.parse_public("http://metadata.google.internal/computeMetadata/v1/").is_err()

  // Loopback, RFC1918, CGNAT, link-local, IMDS, obfuscated IPs rejected
  assert SafeUrl.parse_public("http://127.0.0.1/").is_err()
  assert SafeUrl.parse_public("http://127.255.255.1/").is_err()
  assert SafeUrl.parse_public("http://0.0.0.0/").is_err()
  assert SafeUrl.parse_public("http://10.0.0.1/").is_err()
  assert SafeUrl.parse_public("http://172.16.5.4/").is_err()
  assert SafeUrl.parse_public("http://192.168.1.1/").is_err()
  assert SafeUrl.parse_public("http://100.64.0.1/").is_err()
  assert SafeUrl.parse_public("http://169.254.169.254/latest/meta-data/").is_err()
  assert SafeUrl.parse_public("http://2130706433/").is_err()
  assert SafeUrl.parse_public("http://0x7f000001/").is_err()
  assert SafeUrl.parse_public("http://0177.0.0.1/").is_err()
  assert SafeUrl.parse_public("http://127.1/").is_err()

  // IPv6 loopback, ULA, link-local, SIIT, NAT64, 6to4, Teredo, RFC9637, reserved, IPv4-mapped SSRF rejected
  assert SafeUrl.parse_public("http://[::1]/").is_err()
  assert SafeUrl.parse_public("http://[::]/").is_err()
  assert SafeUrl.parse_public("http://[fc00::1]/").is_err()
  assert SafeUrl.parse_public("http://[fd12:3456::1]/").is_err()
  assert SafeUrl.parse_public("http://[fe80::1]/").is_err()
  assert SafeUrl.parse_public("http://[fe00::1]/").is_err()
  assert SafeUrl.parse_public("http://[::ffff:127.0.0.1]/").is_err()
  assert SafeUrl.parse_public("http://[::ffff:169.254.169.254]/").is_err()
  assert SafeUrl.parse_public("http://[::ffff:a9fe:a9fe]/").is_err()
  assert SafeUrl.parse_public("http://[::ffff:0:127.0.0.1]/").is_err()
  assert SafeUrl.parse_public("http://[64:ff9b:1::169.254.169.254]/").is_err()
  assert SafeUrl.parse_public("http://[2002:7f00:1::1]/").is_err()
  assert SafeUrl.parse_public("http://[2002:a9fe:a9fe::1]/").is_err()
  assert SafeUrl.parse_public("http://[2001::1]/").is_err()
  assert SafeUrl.parse_public("http://[3fff::1]/").is_err()

  // Internal/K8s single-label, GCP metadata.goog, and malformed hyphen hostnames rejected
  assert SafeUrl.parse_public("http://metadata.goog/computeMetadata/v1/").is_err()
  assert SafeUrl.parse_public("http://redis:6379/").is_err()
  assert SafeUrl.parse_public("http://intranet/").is_err()
  assert SafeUrl.parse_public("http://-evil.com/").is_err()
  assert SafeUrl.parse_public("http://evil-.com/").is_err()

  // SafeUrl.resolve_redirect re-validates every hop against SSRF
  let red1 = u1.resolve_redirect("/v2/items") else {{ panic("red1 failed") }}
  assert red1.as_str() == "https://example.com/v2/items"
  let red2 = u1.resolve_redirect("?page=2") else {{ panic("red2 failed") }}
  assert red2.as_str() == "https://example.com/api/v1?page=2"
  let red3 = u1.resolve_redirect("//cdn.example.com/a.js") else {{ panic("red3 failed") }}
  assert red3.as_str() == "https://cdn.example.com/a.js"
  assert u1.resolve_redirect("http://169.254.169.254/latest/meta-data/").is_err()
  assert u1.resolve_redirect("//127.0.0.1/admin").is_err()
  assert u1.resolve_redirect("file:///etc/passwd").is_err()
  assert u1.resolve_redirect("http://metadata.goog/").is_err()

  // verify_ip direct checks
  assert SafeUrl.verify_ip("93.184.216.34")
  assert SafeUrl.verify_ip("1.1.1.1")
  assert SafeUrl.verify_ip("2606:4700:4700::1111")
  assert SafeUrl.verify_ip("2001:4860:4860::8888")
  assert !SafeUrl.verify_ip("127.0.0.1")
  assert !SafeUrl.verify_ip("10.1.2.3")
  assert !SafeUrl.verify_ip("172.31.255.255")
  assert !SafeUrl.verify_ip("192.168.0.1")
  assert !SafeUrl.verify_ip("169.254.169.254")
  assert !SafeUrl.verify_ip("::1")
  assert !SafeUrl.verify_ip("fe80::1")
  assert !SafeUrl.verify_ip("fe00::1")
  assert !SafeUrl.verify_ip("fd00::1")
  assert !SafeUrl.verify_ip("::ffff:127.0.0.1")
  assert !SafeUrl.verify_ip("::ffff:0:127.0.0.1")
  assert !SafeUrl.verify_ip("64:ff9b:1::169.254.169.254")
  assert !SafeUrl.verify_ip("2002:7f00:1::1")
  assert !SafeUrl.verify_ip("2001::1")
  assert !SafeUrl.verify_ip("3fff::1")
  assert !SafeUrl.verify_ip("not-an-ip")
}}

fn main() io -> Unit {{
  test_html()
  test_sql()
  test_path()
  test_url()
  println("SAFE_OK")
}}
''',
    )
    rb = run_cmd([SWEAT, "build", src, "--forbid-unsafe", "--check-leaks", "-o", bin_p, "--human"])
    check(rb.returncode == 0, "std.safe builds cleanly under --forbid-unsafe --check-leaks", rb.stderr)
    if rb.returncode == 0:
        rr = run_cmd([bin_p])
        check(
            rr.returncode == 0 and rr.stdout.strip() == "SAFE_OK",
            "std.safe SafeHtml/SafeSql+SQLite/SafePath/SafeUrl runtime & leak checks pass",
            f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
        )


def test_secrets(td):
    print("\n=== 2. std.zeroize (SecretBytes, SecretBytes.locked, SecretString, Secret[T]) ===")
    src = os.path.join(td, "test_secret.swt")
    bin_p = os.path.join(td, "test_secret_bin")
    write_text(
        src,
        '''module test_secret

use std.io (println)
use std.zeroize (
  SecretBytes, LockedSecretBytes, SecretString, Secret,
  expose_bytes, expose_bytes_mut, expose_locked_bytes, expose_locked_bytes_mut,
  expose_string, expose_secret, expose_secret_mut
)

resource struct ApiCreds {
  pub user: String
  pub token: SecretString
}

impl ApiCreds {
  pub fn to_json(ref self) -> String {
    "{\\"user\\":" + self.user.json_quote() + ",\\"token\\":" + self.token.to_json() + "}"
  }
}

// Verify SecretBytes (pure heap variant) can be constructed and dropped in a PURE function (no `io`)!
fn pure_secret_bytes_check() -> Bool {
  var b = SecretBytes.zeroed(8usize)
  (inout b).set_byte(0usize, 0x55u8)
  let ok = b.get_byte(0usize) == 0x55u8 && b.debug() == "[REDACTED]" && !b.is_locked()
  ok
}

fn main() io -> Unit {
  assert pure_secret_bytes_check()

  // 1. SecretBytes from_bytes: redaction, expose, constant-time Eq
  var raw: Bytes = Bytes.empty()
  (inout raw).push(0xdeu8)
  (inout raw).push(0xadu8)
  (inout raw).push(0xbeu8)
  (inout raw).push(0xefu8)
  let sb1 = SecretBytes.from_bytes(raw)
  let sb2 = SecretBytes.from_bytes(raw)
  var raw_diff: Bytes = Bytes.empty()
  (inout raw_diff).push(0xdeu8)
  (inout raw_diff).push(0xadu8)
  (inout raw_diff).push(0xbeu8)
  (inout raw_diff).push(0x00u8)
  let sb3 = SecretBytes.from_bytes(raw_diff)

  assert sb1.len() == 4usize
  assert !sb1.is_locked()
  assert sb1 == sb2
  assert sb1 != sb3
  assert sb1.ct_eq(sb2)
  assert !sb1.ct_eq(sb3)
  assert sb1.debug() == "[REDACTED]"
  assert sb1.to_string() == "[REDACTED]"
  assert sb1.to_json() == "\\"[REDACTED]\\""
  let first_b = expose_bytes(sb1, fn(b: Bytes) -> U8 { b[0usize] })
  assert first_b == 0xdeu8

  // 2. SecretBytes.locked(n) using Linux mmap + MADV_DONTDUMP + mlock (+ USize::MAX overflow rejection)
  assert SecretBytes.locked(18446744073709551615usize).is_err()
  var locked = SecretBytes.locked(32usize) else { panic("SecretBytes.locked failed") }
  assert locked.len() == 32usize
  assert locked.is_locked()
  (inout locked).set_byte(0usize, 0x42u8)
  (inout locked).set_byte(31usize, 0x99u8)
  assert locked.get_byte(0usize) == 0x42u8
  assert locked.get_byte(31usize) == 0x99u8
  assert locked.debug() == "[REDACTED]"
  assert locked.to_json() == "\\"[REDACTED]\\""
  let sum = expose_locked_bytes(locked, fn(b: Bytes) -> Int {
    if b[0usize] == 0x42u8 && b[31usize] == 0x99u8 { 1 } else { 0 }
  })
  assert sum == 1
  let _ = expose_locked_bytes_mut(inout locked, fn(b: Bytes) -> (Bytes, Int) {
    var b2 = b
    b2[1usize] = 0x77u8
    (b2, 1)
  })
  assert locked.get_byte(1usize) == 0x77u8

  // Compare locked against heap SecretBytes in constant time
  var copy_b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 32usize {
    (inout copy_b).push(locked.get_byte(i))
    i += 1usize
  }
  let heap_same = SecretBytes.from_bytes(copy_b)
  assert locked.ct_eq_bytes(heap_same)

  // 3. SecretString + transient-copy expose + @derive-compatible to_json redaction
  let s1 = SecretString.from_string("sk_live_SUPER_SECRET_999")
  let s2 = SecretString.from_string("sk_live_SUPER_SECRET_999")
  let s3 = SecretString.from_string("sk_live_DIFFERENT_000")
  assert s1 == s2
  assert s1 != s3
  assert s1.debug() == "[REDACTED]"
  assert s1.to_string() == "[REDACTED]"
  assert s1.to_json() == "\\"[REDACTED]\\""
  let slen = expose_string(s1, fn(s: String) -> USize { s.len() })
  assert slen == 24usize
  // Even if expose_string returns a String, s2's own buffer stayed rc==1 (transient copy was returned)
  let leaked_copy = expose_string(s2, fn(s: String) -> String { s })
  assert leaked_copy == "sk_live_SUPER_SECRET_999"

  let creds = ApiCreds(user: "alice", token: s1)
  let js = creds.to_json()
  assert js.contains("alice")
  assert js.contains("[REDACTED]")
  assert !js.contains("sk_live_SUPER_SECRET_999")

  // 4. Generic Secret[T] (POD, String, and Bytes all zeroize on Drop + redact)
  var sec_key: Secret[[U8; 32]] = Secret.new([7u8; 32])
  assert sec_key.debug() == "[REDACTED]"
  assert sec_key.to_string() == "[REDACTED]"
  assert sec_key.to_json() == "\\"[REDACTED]\\""
  let k0 = expose_secret(sec_key, fn(k: [U8; 32]) -> U8 { k[0] })
  assert k0 == 7u8
  let _ = expose_secret_mut(inout sec_key, fn(k: [U8; 32]) -> ([U8; 32], Int) {
    var k2 = k
    k2[0] = 9u8
    (k2, 1)
  })
  assert expose_secret(sec_key, fn(k: [U8; 32]) -> U8 { k[0] }) == 9u8

  let sec_str: Secret[String] = Secret.new("dynamic-" + String.from_int(12345678))
  assert sec_str.debug() == "[REDACTED]"
  var dyn_b: Bytes = Bytes.empty()
  (inout dyn_b).push(0xaau8)
  (inout dyn_b).push(0xbbu8)
  let sec_bs: Secret[Bytes] = Secret.new(dyn_b)
  assert sec_bs.debug() == "[REDACTED]"

  println("SECRET_OK")
}
''',
    )
    rb = run_cmd([SWEAT, "build", src, "--forbid-unsafe", "--check-leaks", "-o", bin_p, "--human"])
    check(rb.returncode == 0, "SecretBytes/SecretString/Secret[T] build cleanly under --forbid-unsafe --check-leaks", rb.stderr)
    if rb.returncode == 0:
        rr = run_cmd([bin_p])
        check(
            rr.returncode == 0 and rr.stdout.strip() == "SECRET_OK",
            "SecretBytes/locked/SecretString/Secret[T] redaction, ct_eq, mlock & zero-leak drop pass",
            f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
        )

    # Verify move-only `resource` semantics prevent silent CoW cloning of SecretBytes & SecretString!
    uaf_src = os.path.join(td, "secret_move_err.swt")
    write_text(
        uaf_src,
        '''module secret_move_err
use std.zeroize (SecretString)
fn consume(s: SecretString) -> USize { s.len() }
fn main() -> Unit {
  let s = SecretString.from_string("top-secret")
  let _ = consume(s)
  let _ = s.len()
}
''',
    )
    rc_move = run_cmd([SWEAT, "check", uaf_src, "--human"])
    check(
        rc_move.returncode != 0,
        "SecretString move-only `resource` rejects use-after-move (blocks silent CoW aliasing)",
        rc_move.stdout + rc_move.stderr,
    )

    # Verify cross-target portability (macos-aarch64, windows-x64, wasm32, aarch64-linux) for std.safe & std.zeroize!
    port_src = os.path.join(td, "portable_safe_secret.swt")
    write_text(
        port_src,
        '''module portable_safe_secret
use std.safe (SafeHtml, SafeSql, SafeUrl)
use std.zeroize (SecretBytes, SecretString, Secret, expose_string)

fn check_pure() -> Bool {
  let h = SafeHtml.escape("<a>")
  let q = SafeSql.new("SELECT ?").bind_int(1)
  let ok_ip = SafeUrl.verify_ip("93.184.216.34") && !SafeUrl.verify_ip("2002:7f00:1::1")
  let sb = SecretBytes.zeroed(16usize)
  let ss = SecretString.from_string("secret")
  let sl = expose_string(ss, fn(s: String) -> USize { s.len() })
  let g: Secret[String] = Secret.new("tok-" + String.from_int(7))
  h.len() > 0usize && q.param_count() == 1usize && ok_ip && sb.len() == 16usize && sl == 6usize && g.debug() == "[REDACTED]"
}

fn main() -> Unit {
  assert check_pure()
}
''',
    )
    for tgt in ("macos-aarch64", "windows-x64", "wasm32", "aarch64-linux"):
        rc_t = run_cmd([SWEAT, "check", port_src, "--target", tgt, "--forbid-unsafe", "--human"])
        check(
            rc_t.returncode == 0,
            f"std.safe + std.zeroize check cleanly on target {tgt} (--forbid-unsafe)",
            rc_t.stderr,
        )
    wasm_out = os.path.join(td, "portable_safe_secret.wasm")
    rc_w = run_cmd([SWEAT, "build", port_src, "--target", "wasm32", "--forbid-unsafe", "-o", wasm_out, "--human"])
    check(
        rc_w.returncode == 0 and os.path.isfile(wasm_out),
        "std.safe + std.zeroize build cleanly to wasm32 (--forbid-unsafe)",
        rc_w.stderr,
    )

    # Verify raw memory wiping on Drop for Secret[String], Secret[Bytes], and SecretString even after expose_string returns a copy!
    wipe_src = os.path.join(td, "secret_wipe_proof.swt")
    wipe_bin = os.path.join(td, "secret_wipe_proof_bin")
    write_text(
        wipe_src,
        '''module secret_wipe_proof
use std.io (println)
use std.rt (str_ptr, load_u8, load_u64, addr_of, int_from_ptr, ptr_from_int, to_usize)
use std.zeroize (SecretString, Secret, expose_string)

fn make_and_drop_secret_str() -> (USize, USize) {
  let dyn_s = "SECRET_PAYLOAD_AAAA_" + String.from_int(987654321)
  let slen = dyn_s.len()
  let sec: Secret[String] = Secret.new(dyn_s)
  // Read the backing data pointer inside `sec` (field 0 = String { ptr, len }):
  // Secret.new isolated its own rc==1 copy, so even while `dyn_s` is alive,
  // `sec`'s own buffer MUST be wiped to 0 when `sec` drops!
  let addr_s = unsafe { to_usize(load_u64(addr_of(sec), 0usize)) }
  assert sec.debug() == "[REDACTED]"
  (addr_s, slen)
}

fn make_and_drop_secret_bytes() -> USize {
  var raw_b: Bytes = Bytes.empty()
  var j: USize = 0usize
  while j < 48usize {
    (inout raw_b).push(0x5au8)
    j += 1usize
  }
  let sec_b: Secret[Bytes] = Secret.new(raw_b)
  let addr_b = unsafe { to_usize(load_u64(addr_of(sec_b), 0usize)) }
  assert sec_b.debug() == "[REDACTED]"
  addr_b
}

fn expose_and_drop_secret_string() -> (String, USize, USize) {
  let ss = SecretString.from_string("TOP_SECRET_KEEP_TEST_12345678")
  let slen = ss.len()
  let addr_ss = unsafe { to_usize(load_u64(addr_of(ss), 0usize)) }
  let retained = expose_string(ss, fn(s: String) -> String { s })
  (retained, addr_ss, slen)
}

fn main() io -> Unit {
  // 1. Verify Secret[String] wipes its backing heap bytes on Drop (tail bytes [8..len) must be 0!)
  let (addr_s, slen) = make_and_drop_secret_str()
  unsafe {
    let p = ptr_from_int(addr_s)
    var i: USize = 8usize
    while i < slen {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }

  // 2. Verify Secret[Bytes] wipes its backing heap bytes on Drop (tail bytes [8..len) must be 0!)
  let addr_b = make_and_drop_secret_bytes()
  unsafe {
    let p = ptr_from_int(addr_b)
    var i: USize = 8usize
    while i < 48usize {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }

  // 3. Verify SecretString wipes its own backing buffer on Drop EVEN IF expose_string returned a copy!
  let (retained, addr_ss, ss_len) = expose_and_drop_secret_string()
  assert retained == "TOP_SECRET_KEEP_TEST_12345678"
  unsafe {
    let p = ptr_from_int(addr_ss)
    var i: USize = 8usize
    while i < ss_len {
      assert load_u8(p, i) == 0u8
      i += 1usize
    }
  }
  println("WIPE_PROOF_OK")
}
''',
    )
    rw = run_cmd([SWEAT, "build", wipe_src, "--check-leaks", "-o", wipe_bin, "--human"])
    check(rw.returncode == 0, "Secret[String] & SecretString transient-copy proof builds cleanly", rw.stderr)
    if rw.returncode == 0:
        rwr = run_cmd([wipe_bin])
        check(
            rwr.returncode == 0 and rwr.stdout.strip() == "WIPE_PROOF_OK",
            "Secret[String] drop & SecretString expose_string transient copy run cleanly with 0 leaks",
            f"rc={rwr.returncode} out={rwr.stdout!r} err={rwr.stderr!r}",
        )


def main():
    with tempfile.TemporaryDirectory(prefix="sweat_safe_secret_") as td:
        test_safe_sinks(td)
        test_secrets(td)
    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
