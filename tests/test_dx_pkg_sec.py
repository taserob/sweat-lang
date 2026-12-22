#!/usr/bin/env python3
"""Comprehensive end-to-end test suite for Sweat DX & Package Security:
  1. FIPS 204 ML-DSA-87 package keygen (chmod 0600), canonical BLAKE3-256 + SHA-512 sign,
     cryptographic verify, and full adversarial tamper rejection
  2. Zero-libc TLS 1.3 HTTPS remote packages (`sweat add <name> --url https://...`)
     against a live local TLS 1.3 HTTPS server (.tar, .swpkg, dir URL, tampered sig reject,
     wrong CA reject, path traversal reject, sweat.lock verification)
  3. Interactive REPL (`sweat repl`) with persistent bindings/declarations, effects,
     :type, :ast, :clear, :help, :quit, and error recovery
  4. Code coverage (`sweat test --coverage --coverage-lcov`) accuracy + LCOV format
     + zero bloat (exact 840 B x86-64 & 792 B AArch64 `hello --strip`, 0 PT_INTERP)
  5. LSP `textDocument/inlayHint` & `textDocument/semanticTokens/full`
  6. Live `gdb -batch` pretty-printing via `editors/gdb/sweat_printers.py` on `-g` binary
  7. `.github/workflows/ci.yml` & `editors/vscode/` manifest/config validation
"""

import argparse
import json
import os
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
from http.server import HTTPServer, SimpleHTTPRequestHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SWEAT = os.path.join(ROOT, "build", "sweat-stage2")
SWEAT = DEFAULT_SWEAT

passed = 0
failed = 0


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(args, cwd=None, env=None, stdin_text=None, stdin_bytes=None, timeout=30):
    if stdin_bytes is not None:
        return subprocess.run(args, cwd=cwd, env=env, input=stdin_bytes, capture_output=True, timeout=timeout)
    return subprocess.run(args, cwd=cwd, env=env, input=stdin_text, capture_output=True, text=True, timeout=timeout)


def make_ed25519_tls_certs(td, prefix="tls"):
    ca_key = os.path.join(td, f"{prefix}_ca.key")
    ca_pem = os.path.join(td, f"{prefix}_ca.pem")
    srv_key = os.path.join(td, f"{prefix}_srv.key")
    srv_csr = os.path.join(td, f"{prefix}_srv.csr")
    srv_pem = os.path.join(td, f"{prefix}_srv.pem")
    ext_f = os.path.join(td, f"{prefix}_ext.cnf")
    with open(ext_f, "w") as f:
        f.write("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", ca_key], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-new", "-x509", "-key", ca_key, "-out", ca_pem, "-days", "1", "-subj", f"/CN={prefix}-CA"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", srv_key], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-new", "-key", srv_key, "-out", srv_csr, "-subj", "/CN=localhost"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            srv_csr,
            "-CA",
            ca_pem,
            "-CAkey",
            ca_key,
            "-CAcreateserial",
            "-out",
            srv_pem,
            "-days",
            "1",
            "-extfile",
            ext_f,
        ],
        check=True,
        capture_output=True,
    )
    return ca_pem, srv_key, srv_pem


def start_https_server(root_dir, srv_pem, srv_key):
    class QuietHandler(SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=root_dir, **kwargs)

        def log_message(self, fmt, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), QuietHandler)
    port = httpd.server_address[1]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(srv_pem, srv_key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, port


def test_mldsa87_signing(td):
    print("\n=== 1. FIPS 204 ML-DSA-87 Package Keygen, Sign, Verify & Tamper Rejection ===")
    kdir = os.path.join(td, "keys1")
    r_kg = run_cmd([SWEAT, "keygen", "--out", kdir])
    key_f = os.path.join(kdir, "sweat.key")
    pub_f = os.path.join(kdir, "sweat.pub")
    check(r_kg.returncode == 0 and os.path.isfile(key_f) and os.path.isfile(pub_f), "sweat keygen creates sweat.key & sweat.pub", r_kg.stderr)

    kmode = stat.S_IMODE(os.stat(key_f).st_mode)
    check(kmode == 0o600, f"sweat.key permissions are strict 0600 (got {oct(kmode)})")

    key_j = json.loads(open(key_f).read())
    pub_j = json.loads(open(pub_f).read())
    check(
        key_j.get("algorithm") == "ML-DSA-87"
        and len(key_j.get("pubkey_hex", "")) == 5184
        and len(key_j.get("seckey_hex", "")) == 9792
        and len(pub_j.get("fingerprint", "")) == 64
        and key_j.get("fingerprint") == pub_j.get("fingerprint"),
        "ML-DSA-87 keypair JSON has FIPS 204 key lengths (2592B pk, 4896B sk) & BLAKE3 fingerprint",
    )

    # Create package
    pkg = os.path.join(td, "signed_lib")
    os.makedirs(os.path.join(pkg, "src"))
    with open(os.path.join(pkg, "sweat.json"), "w") as f:
        json.dump({"name": "signed_lib", "version": "1.0.0", "src": "src"}, f)
    with open(os.path.join(pkg, "src", "lib.swt"), "w") as f:
        f.write("module signed_lib\npub fn answer() -> Int {\n  42\n}\n")

    r_sign = run_cmd([SWEAT, "sign", pkg, "--key", key_f])
    sig_f = os.path.join(pkg, "sweat.sig")
    check(r_sign.returncode == 0 and os.path.isfile(sig_f), "sweat sign writes sweat.sig manifest", r_sign.stderr)

    sig_j = json.loads(open(sig_f).read())
    check(
        sig_j.get("algorithm") == "ML-DSA-87"
        and len(sig_j.get("blake3", "")) == 64
        and len(sig_j.get("sha512", "")) == 128
        and len(sig_j.get("signature_hex", "")) == 9254
        and len(sig_j.get("files", [])) == 2,
        "sweat.sig contains BLAKE3-256, SHA-512, 4627B ML-DSA-87 signature & file list",
    )

    r_ver = run_cmd([SWEAT, "verify", pkg, "--pubkey", pub_f])
    check(r_ver.returncode == 0 and "ML-DSA-87 OK" in r_ver.stdout, "sweat verify succeeds on untampered package", r_ver.stderr + r_ver.stdout)

    # Tamper 1: 1-byte modification in .swt file
    lib_swt = os.path.join(pkg, "src", "lib.swt")
    orig_swt = open(lib_swt).read()
    with open(lib_swt, "w") as f:
        f.write(orig_swt.replace("42", "43"))
    r_t1 = run_cmd([SWEAT, "verify", pkg, "--pubkey", pub_f])
    check(r_t1.returncode != 0, "sweat verify rejects 1-byte tamper in .swt source", r_t1.stdout + r_t1.stderr)
    with open(lib_swt, "w") as f:
        f.write(orig_swt)

    # Tamper 2: 1-byte modification in sweat.json
    man_f = os.path.join(pkg, "sweat.json")
    orig_man = open(man_f).read()
    with open(man_f, "w") as f:
        f.write(orig_man.replace("1.0.0", "1.0.1"))
    r_t2 = run_cmd([SWEAT, "verify", pkg, "--pubkey", pub_f])
    check(r_t2.returncode != 0, "sweat verify rejects modified sweat.json", r_t2.stdout + r_t2.stderr)
    with open(man_f, "w") as f:
        f.write(orig_man)

    # Tamper 3: injected extra .swt file
    extra_swt = os.path.join(pkg, "src", "evil.swt")
    with open(extra_swt, "w") as f:
        f.write("module signed_lib.evil\npub fn backdoor() -> Int { 666 }\n")
    r_t3 = run_cmd([SWEAT, "verify", pkg, "--pubkey", pub_f])
    check(r_t3.returncode != 0, "sweat verify rejects added extra .swt file", r_t3.stdout + r_t3.stderr)
    os.remove(extra_swt)

    # Tamper 4: removed .swt file
    os.remove(lib_swt)
    r_t4 = run_cmd([SWEAT, "verify", pkg, "--pubkey", pub_f])
    check(r_t4.returncode != 0, "sweat verify rejects removed .swt file", r_t4.stdout + r_t4.stderr)
    with open(lib_swt, "w") as f:
        f.write(orig_swt)

    # Tamper 5: 1-bit forged ML-DSA-87 signature
    orig_sig = open(sig_f).read()
    forged_j = json.loads(orig_sig)
    sh = forged_j["signature_hex"]
    flipped = ("1" if sh[0] == "0" else "0") + sh[1:]
    forged_j["signature_hex"] = flipped
    with open(sig_f, "w") as f:
        json.dump(forged_j, f)
    r_t5 = run_cmd([SWEAT, "verify", pkg, "--pubkey", pub_f])
    check(r_t5.returncode != 0, "sweat verify rejects forged ML-DSA-87 signature (1-nibble flip)", r_t5.stdout + r_t5.stderr)
    with open(sig_f, "w") as f:
        f.write(orig_sig)

    # Tamper 6: wrong public key
    kdir2 = os.path.join(td, "keys2")
    assert run_cmd([SWEAT, "keygen", "--out", kdir2]).returncode == 0
    r_t6 = run_cmd([SWEAT, "verify", pkg, "--pubkey", os.path.join(kdir2, "sweat.pub")])
    check(r_t6.returncode != 0, "sweat verify rejects wrong ML-DSA-87 public key", r_t6.stdout + r_t6.stderr)

    # Tamper 7: missing sweat.sig
    os.remove(sig_f)
    r_t7 = run_cmd([SWEAT, "verify", pkg, "--pubkey", pub_f])
    check(r_t7.returncode != 0, "sweat verify rejects missing sweat.sig", r_t7.stdout + r_t7.stderr)
    with open(sig_f, "w") as f:
        f.write(orig_sig)

    return pkg, key_f, pub_f


def test_https_remote_packages(td, signed_pkg, pub_f):
    print("\n=== 2. Zero-Libc TLS 1.3 HTTPS Remote Packages (sweat add --url) ===")
    srv_dir = os.path.join(td, "https_srv")
    os.makedirs(srv_dir)

    # Prepare valid .tar, valid .swpkg, valid directory mirror, and tampered .tar / .swpkg
    tar_path = os.path.join(srv_dir, "signed_lib.tar")
    swpkg_path = os.path.join(srv_dir, "signed_lib.swpkg")
    assert run_cmd([SWEAT, "pack", signed_pkg, "-o", tar_path]).returncode == 0
    assert run_cmd([SWEAT, "pack", signed_pkg, "-o", swpkg_path]).returncode == 0
    shutil.copytree(signed_pkg, os.path.join(srv_dir, "dir_pkg"))

    # Tampered .swpkg (source modified after signing)
    tampered_bundle = json.loads(open(swpkg_path).read())
    tampered_bundle["files"]["src/lib.swt"] = "module signed_lib\npub fn answer() -> Int {\n  999\n}\n"
    with open(os.path.join(srv_dir, "tampered.swpkg"), "w") as f:
        json.dump(tampered_bundle, f)

    # Path-traversal attack bundle
    trav_bundle = {
        "format": "sweat-bundle-v1",
        "name": "evil",
        "files": {"../../pwned.swt": "module evil\n"},
    }
    with open(os.path.join(srv_dir, "traversal.swpkg"), "w") as f:
        json.dump(trav_bundle, f)

    ca_pem, srv_key, srv_pem = make_ed25519_tls_certs(td, "pkg_srv")
    wrong_ca_pem, _, _ = make_ed25519_tls_certs(td, "wrong_ca")
    httpd, port = start_https_server(srv_dir, srv_pem, srv_key)

    try:
        # 2a. Valid .tar over TLS 1.3 with --ca + --pubkey
        app1 = os.path.join(td, "remote_app_tar")
        assert run_cmd([SWEAT, "init", app1]).returncode == 0
        r1 = run_cmd(
            [
                SWEAT,
                "add",
                "signed_lib",
                "--url",
                f"https://localhost:{port}/signed_lib.tar",
                "--pubkey",
                pub_f,
                "--ca",
                ca_pem,
                "-C",
                app1,
            ]
        )
        vendor_lib = os.path.join(app1, ".sweat", "vendor", "signed_lib", "src", "lib.swt")
        check(
            r1.returncode == 0 and os.path.isfile(vendor_lib) and os.path.isfile(os.path.join(app1, "sweat.lock")),
            "sweat add --url (.tar) fetches over zero-libc TLS 1.3, verifies ML-DSA-87, installs to .sweat/vendor",
            r1.stdout + r1.stderr,
        )

        # Build & run app1 importing vendored remote dep
        with open(os.path.join(app1, "src", "main.swt"), "w") as f:
            f.write('module remote_app_tar.main\nuse std.io (println)\nuse signed_lib (answer)\nfn main() io -> Unit {\n  println(String.from_int(answer()))\n}\n')
        rr1 = run_cmd([SWEAT, "run", app1])
        check(rr1.returncode == 0 and rr1.stdout.strip() == "42", "App builds and runs with vendored remote HTTPS dependency", rr1.stdout + rr1.stderr)

        # Verify sweat.json + sweat.lock updated & lockfile rejects post-install vendor tamper
        m1 = json.loads(open(os.path.join(app1, "sweat.json")).read())
        dep_obj = m1.get("dependencies", {}).get("signed_lib", {})
        check(
            dep_obj.get("path") == ".sweat/vendor/signed_lib" and "https://" in dep_obj.get("url", "") and len(dep_obj.get("blake3", "")) == 64,
            "sweat.json records vendor path, URL, and BLAKE3 hash",
            str(dep_obj),
        )
        with open(vendor_lib, "a") as f:
            f.write("\n// post-install tamper\n")
        r_post_tamper = run_cmd([SWEAT, "build", app1, "-o", os.path.join(td, "should_fail")])
        check(r_post_tamper.returncode != 0, "sweat.lock SHA-512 pin rejects post-install vendor tamper", r_post_tamper.stderr)

        # 2b. Valid .swpkg JSON bundle over TLS 1.3 with --ca + --pubkey
        app2 = os.path.join(td, "remote_app_swpkg")
        assert run_cmd([SWEAT, "init", app2]).returncode == 0
        r2 = run_cmd(
            [
                SWEAT,
                "add",
                "signed_lib",
                "--url",
                f"https://localhost:{port}/signed_lib.swpkg",
                "--pubkey",
                pub_f,
                "--ca",
                ca_pem,
                "-C",
                app2,
            ]
        )
        check(
            r2.returncode == 0 and os.path.isfile(os.path.join(app2, ".sweat", "vendor", "signed_lib", "src", "lib.swt")),
            "sweat add --url (.swpkg JSON bundle) works over TLS 1.3 with ML-DSA-87 verification",
            r2.stdout + r2.stderr,
        )

        # 2c. Valid directory URL over TLS 1.3 with --insecure + --pubkey
        app3 = os.path.join(td, "remote_app_dir")
        assert run_cmd([SWEAT, "init", app3]).returncode == 0
        r3 = run_cmd(
            [
                SWEAT,
                "add",
                "signed_lib",
                "--url",
                f"https://localhost:{port}/dir_pkg/",
                "--pubkey",
                pub_f,
                "--insecure",
                "-C",
                app3,
            ]
        )
        check(
            r3.returncode == 0 and os.path.isfile(os.path.join(app3, ".sweat", "vendor", "signed_lib", "src", "lib.swt")),
            "sweat add --url (directory URL) fetches sweat.sig + files over TLS 1.3 --insecure & verifies ML-DSA-87",
            r3.stdout + r3.stderr,
        )

        # 2d. Adversarial: Tampered remote package signature must be rejected without polluting vendor/sweat.json
        app4 = os.path.join(td, "remote_app_bad")
        assert run_cmd([SWEAT, "init", app4]).returncode == 0
        orig_app4_json = open(os.path.join(app4, "sweat.json")).read()
        r4 = run_cmd(
            [
                SWEAT,
                "add",
                "signed_lib",
                "--url",
                f"https://localhost:{port}/tampered.swpkg",
                "--pubkey",
                pub_f,
                "--ca",
                ca_pem,
                "--allow-unsigned",
                "-C",
                app4,
            ]
        )
        check(
            r4.returncode != 0
            and not os.path.exists(os.path.join(app4, ".sweat", "vendor", "signed_lib"))
            and open(os.path.join(app4, "sweat.json")).read() == orig_app4_json,
            "sweat add --url rejects tampered remote package without installing or mutating sweat.json",
            r4.stdout + r4.stderr,
        )

        # 2e. Adversarial: Wrong CA cert must fail TLS 1.3 handshake
        r5 = run_cmd(
            [
                SWEAT,
                "add",
                "signed_lib",
                "--url",
                f"https://localhost:{port}/signed_lib.swpkg",
                "--pubkey",
                pub_f,
                "--ca",
                wrong_ca_pem,
                "-C",
                app4,
            ]
        )
        check(r5.returncode != 0, "sweat add --url rejects server certificate not signed by --ca", r5.stdout + r5.stderr)

        # 2f. Adversarial: Path traversal in remote bundle must be rejected
        r6 = run_cmd(
            [
                SWEAT,
                "add",
                "evil",
                "--url",
                f"https://localhost:{port}/traversal.swpkg",
                "--ca",
                ca_pem,
                "--allow-unsigned",
                "-C",
                app4,
            ]
        )
        check(r6.returncode != 0 and not os.path.exists(os.path.join(td, "pwned.swt")), "sweat add --url rejects path traversal in remote bundle", r6.stderr)
    finally:
        httpd.shutdown()


def test_repl():
    print("\n=== 3. Interactive REPL (sweat repl) ===")
    script = """let a = 10
var b = 20
b += 7
fn mul_add(x: Int, y: Int) -> Int {
  x * y + 1
}
struct Vec2 {
  x: Int
  y: Int
}
enum Mode {
  fast
  safe
}
effect Ask {
  fn val() -> Int
}
fn doubled() Ask -> Int {
  perform Ask.val() * 2
}
let v = Vec2(x: a, y: b)
mul_add(v.x, v.y)
handle {
  doubled()
} with Ask {
  fn val(resume) {
    resume(21)
  }
}
:type mul_add(a, b)
:type v
:type Option.some(a)
:ast 1 + 2 * 3
this is invalid syntax @@@
let broken: Int = "not an int"
assert false
a + b
:help
:clear
a
:quit
"""
    r = run_cmd([SWEAT, "repl"], stdin_text=script)
    lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    check(r.returncode == 0, "sweat repl exits cleanly with code 0 on :quit", r.stderr)
    check("271" in lines, "sweat repl evaluates persistent let/var/mutation/struct/fn (10*27+1 = 271)", f"stdout={lines}")
    check("42" in lines, "sweat repl supports persistent algebraic effect + handle (21*2 = 42)", f"stdout={lines}")
    check("Int" in lines and "Vec2" in lines and "Option[Int]" in lines, "sweat repl :type prints inferred Int, Vec2, and Option[Int]", f"stdout={lines}")
    check("Binary(+, Int(1), Binary(*, Int(2), Int(3)))" in lines, "sweat repl :ast prints parsed AST tree", f"stdout={lines}")
    check("37" in lines, "sweat repl recovers after syntax, type, and runtime errors with prior state intact (10+27 = 37)", f"stdout={lines}\nstderr={r.stderr}")
    check("Session cleared." in lines and "E0401" in r.stderr, "sweat repl :clear resets session bindings so `a` becomes unresolved", f"stdout={lines}\nstderr={r.stderr}")
    check(":type <expr>" in r.stdout and ":ast <expr>" in r.stdout, "sweat repl :help lists REPL commands", r.stdout)


def test_coverage_and_size_gates(td):
    print("\n=== 4. Code Coverage (sweat test --coverage / LCOV) & Binary Size Gates ===")
    pkg = os.path.join(td, "cov_pkg")
    os.makedirs(os.path.join(pkg, "src"))
    with open(os.path.join(pkg, "sweat.json"), "w") as f:
        json.dump({"name": "cov_pkg", "version": "0.1.0", "src": "src"}, f)
    math_f = os.path.join(pkg, "src", "math.swt")
    with open(math_f, "w") as f:
        f.write("""module cov_pkg.math

pub fn sign_val(x: Int) -> Int {
  if x > 0 {
    return 1
  } else {
    return -1
  }
}

pub fn unused_fn(k: Int) -> Int {
  let tmp = k * 2
  tmp + 5
}
""")
    tests_f = os.path.join(pkg, "src", "tests.swt")
    with open(tests_f, "w") as f:
        f.write("""module cov_pkg.tests
use cov_pkg.math (sign_val)

test "positive and loop" {
  assert sign_val(9) == 1
  var acc = 0
  var i = 0
  while i < 4 {
    acc += i
    i += 1
  }
  assert acc == 6
}
""")
    lcov_f = os.path.join(td, "coverage.lcov")
    r_cov = run_cmd([SWEAT, "test", pkg, "--coverage", "--coverage-lcov", lcov_f])
    check(r_cov.returncode == 0 and "[PASS] positive and loop" in r_cov.stdout, "sweat test --coverage runs tests and passes", r_cov.stdout + r_cov.stderr)
    check(
        "Coverage Summary:" in r_cov.stdout and "Total:" in r_cov.stdout and "uncovered:" in r_cov.stdout and "math.swt:" in r_cov.stdout,
        "sweat test --coverage prints per-file & total coverage summary with uncovered lines",
        r_cov.stdout,
    )
    check(os.path.isfile(lcov_f), "sweat test --coverage-lcov writes LCOV file")
    lcov_txt = open(lcov_f).read()
    # Parse LCOV per-file DA entries
    records = {}
    cur_sf = None
    for line in lcov_txt.splitlines():
        if line.startswith("SF:"):
            cur_sf = os.path.basename(line[3:])
            records[cur_sf] = {}
        elif line.startswith("DA:") and cur_sf is not None:
            ln_s, hits_s = line[3:].split(",")
            records[cur_sf][int(ln_s)] = int(hits_s)
    math_da = records.get("math.swt", {})
    tests_da = records.get("tests.swt", {})
    check(
        "end_of_record" in lcov_txt
        and math_da.get(4) == 1
        and math_da.get(5) == 1
        and math_da.get(7) == 0
        and math_da.get(12) == 0
        and math_da.get(13) == 0
        and tests_da.get(9) == 4
        and tests_da.get(10) == 4,
        "LCOV DA hit counts match exact branch hits (1), loop hits (4), and uncovered branch/uncalled fn (0)",
        f"math_da={math_da}, tests_da={tests_da}\n{lcov_txt}",
    )

    filtered = run_cmd([SWEAT, "test", pkg, "--filter", "no-matching-test", "--coverage-lcov", lcov_f])
    with open(lcov_f) as report:
        counts = [int(line.split(",")[1]) for line in report if line.startswith("DA:")]
    check(filtered.returncode == 0 and counts and not any(counts),
          "empty test selection replaces prior coverage with zero hits", filtered.stderr or str(counts))

    bad_output = run_cmd([SWEAT, "test", pkg, "--coverage-lcov", pkg])
    check(bad_output.returncode != 0 and "failed to write LCOV" in bad_output.stderr,
          "test reports failure when the requested LCOV path is a directory", bad_output.stderr)
    empty_output = run_cmd([SWEAT, "test", pkg, "--coverage-lcov="])
    check(empty_output.returncode == 2 and "requires a file path" in empty_output.stderr,
          "test diagnoses an empty LCOV path", empty_output.stderr)

    # Size & zero-libc gates on examples/hello --strip
    hello_x64 = os.path.join(td, "hello_x64")
    hello_a64 = os.path.join(td, "hello_a64")
    bx = run_cmd([SWEAT, "build", os.path.join(ROOT, "examples", "hello"), "--strip", "-o", hello_x64, "--human"])
    ba = run_cmd([SWEAT, "build", os.path.join(ROOT, "examples", "hello"), "--target", "aarch64-linux", "--strip", "-o", hello_a64, "--human"])
    sz_x64 = os.path.getsize(hello_x64) if os.path.isfile(hello_x64) else -1
    sz_a64 = os.path.getsize(hello_a64) if os.path.isfile(hello_a64) else -1
    rx_elf = run_cmd(["readelf", "-l", hello_x64])
    ra_elf = run_cmd(["readelf", "-l", hello_a64])
    check(
        bx.returncode == 0 and sz_x64 == 840 and "INTERP" not in rx_elf.stdout,
        f"examples/hello --strip (x86-64) stays exact 840 B with 0 PT_INTERP (got {sz_x64} B)",
        bx.stderr,
    )
    check(
        ba.returncode == 0 and sz_a64 == 792 and "INTERP" not in ra_elf.stdout,
        f"examples/hello --strip (AArch64) stays exact 792 B with 0 PT_INTERP (got {sz_a64} B)",
        ba.stderr,
    )


def lsp_frame(obj):
    raw = json.dumps(obj).encode("utf-8")
    return f"Content-Length: {len(raw)}\r\n\r\n".encode("utf-8") + raw


def lsp_exchange(messages):
    r = run_cmd([SWEAT, "lsp"], stdin_bytes=b"".join(lsp_frame(m) for m in messages))
    out = r.stdout
    parsed = {}
    pos = 0
    while pos < len(out):
        h = out.find(b"\r\n\r\n", pos)
        if h < 0:
            break
        cl = 0
        for ln in out[pos:h].decode("ascii", errors="ignore").splitlines():
            if ln.lower().startswith("content-length:"):
                cl = int(ln.split(":", 1)[1].strip())
        body = out[h + 4 : h + 4 + cl]
        obj = json.loads(body.decode("utf-8"))
        if "id" in obj:
            parsed[obj["id"]] = obj
        pos = h + 4 + cl
    return r, parsed


def test_lsp_inlay_and_semantic_tokens():
    print("\n=== 5. LSP textDocument/inlayHint & textDocument/semanticTokens/full ===")
    src = """module lsp_dx
// Single-line comment
/* Multi-line
   block comment */
effect State {
  fn get() -> Int
}

@derive(Eq)
struct Pair {
  a: Int
  b: String
}

fn work(input: Int) State io -> Int {
  let inferred_num = input + 10
  var inferred_str = "sweat"
  let explicit_num: Int = 99
  let opt = Option.some(inferred_num)
  let bx = Box.new(inferred_num)
  let (x, y) = (inferred_num, inferred_str)
  let p = Pair(a: x, b: y)
  let _ = opt.is_some()
  let _ = bx.get()
  let saved = callback
  let _ = saved
  perform State.get() + p.a
}
fn callback(n: Int) State unsafe async io fails Bool -> Int { n }
"""
    uri = "file:///tmp/lsp_dx_test.swt"
    r, res = lsp_exchange(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"rootUri": "file:///tmp"}},
            {"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {"textDocument": {"uri": uri, "languageId": "sweat", "version": 1, "text": src}}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/inlayHint",
                "params": {"textDocument": {"uri": uri}, "range": {"start": {"line": 0, "character": 0}, "end": {"line": 40, "character": 0}}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "textDocument/inlayHint",
                "params": {"textDocument": {"uri": uri}, "range": {"start": {"line": 15, "character": 0}, "end": {"line": 16, "character": 0}}},
            },
            {"jsonrpc": "2.0", "id": 4, "method": "textDocument/semanticTokens/full", "params": {"textDocument": {"uri": uri}}},
            {"jsonrpc": "2.0", "id": 5, "method": "shutdown", "params": None},
            {"jsonrpc": "2.0", "method": "exit", "params": None},
        ]
    )
    check(r.returncode == 0, "sweat lsp exits cleanly")
    caps = res[1]["result"]["capabilities"]
    legend = caps.get("semanticTokensProvider", {}).get("legend", {}).get("tokenTypes", [])
    check(
        caps.get("inlayHintProvider") is True and caps.get("semanticTokensProvider", {}).get("full") is True,
        "LSP initialize advertises inlayHintProvider and semanticTokensProvider.full",
        str(caps),
    )

    hints = res[2]["result"]
    by_line = {}
    for h in hints:
        by_line.setdefault(h["position"]["line"], []).append(h["label"])
    check(
        ": Int" in by_line.get(15, [])
        and ": String" in by_line.get(16, [])
        and 17 not in by_line  # explicit_num: Int must NOT have redundant hint
        and ": Option[Int]" in by_line.get(18, [])
        and ": Box[Int]" in by_line.get(19, [])
        and ": Int" in by_line.get(20, [])
        and ": String" in by_line.get(20, [])
        and ": Pair" in by_line.get(21, []),
        "textDocument/inlayHint infers let/var/Option/Box/tuple/struct types and skips explicit annotations",
        f"by_line={by_line}",
    )

    check(any(h["label"] == ": fn(Int) State unsafe async io fails Bool -> Int" for h in hints),
          "inlay hint preserves callback effects and failure type", str(hints))

    sub_hints = res[3]["result"]
    check(
        len(sub_hints) == 2 and all(15 <= h["position"]["line"] <= 16 for h in sub_hints),
        "textDocument/inlayHint respects requested range filter",
        str(sub_hints),
    )

    data = res[4]["result"]["data"]
    check(len(data) > 0 and len(data) % 5 == 0 and all(v >= 0 for v in data), "semanticTokens/full returns valid non-negative 5-tuple delta array")

    lines = src.splitlines()
    decoded = []
    ln, col = 0, 0
    for k in range(0, len(data), 5):
        dl, dc, tlen, tty, tmod = data[k : k + 5]
        ln += dl
        col = col + dc if dl == 0 else dc
        decoded.append((lines[ln][col : col + tlen], legend[tty], tmod))
    tok_map = {}
    for txt, tty, _ in decoded:
        tok_map.setdefault(tty, set()).add(txt)
    req_types = ["keyword", "type", "effect", "function", "macro", "parameter", "variable", "string", "number", "comment"]
    missing = [rt for rt in req_types if rt not in tok_map]
    check(
        not missing
        and "State" in tok_map.get("effect", set())
        and "io" in tok_map.get("effect", set())
        and "@derive" in tok_map.get("macro", set())
        and "input" in tok_map.get("parameter", set())
        and "work" in tok_map.get("function", set())
        and "Pair" in tok_map.get("type", set())
        and '"sweat"' in tok_map.get("string", set())
        and "10" in tok_map.get("number", set()),
        "semanticTokens/full classifies all 10 token categories accurately (incl. effects, macros, params, multiline comments)",
        f"missing={missing}, tok_map={tok_map}",
    )


def test_gdb_pretty_printers(td):
    print("\n=== 6. Live GDB Pretty-Printers (editors/gdb/sweat_printers.py) ===")
    printers_py = os.path.join(ROOT, "editors", "gdb", "sweat_printers.py")
    check(os.path.isfile(printers_py), "editors/gdb/sweat_printers.py exists")

    src_f = os.path.join(td, "gdb_types.swt")
    bin_f = os.path.join(td, "gdb_types.bin")
    with open(src_f, "w") as f:
        f.write("""module gdb_types
use std.io (println)

fn inspect_target(
  s: String,
  xs: List[Int],
  m: Map[String, Int],
  opt_some: Option[Int],
  opt_none: Option[Int],
  b: Box[Int],
  w_live: Weak[Int],
  w_dead: Weak[Int],
  seen: Set[Int]
) io -> Unit {
  let nested = Option.some("nested-ok")
  println(s)
  let _ = seen.len()
  let _ = xs.len()
  let _ = m.len()
  let _ = opt_some.is_some()
  let _ = opt_none.is_none()
  let _ = b.get()
  let _ = w_live.strong_count()
  let _ = w_dead.strong_count()
  let _ = nested.is_some()
}

fn make_expired_weak() -> Weak[Int] {
  let tmp = Box.new(555)
  tmp.downgrade()
}

fn main() io -> Unit {
  let s = "sweat-gdb-ok"
  var xs: List[Int] = List.empty()
  (inout xs).push(11)
  (inout xs).push(22)
  (inout xs).push(33)
  var m: Map[String, Int] = Map.empty()
  (inout m).set("k1", 101)
  var seen: Set[Int] = Set.empty()
  for i in 0..10 { let _ = seen.insert(i) }
  for i in 0..8 { m.set("skip-{i}", i) }
  (inout m).set("k2", 202)
  for i in 0..8 { let _ = m.remove("skip-{i}") }
  for i in [0, 7, 8] { let _ = seen.remove(i) }
  let opt_some: Option[Int] = Option.some(77)
  let opt_none: Option[Int] = Option.none
  let b = Box.new(88)
  let w_live = b.downgrade()
  let w_dead = make_expired_weak()
  inspect_target(s, xs, m, opt_some, opt_none, b, w_live, w_dead, seen)
}
""")
    rb = run_cmd([SWEAT, "build", src_f, "-g", "-o", bin_f, "--human"])
    check(rb.returncode == 0, "Sweat -g binary compiles cleanly", rb.stderr)

    re_dw = run_cmd(["readelf", "--debug-dump=info", bin_f])
    check(
        re_dw.returncode == 0 and "warning" not in re_dw.stderr.lower() and "DW_TAG_variable" in re_dw.stdout,
        "readelf --debug-dump=info validates DWARF v4 type & variable DIEs with 0 warnings",
        re_dw.stderr,
    )

    gdb_r = run_cmd(
        [
            "gdb",
            "-batch",
            "-ex",
            f"source {printers_py}",
            "-ex",
            f"break {src_f}:16",
            "-ex",
            "run",
            "-ex",
            "print s",
            "-ex",
            "print xs",
            "-ex",
            "print m",
            "-ex",
            "print opt_some",
            "-ex",
            "print opt_none",
            "-ex",
            "print b",
            "-ex",
            "print w_live",
            "-ex",
            "print w_dead",
            "-ex",
            "print nested",
            "-ex",
            "print seen",
            bin_f,
        ]
    )
    out = gdb_r.stdout
    check(gdb_r.returncode == 0, "gdb -batch executes cleanly with sweat_printers.py", gdb_r.stderr)
    check('$1 = "sweat-gdb-ok"' in out, "GDB pretty-prints Sweat String", out)
    check("List<Int> (len=3, cap=8) = {11, 22, 33}" in out, "GDB pretty-prints Sweat List<Int>", out)
    check('Map<String, Int> (len=2) = {["k1"] = 101, ["k2"] = 202}' in out, "GDB pretty-prints Sweat Map<String, Int>", out)
    check("Set (len=7) = {1, 2, 3, 4, 5, 6, 9}" in out,
          "GDB skips removed set elements across marker bytes", out)
    check("Option.some = {value = 77}" in out and "$5 = Option.none" in out, "GDB pretty-prints Sweat Option<Int> (.some and .none)", out)
    check("Box(strong=" in out and "value = 88" in out, "GDB pretty-prints Sweat Box<Int> with refcounts & value", out)
    check("Weak(strong=" in out and "Weak(expired," in out, "GDB pretty-prints Sweat Weak<Int> (both live & expired)", out)
    check('Option.some = {value = "nested-ok"}' in out, "GDB recursively pretty-prints nested Option<String>", out)


def test_ci_and_vscode():
    print("\n=== 7. GitHub Actions CI (.github/workflows/ci.yml) & VS Code Validation ===")
    ci_path = os.path.join(ROOT, ".github", "workflows", "ci.yml")
    check(os.path.isfile(ci_path), ".github/workflows/ci.yml exists")
    ci_txt = open(ci_path).read()
    ci_doc = None
    try:
        import yaml

        ci_doc = yaml.safe_load(ci_txt)
        valid_yaml = isinstance(ci_doc, dict) and "jobs" in ci_doc and ("on" in ci_doc or True in ci_doc)
    except ImportError:
        valid_yaml = "name:" in ci_txt and "jobs:" in ci_txt and "steps:" in ci_txt
    check(valid_yaml, ".github/workflows/ci.yml parses as valid GitHub Actions YAML")
    if ci_doc is not None and shutil.which("gh") and shutil.which("jq"):
        from release_provenance import verify_release_fixture

        try:
            with tempfile.TemporaryDirectory(prefix="sweat-release-policy-") as scratch:
                verify_release_fixture(ci_doc, ROOT, scratch)
        except (AssertionError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            check(False, "Tagged CI authenticates all six release names, digests and build identities offline", str(exc))
        else:
            check(True, "Tagged CI authenticates all six release names, digests and build identities offline")
    elif os.environ.get("GITHUB_ACTIONS") == "true":
        check(False, "Release verification tooling is available on CI", "requires PyYAML, gh and jq")
    else:
        print("  [SKIP] Offline release attestation fixture requires PyYAML, gh and jq")

    check(
        "make stage0" in ci_txt
        and "make bootstrap" in ci_txt
        and "stage2" in ci_txt
        and "stage3" in ci_txt
        and "make test" in ci_txt
        and "make pqc" in ci_txt
        and "840" in ci_txt
        and "792" in ci_txt
        and "upload-artifact" in ci_txt
        and "python3 tests/elf_checks.py build/sweat-stage2" in ci_txt
        and "python3 tests/elf_checks.py dist/sweat-linux-" in ci_txt,
        "CI workflow covers Stage 0, bootstrap fixpoint, full make test, make pqc, 840B/792B & 0-PT_INTERP gates, and release upload",
    )

    pkg_json_p = os.path.join(ROOT, "editors", "vscode", "package.json")
    ext_ts_p = os.path.join(ROOT, "editors", "vscode", "src", "extension.ts")
    vsc_pkg = json.loads(open(pkg_json_p).read())
    ext_ts = open(ext_ts_p).read()
    props = vsc_pkg.get("contributes", {}).get("configuration", {}).get("properties", {})
    sem_types = vsc_pkg.get("contributes", {}).get("semanticTokenTypes", [])
    check(
        "sweat.inlayHints.enable" in props
        and "sweat.semanticTokens.enable" in props
        and any(st.get("id") == "effect" for st in sem_types),
        "editors/vscode/package.json declares inlayHints, semanticTokens & custom effect token type",
    )
    check(
        "inlayHints" in ext_ts and "semanticTokens" in ext_ts and "sweat.sig" in ext_ts,
        "editors/vscode/src/extension.ts passes inlayHints/semanticTokens options & watches sweat.sig",
    )


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_SWEAT)
    args = ap.parse_args()
    SWEAT = os.path.abspath(args.compiler)

    with tempfile.TemporaryDirectory(prefix="sweat_dx_pkg_sec_") as td:
        signed_pkg, _, pub_f = test_mldsa87_signing(td)
        test_https_remote_packages(td, signed_pkg, pub_f)
        test_repl()
        test_coverage_and_size_gates(td)
        test_lsp_inlay_and_semantic_tokens()
        test_gdb_pretty_printers(td)
        test_ci_and_vscode()

    print(f"\nTOTAL: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
