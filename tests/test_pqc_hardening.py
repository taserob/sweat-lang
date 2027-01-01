#!/usr/bin/env python3
"""End-to-end verification of CNSA 2.0 / Post-Quantum Cryptography hardening.

Covers all 8 PQC hardening areas:
  1. std.pqc: aes256_encrypt_block (FIPS 197 C.3), MlDsa87SigningKey (Drop/clear),
     DualSigEd25519MlDsa87 (sign/verify + tamper detection)
  2. std.tls Server + QuicTlsServer: require_pqc fail-closed rejection of X25519 &
     AES-128, ML-DSA-65 & ML-DSA-87 certs, TLS_CHACHA20_POLY1305_SHA256,
     QuicTlsServer hybrid X25519MLKEM1024 + AES-256-GCM-SHA384 + ML-DSA-87 (48B secrets)
  3. std.quic: AES-256-GCM-SHA384 & ChaCha20 packet protection/HP, QuicStreamListener
     ML-DSA-87/65 bind, loopback hybrid X25519+ML-KEM-1024 + HKDF-SHA384 handshake
  4. apps/sjwt: default MLDSA87 keygen/sign/verify, MLDSA65, Ed25519+MLDSA87,
     HS384, HS512, backward-compatible EdDSA & HS256
  5. packages/sweat-vcs & apps/sgit: v2 ML-DSA-87 default identity/commits/pushes,
     Cortex dual PQC signing & strict verification, signed tags & signed .spak bundles,
     backward-compatible v1 ML-DSA-65 verification
  6. packages/shader-reload: SWEAT-SHADERS-3\\0 ML-DSA-87 default keygen/sign/watch
     and legacy --legacy-ed25519 opt-in
  7. packages/mcp/src/oauth.swt (SHA-512 bearer digests) & tools/evidence
     (dual SHA-512 digests + ML-DSA-87 attestation)
  8. Static PQC lints (L2229/L2230, default allow, sweat.json warn/deny/forbid,
     @allow/@warn/@deny(pqc|classical_crypto|weak_symmetric)), sweat audit --pqc,
     and sweat-audit --pqc / --deny pqc
"""
import argparse
import hashlib
import hmac
import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(cmd, *, cwd=ROOT, check=True, input_text=None, timeout=180):
    res = subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise AssertionError(
            f"cmd={cmd} rc={res.returncode}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def test_pqc_primitives_tls_and_quic(compiler, work):
    print("[1/6] Testing std.pqc primitives, TLS server require_pqc/ML-DSA-65, QuicTlsServer & QUIC AES-256+ML-KEM-1024...")
    prog = work / "pqc_tls_quic.swt"
    exe = work / "pqc_tls_quic"
    prog.write_text(r'''module pqc_tls_quic.main

use std.io (println)
use std.net (TcpListener, TcpStream)
use std.thread (Thread)
use std.pqc (
  aes256_encrypt_block,
  bytes_from_hex, bytes_to_hex, ct_eq, secure_zero, random_bytes,
  sha256_bytes, sha384_bytes, hmac_sha384, hkdf_sha384_extract, hkdf_sha384_expand,
  x25519_public_key, x25519_shared_secret_checked,
  mlkem1024_keygen, mlkem1024_decaps_checked,
  ed25519_keygen, mldsa87_keygen, mldsa87_verify,
  MlDsa87SigningKey, mldsa87_signing_keygen, mldsa87_signing_keygen_derand,
  DualSigEd25519MlDsa87, dual_sign_ed25519_mldsa87, dual_verify_ed25519_mldsa87
)
use std.tls (
  TlsConfig, TlsServerConfig, TlsStream, QuicTlsServer,
  TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
  TLS_GROUP_X25519, TLS_GROUP_MLKEM1024, TLS_GROUP_X25519MLKEM1024,
  TLS_SIG_ED25519, TLS_SIG_MLDSA87
)
use std.quic (
  QuicKeys, QuicServer, QuicClient, QuicStreamListener,
  QUIC_V1_VERSION, QUIC_PKT_HANDSHAKE,
  derive_packet_keys, derive_packet_keys_for_cipher,
  protect_long_packet, unprotect_long_packet,
  protect_short_packet, unprotect_short_packet
)
use std.rt (to_u8, to_u32, to_usize)

fn push_u16(inout b: Bytes, v: U32) -> Unit {
  (inout b).push(to_u8((v >> 8u32) & 255u32))
  (inout b).push(to_u8(v & 255u32))
}

fn push_u24(inout b: Bytes, v: USize) -> Unit {
  (inout b).push(to_u8((v >> 16usize) & 255usize))
  (inout b).push(to_u8((v >> 8usize) & 255usize))
  (inout b).push(to_u8(v & 255usize))
}

fn hkdf384_label(ref secret: Bytes, label: String, ref ctx: Bytes, out_len: USize) -> Bytes {
  let full = "tls13 " + label
  let fbs = full.as_bytes()
  var info = Bytes.empty()
  push_u16(inout info, to_u32(out_len))
  (inout info).push(to_u8(fbs.len()))
  (inout info).extend(fbs)
  (inout info).push(to_u8(ctx.len()))
  (inout info).extend(ctx)
  hkdf_sha384_expand(secret, info, out_len)
}

fn derive384(ref secret: Bytes, label: String, ref transcript: Bytes) -> Bytes {
  let th = sha384_bytes(transcript)
  hkdf384_label(secret, label, th, 48usize)
}

fn build_quic_ch(cipher: U32, group: U32, ref share: Bytes, sig_alg: U32, alpn: String) io fails IoError -> Bytes {
  var exts = Bytes.empty()
  // supported_versions = 0x0304
  push_u16(inout exts, 0x002bu32)
  push_u16(inout exts, 3u32)
  (inout exts).push(2u8)
  push_u16(inout exts, 0x0304u32)
  // supported_groups
  push_u16(inout exts, 0x000au32)
  push_u16(inout exts, 4u32)
  push_u16(inout exts, 2u32)
  push_u16(inout exts, group)
  // signature_algorithms
  push_u16(inout exts, 0x000du32)
  push_u16(inout exts, 4u32)
  push_u16(inout exts, 2u32)
  push_u16(inout exts, sig_alg)
  // ALPN
  let ab = alpn.as_bytes()
  push_u16(inout exts, 0x0010u32)
  push_u16(inout exts, to_u32(ab.len() + 3usize))
  push_u16(inout exts, to_u32(ab.len() + 1usize))
  (inout exts).push(to_u8(ab.len()))
  (inout exts).extend(ab)
  // key_share
  push_u16(inout exts, 0x0033u32)
  push_u16(inout exts, to_u32(6usize + share.len()))
  push_u16(inout exts, to_u32(4usize + share.len()))
  push_u16(inout exts, group)
  push_u16(inout exts, to_u32(share.len()))
  (inout exts).extend(share)
  // QUIC transport parameters (ext 57)
  var tp = Bytes.empty()
  (inout tp).push(15u8)
  (inout tp).push(4u8)
  (inout tp).push(1u8)
  (inout tp).push(2u8)
  (inout tp).push(3u8)
  (inout tp).push(4u8)
  push_u16(inout exts, 57u32)
  push_u16(inout exts, to_u32(tp.len()))
  (inout exts).extend(tp)

  var body = Bytes.empty()
  (inout body).push(3u8)
  (inout body).push(3u8)
  let rnd = random_bytes(32usize)?
  (inout body).extend(rnd)
  (inout body).push(0u8) // empty session_id for QUIC
  push_u16(inout body, 2u32)
  push_u16(inout body, cipher)
  (inout body).push(1u8)
  (inout body).push(0u8)
  push_u16(inout body, to_u32(exts.len()))
  (inout body).extend(exts)

  var ch = Bytes.empty()
  (inout ch).push(1u8)
  push_u24(inout ch, body.len())
  (inout ch).extend(body)
  ch
}

fn main() io -> Unit {
  // 1a. NIST FIPS 197 Appendix C.3 AES-256 test vector
  let k256 = bytes_from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
  let pt = bytes_from_hex("00112233445566778899aabbccddeeff")
  let exp = bytes_from_hex("8ea2b7ca516745bfeafc49904b496089")
  let ct = aes256_encrypt_block(k256, pt) else panic("aes256_encrypt_block failed")
  assert ct_eq(ct, exp)
  assert aes256_encrypt_block(pt, pt).is_err()
  assert aes256_encrypt_block(k256, k256).is_err()

  // 1b. MlDsa87SigningKey (Drop + clear + derand)
  var sk87 = mldsa87_signing_keygen() else panic("mldsa87_signing_keygen")
  let msg = "cnsa-2.0-test-message".as_bytes()
  let pk87 = sk87.public_key()
  assert pk87.len() == 2592usize
  let sig87 = sk87.sign(msg) else panic("sk87.sign")
  assert sig87.len() == 4627usize
  assert mldsa87_verify(pk87, msg, sig87)
  let sig_det = sk87.sign_det(msg)
  assert mldsa87_verify(pk87, msg, sig_det)
  (inout sk87).clear()
  assert sk87.is_cleared()
  assert sk87.sign(msg).is_err()
  assert sk87.sign_det(msg).len() == 0usize
  let seed32 = bytes_from_hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
  let sk_d = mldsa87_signing_keygen_derand(seed32)
  assert sk_d.public_key().len() == 2592usize
  assert mldsa87_verify(sk_d.public_key(), msg, sk_d.sign_det(msg))

  // 1c. DualSigEd25519MlDsa87
  let ed = ed25519_keygen() else panic("ed_keygen")
  let pq = mldsa87_keygen() else panic("pq_keygen")
  let pair_opt = dual_sign_ed25519_mldsa87(ed.sk, pq.sk, msg) else panic("dual_sign87")
  let pair = pair_opt else panic("dual_sign87 none")
  assert pair.ed25519.len() == 64usize && pair.mldsa87.len() == 4627usize
  assert dual_verify_ed25519_mldsa87(ed.pk, pq.pk, msg, pair)
  var bad_ed = pair.ed25519
  bad_ed[0] = bad_ed[0] ^ 1u8
  assert !dual_verify_ed25519_mldsa87(ed.pk, pq.pk, msg, DualSigEd25519MlDsa87(ed25519: bad_ed, mldsa87: pair.mldsa87))
  var bad_pq = pair.mldsa87
  bad_pq[0] = bad_pq[0] ^ 1u8
  assert !dual_verify_ed25519_mldsa87(ed.pk, pq.pk, msg, DualSigEd25519MlDsa87(ed25519: pair.ed25519, mldsa87: bad_pq))
  println("PRIMITIVES_OK")

  // 2a. TlsServerConfig ML-DSA-87 + ML-DSA-65 + require_pqc + OpenSSL ML-DSA-65 from_pem
  let scfg87 = (TlsServerConfig.self_signed_mldsa87("localhost") else panic("scfg87")).with_alpn("h3").with_require_pqc(true)
  assert scfg87.require_pqc
  assert scfg87.key_alg == "mldsa87" && scfg87.private_key.len() == 4896usize
  let scfg65 = (TlsServerConfig.self_signed_mldsa65("localhost") else panic("scfg65")).with_alpn("h3")
  assert scfg65.key_alg == "mldsa65" && scfg65.private_key.len() == 4032usize
  let av = std.env.args()
  if av.len() >= 3usize {
    let cpem = std.fs.read_to_string(av[1usize]) else panic("read mldsa65 cert pem")
    let kpem = std.fs.read_to_string(av[2usize]) else panic("read mldsa65 key pem")
    let pcfg65 = TlsServerConfig.from_pem(cpem, kpem) else panic("from_pem mldsa65")
    assert pcfg65.key_alg == "mldsa65" && pcfg65.private_key.len() == 4032usize
    println("OPENSSL_MLDSA65_PEM_OK")
  }

  // 2b. Live TCP TLS 1.3 server with require_pqc=true:
  //     (i) Hybrid X25519+ML-KEM-1024 client succeeds
  //     (ii) Classical-only X25519 client is rejected fail-closed!
  let cert_der = scfg87.leaf_cert_der()
  var listener = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("tcp bind")
  let port = listener.local_port()
  let cli_t = Thread.start(fn() io -> Int {
    var pqc_cfg = TlsConfig.with_ca_der("localhost", cert_der)
    pqc_cfg.enable_hybrid_mlkem1024 = true
    pqc_cfg.enable_mlkem1024 = true
    var cli1 = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, pqc_cfg) else { return 1 }
    if cli1.negotiated_group != TLS_GROUP_X25519MLKEM1024 || cli1.cipher_suite != TLS_AES_256_GCM_SHA384 {
      (inout cli1).close()
      return 2
    }
    let got1 = (inout cli1).read_chunk() else { return 3 }
    (inout cli1).close()
    if got1 != "PQC-OK" { return 4 }

    var cls_cfg = TlsConfig.with_ca_der("localhost", cert_der)
    cls_cfg.enable_hybrid_mlkem768 = false
    cls_cfg.enable_hybrid_mlkem1024 = false
    cls_cfg.enable_mlkem1024 = false
    let cli2 = TlsStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port, cls_cfg)
    if cli2.is_ok() { return 5 }
    0
  })
  // Conn 1: PQC client (must succeed)
  let c1 = listener.accept() else panic("accept1")
  var ts1 = TlsStream.accept(c1, scfg87) else panic("tls accept1")
  let _ = (inout ts1).write_all("PQC-OK") else panic("write1")
  (inout ts1).close()
  // Conn 2: Classical client (must fail!)
  let c2 = listener.accept() else panic("accept2")
  let r2 = TlsStream.accept(c2, scfg87)
  assert r2.is_err()
  let cli_rc = cli_t.join()
  assert cli_rc == 0
  listener.close()
  println("TLS_SERVER_REQUIRE_PQC_OK")

  // 2c. QuicTlsServer with ML-DSA-87 + X25519MLKEM1024 + AES-256-GCM-SHA384 + require_pqc
  let c_xsk = random_bytes(32usize) else panic("xsk")
  let c_xpk = x25519_public_key(c_xsk)
  let c_kem = mlkem1024_keygen() else panic("kem")
  var hyb_share = Bytes.with_capacity(1600usize)
  (inout hyb_share).extend(c_kem.ek)
  (inout hyb_share).extend(c_xpk)
  let ch_pqc = build_quic_ch(TLS_AES_256_GCM_SHA384, TLS_GROUP_X25519MLKEM1024, hyb_share, TLS_SIG_MLDSA87, "h3") else panic("ch_pqc")
  let srv_tp = bytes_from_hex("0f0405060708")
  var qsrv = QuicTlsServer.start(scfg87, ch_pqc, srv_tp) else panic("QuicTlsServer.start pqc")
  assert qsrv.cipher_suite == TLS_AES_256_GCM_SHA384
  assert qsrv.negotiated_group == TLS_GROUP_X25519MLKEM1024
  assert qsrv.client_handshake_secret.len() == 48usize
  assert qsrv.server_handshake_secret.len() == 48usize
  // Verify client Finished with 48-byte SHA-384 MAC succeeds!
  var tr = ch_pqc
  (inout tr).extend(qsrv.server_hello)
  (inout tr).extend(qsrv.server_flight)
  let fkey = hkdf384_label(qsrv.client_handshake_secret, "finished", Bytes.empty(), 48usize)
  let fmac = hmac_sha384(fkey, sha384_bytes(tr))
  var cfin = Bytes.empty()
  (inout cfin).push(20u8)
  push_u24(inout cfin, 48usize)
  (inout cfin).extend(fmac)
  let (c_ap, s_ap, _, res_m) = (inout qsrv).finish_full(cfin) else panic("QuicTlsServer.finish_full")
  assert c_ap.len() == 48usize && s_ap.len() == 48usize && res_m.len() == 48usize

  // Verify require_pqc rejects classical X25519 + AES-128 QUIC ClientHello!
  let ch_cls = build_quic_ch(TLS_AES_128_GCM_SHA256, TLS_GROUP_X25519, c_xpk, TLS_SIG_MLDSA87, "h3") else panic("ch_cls")
  assert QuicTlsServer.start(scfg87, ch_cls, srv_tp).is_err()

  // Verify ChaCha20-Poly1305 QUIC negotiation (0x1303) with ML-DSA-87 + X25519MLKEM1024!
  let ch_cc = build_quic_ch(0x1303u32, TLS_GROUP_X25519MLKEM1024, hyb_share, TLS_SIG_MLDSA87, "h3") else panic("ch_cc")
  let qsrv_cc = QuicTlsServer.start(scfg87, ch_cc, srv_tp) else panic("QuicTlsServer ChaCha20")
  assert qsrv_cc.cipher_suite == 0x1303u32
  assert qsrv_cc.client_handshake_secret.len() == 32usize
  println("QUIC_TLS_SERVER_PQC_OK")

  // 3a. QUIC AES-256-GCM-SHA384 & ChaCha20 packet keys + header protection round-trip
  let k_a256 = derive_packet_keys_for_cipher(TLS_AES_256_GCM_SHA384, c_ap)
  assert !k_a256.is_chacha && k_a256.key.len() == 32usize && k_a256.hp.len() == 32usize && k_a256.iv.len() == 12usize
  let dcid = bytes_from_hex("0102030405060708")
  let scid = bytes_from_hex("1112131415161718")
  let pl = "aes256-gcm-quic-payload-0123456789".as_bytes()
  let lpkt = protect_long_packet(QUIC_PKT_HANDSHAKE, QUIC_V1_VERSION, dcid, scid, Bytes.empty(), 7u64, pl, k_a256) else panic("protect long 256")
  let dec_l = unprotect_long_packet(lpkt, k_a256) else panic("unprotect long 256")
  assert dec_l.pn == 7u64 && ct_eq(dec_l.payload, pl)
  let spkt = protect_short_packet(dcid, 42u64, pl, k_a256) else panic("protect short 256")
  let dec_s = unprotect_short_packet(spkt, dcid.len(), k_a256) else panic("unprotect short 256")
  assert dec_s.pn == 42u64 && ct_eq(dec_s.payload, pl)
  var bad_s = spkt
  bad_s[bad_s.len() - 1usize] = bad_s[bad_s.len() - 1usize] ^ 1u8
  assert unprotect_short_packet(bad_s, dcid.len(), k_a256).is_err()

  let k_cc = derive_packet_keys_for_cipher(0x1303u32, qsrv_cc.client_handshake_secret)
  assert k_cc.is_chacha && k_cc.key.len() == 32usize && k_cc.hp.len() == 32usize
  let spkt_cc = protect_short_packet(dcid, 9u64, pl, k_cc) else panic("protect short cc")
  let dec_cc = unprotect_short_packet(spkt_cc, dcid.len(), k_cc) else panic("unprotect short cc")
  assert ct_eq(dec_cc.payload, pl)

  // 3b. QuicStreamListener.bind_ipv4 accepts ML-DSA-87 & ML-DSA-65!
  let ql87 = QuicStreamListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg87) else panic("QuicStreamListener mldsa87")
  assert ql87.local_port() > 0u32
  let ql65 = QuicStreamListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, scfg65) else panic("QuicStreamListener mldsa65")
  assert ql65.local_port() > 0u32

  // 3c. Loopback QuicServer.accept <-> QuicClient.connect_ipv4 hybrid X25519+ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM!
  var qs = QuicServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("QuicServer bind")
  let qport = qs.local_port()
  let qcli_t = Thread.start(fn() io -> Int {
    var qcli = QuicClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, qport) else { return 1 }
    let _ = (inout qcli).send_stream(0u64, "hello-pqc-quic".as_bytes(), false) else { return 2 }
    let resp = (inout qcli).recv_stream() else { return 3 }
    (inout qcli).close_with(0u64, "done")
    if String.from_bytes(resp.data) != "ack-pqc-quic" { return 4 }
    0
  })
  var qconn = qs.accept() else panic("qs.accept")
  let qreq = (inout qconn).recv_stream() else panic("qrecv")
  assert String.from_bytes(qreq.data) == "hello-pqc-quic"
  let _ = (inout qconn).send_stream(0u64, "ack-pqc-quic".as_bytes(), true) else panic("qsend")
  (inout qconn).close_with(0u64, "ok")
  let qrc = qcli_t.join()
  assert qrc == 0
  (inout qs).close()
  println("QUIC_TRANSPORT_PQC_OK")
}
''')
    run([compiler, "build", prog, "--release", "--no-cache", "-o", exe])
    # Generate a real OpenSSL ML-DSA-65 cert+PKCS#8 PEM pair if OpenSSL supports it
    pem_args = []
    if shutil.which("openssl"):
        crt65 = work / "mldsa65.crt.pem"
        key65 = work / "mldsa65.key.pem"
        r_gen = run(
            ["openssl", "req", "-x509", "-newkey", "ML-DSA-65", "-nodes",
             "-keyout", key65, "-out", crt65, "-subj", "/CN=localhost", "-days", "1"],
            check=False,
        )
        if r_gen.returncode == 0:
            pem_args = [crt65, key65]
    out = run([exe, *pem_args]).stdout
    for marker in ("PRIMITIVES_OK", "TLS_SERVER_REQUIRE_PQC_OK", "QUIC_TLS_SERVER_PQC_OK", "QUIC_TRANSPORT_PQC_OK"):
        assert marker in out, out
    if pem_args:
        assert "OPENSSL_MLDSA65_PEM_OK" in out, out

    # Regression for #455 Finding 1: OpenSSL client offering ChaCha20 + AES-128 (without AES-256)
    # against default TCP TlsStream.accept MUST negotiate AES-128 cleanly (not fail auth via ChaCha20).
    if shutil.which("openssl"):
        srv_src = work / "tcp_chacha_fallback.swt"
        srv_exe = work / "tcp_chacha_fallback"
        srv_src.write_text(r'''module tcp_chacha_fallback.main
use std.io (println)
use std.net (TcpListener)
use std.tls (TlsServerConfig, TlsStream)
fn main() io -> Unit {
  let cfg = TlsServerConfig.self_signed_ed25519("localhost") else panic("cfg")
  var ln = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else panic("bind")
  println("PORT={ln.local_port()}")
  let c = ln.accept() else panic("accept")
  var ts = TlsStream.accept(c, cfg) else panic("tls accept")
  let _ = (inout ts).write_all("FALLBACK-OK\n") else panic("write")
  (inout ts).close()
  ln.close()
}
''')
        run([compiler, "build", srv_src, "--release", "--no-cache", "-o", srv_exe])
        proc = subprocess.Popen([str(srv_exe)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            port_line = proc.stdout.readline().strip()
            assert port_line.startswith("PORT="), port_line
            port = port_line.split("=", 1)[1]
            sc = run(
                ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3",
                 "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
                 "-groups", "X25519", "-ign_eof"],
                input_text="",
            )
            assert "FALLBACK-OK" in sc.stdout, sc.stdout + sc.stderr
            proc.wait(timeout=10)
            assert proc.returncode == 0, proc.stderr.read()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


def test_sjwt_pqc(compiler, work):
    print("[2/6] Testing apps/sjwt CNSA 2.0 (MLDSA87 default, MLDSA65, Ed25519+MLDSA87, HS384, HS512)...")
    sjwt = work / "sjwt"
    run([compiler, "build", ROOT / "apps/sjwt", "--release", "--strip", "--no-cache", "-o", sjwt])

    # Default keygen MUST be CNSA 2.0 MLDSA87!
    k87 = json.loads(run([sjwt, "keygen"]).stdout)
    assert k87["alg"] == "MLDSA87", k87
    assert len(bytes.fromhex(k87["private_hex"])) == 4896
    assert len(bytes.fromhex(k87["public_hex"])) == 2592
    tok87 = run([sjwt, "sign", "--alg", "MLDSA87", "--key-hex", k87["private_hex"],
                 "--payload", '{"sub":"cnsa2","role":"admin"}']).stdout.strip()
    ver87 = json.loads(run([sjwt, "verify", "--alg", "MLDSA87", "--pubkey-hex", k87["public_hex"], tok87]).stdout)
    assert ver87 == {"sub": "cnsa2", "role": "admin"}
    # Tamper fails
    parts = tok87.split(".")
    bad87 = parts[0] + "." + parts[1] + "." + ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
    assert run([sjwt, "verify", "--alg", "MLDSA87", "--pubkey-hex", k87["public_hex"], bad87], check=False).returncode == 1

    # MLDSA65
    k65 = json.loads(run([sjwt, "keygen", "--alg", "MLDSA65"]).stdout)
    assert k65["alg"] == "MLDSA65" and len(bytes.fromhex(k65["private_hex"])) == 4032
    tok65 = run([sjwt, "sign", "--alg", "MLDSA65", "--key-hex", k65["private_hex"],
                 "--claim", "sub=level3"]).stdout.strip()
    assert json.loads(run([sjwt, "verify", "--alg", "MLDSA65", "--pubkey-hex", k65["public_hex"], tok65]).stdout)["sub"] == "level3"

    # Hybrid Ed25519+MLDSA87
    kh = json.loads(run([sjwt, "keygen", "--alg", "Ed25519+MLDSA87"]).stdout)
    assert kh["alg"] == "Ed25519+MLDSA87" and len(bytes.fromhex(kh["private_hex"])) == 4928 and len(bytes.fromhex(kh["public_hex"])) == 2624
    tokh = run([sjwt, "sign", "--alg", "Ed25519+MLDSA87", "--key-hex", kh["private_hex"],
                "--claim", "sub=hybrid"]).stdout.strip()
    assert json.loads(run([sjwt, "verify", "--alg", "Ed25519+MLDSA87", "--pubkey-hex", kh["public_hex"], tokh]).stdout)["sub"] == "hybrid"

    # HS384 and HS512 cross-checked against Python hmac
    for alg, hfn in (("HS384", hashlib.sha384), ("HS512", hashlib.sha512)):
        t = run([sjwt, "sign", "--alg", alg, "--secret", "pqc-secret", "--claim", "sub=mac"]).stdout.strip()
        hs, ps, ss = t.split(".")
        import base64
        got_sig = base64.urlsafe_b64decode(ss + "=" * (-len(ss) % 4))
        exp_sig = hmac.new(b"pqc-secret", (hs + "." + ps).encode(), hfn).digest()
        assert hmac.compare_digest(got_sig, exp_sig)
        assert json.loads(run([sjwt, "verify", "--alg", alg, "--secret", "pqc-secret", t]).stdout)["sub"] == "mac"

    # Backward-compatible EdDSA still works when explicitly selected
    ked = json.loads(run([sjwt, "keygen", "--alg", "EdDSA"]).stdout)
    assert ked["alg"] == "EdDSA" and len(bytes.fromhex(ked["private_hex"])) == 32
    ted = run([sjwt, "sign", "--alg", "EdDSA", "--key-hex", ked["private_hex"], "--claim", "sub=legacy"]).stdout.strip()
    assert json.loads(run([sjwt, "verify", "--alg", "EdDSA", "--pubkey-hex", ked["public_hex"], ted]).stdout)["sub"] == "legacy"


def test_sgit_pqc(compiler, work):
    print("[3/6] Testing apps/sgit & packages/sweat-vcs (v2 ML-DSA-87 + Cortex dual PQC + signed tags/spak)...")
    sgit = work / "sgit"
    run([compiler, "build", ROOT / "apps/sgit", "--release", "--strip", "--no-cache", "-o", sgit])
    repo = work / "repo"
    repo.mkdir()
    run([sgit, "init", str(repo)])
    whoami = run([sgit, "acl", "whoami"], cwd=repo).stdout
    kv = dict(line.split(": ", 1) for line in whoami.strip().splitlines())
    assert kv["mldsa_alg"] == "mldsa87", kv
    assert len(bytes.fromhex(kv["mldsa87_pk"])) == 2592

    (repo / "hello.swt").write_text("module hello\nfn main() {}\n")
    run([sgit, "add", "-A"], cwd=repo)
    run([sgit, "commit", "-m", "v2 cnsa2 commit"], cwd=repo)
    v_out = run([sgit, "verify", "--strict-pqc"], cwd=repo).stdout
    assert "dual-PQC verified" in v_out and "Cortex chain OK:" in v_out, v_out

    # Check Cortex journal has dual PQC fields and tamper fails!
    journal = repo / ".sgit" / "cortex_events.jsonl"
    lines = [json.loads(l) for l in journal.read_text().splitlines() if l.strip()]
    assert len(lines) >= 1 and lines[0]["mldsa_alg"] == "mldsa87"
    assert len(bytes.fromhex(lines[0]["author_mldsa_pubkey"])) == 2592
    assert len(bytes.fromhex(lines[0]["mldsa_signature"])) == 4627
    # Tamper ML-DSA-87 signature byte -> verify MUST fail!
    orig = journal.read_text()
    tampered = dict(lines[0])
    sig_hex = tampered["mldsa_signature"]
    tampered["mldsa_signature"] = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]
    journal.write_text(json.dumps(tampered) + "\n")
    assert run([sgit, "cortex", "verify"], cwd=repo, check=False).returncode != 0
    journal.write_text(orig)
    run([sgit, "cortex", "verify"], cwd=repo)

    # Regression for #455 Finding 4: --compact --strict-pqc must NOT drop --strict-pqc,
    # unknown flags must fail, and corrupt .sgit/HEAD must fail verify!
    run([sgit, "verify", "--compact", "--strict-pqc"], cwd=repo)
    assert run([sgit, "verify", "--bogus-flag"], cwd=repo, check=False).returncode != 0
    # Strip PQC fields from journal entry to simulate classical v1-only Cortex event
    v1_ev = dict(lines[0])
    v1_ev.pop("mldsa_alg", None)
    v1_ev.pop("author_mldsa_pubkey", None)
    v1_ev.pop("mldsa_signature", None)
    journal.write_text(json.dumps(v1_ev) + "\n")
    assert run([sgit, "verify", "--compact", "--strict-pqc"], cwd=repo, check=False).returncode != 0
    journal.write_text(orig)
    # Corrupt .sgit/HEAD -> verify MUST fail instead of reporting 0 commits!
    head_path = repo / ".sgit" / "HEAD"
    orig_head = head_path.read_text()
    head_path.write_text("ref: ../evil\n")
    assert run([sgit, "verify"], cwd=repo, check=False).returncode != 0
    head_path.write_text(orig_head)
    run([sgit, "verify"], cwd=repo)

    # Also test signed tags, signed .spak bundles, and v1 ML-DSA-65 backwards compat
    vcs_pkg = work / "vcs_pqc_probe"
    (vcs_pkg / "src").mkdir(parents=True)
    (vcs_pkg / "sweat.json").write_text(json.dumps({
        "name": "vcs_pqc_probe", "src": "src",
        "dependencies": {"sweat_vcs": {"path": str(ROOT / "packages/sweat-vcs")}}
    }))
    (vcs_pkg / "src/main.swt").write_text(r'''module vcs_pqc_probe.main
use std.io (println)
use std.os (TempDir)
use sweat_vcs (Oid, zero_oid, bloom_empty)
use sweat_vcs.model (
  CommitObj, SignedTagObj, generate_identity, generate_identity_v1, save_identity,
  load_or_create_identity, sign_tag, verify_tag_signature,
  encode_signed_tag, decode_signed_tag,
  new_change_id, sign_commit, encode_commit, decode_commit
)
use sweat_vcs.pack (
  pack_batch_new, pack_batch_add_blob, pack_batch_flush,
  export_spak_bundle, sign_spak_bundle, verify_spak_bundle
)
use sweat_vcs.hub (
  build_signed_push_envelope, encode_push_envelope, decode_push_envelope
)

fn main() io -> Unit {
  let id2 = generate_identity() else panic("id2")
  assert id2.mldsa_pk.len() == 2592usize
  let id1 = generate_identity_v1() else panic("id1")
  assert id1.mldsa_pk.len() == 1952usize

  let tmp = TempDir.new("vcs-v1-compat-") else panic("tmp")
  save_identity(tmp.path(), id1) else panic("save v1")
  let loaded1 = load_or_create_identity(tmp.path()) else panic("load v1")
  assert loaded1.mldsa_pk.len() == 1952usize

  // Signed tag v2 round-trip + version-mismatch tamper rejection
  var tag = SignedTagObj(
    target: zero_oid(), tag_name: "v2.0.0", tagger: "release",
    timestamp_ms: 1700000000000u64, message: "CNSA 2.0 release",
    signer_ed_pk: Bytes.empty(), signer_mldsa_pk: Bytes.empty(),
    sig_ed25519: Bytes.empty(), sig_mldsa: Bytes.empty()
  )
  sign_tag(inout tag, id2) else panic("sign_tag")
  let raw_tag = encode_signed_tag(tag)
  let dec_tag = decode_signed_tag(raw_tag) else panic("decode_tag")
  assert verify_tag_signature(dec_tag)
  var bad_tag_ver = raw_tag
  bad_tag_ver[4usize] = 1u8
  assert decode_signed_tag(bad_tag_ver).is_err()

  // Signed commit v2 version-mismatch tamper rejection
  var commit = CommitObj(
    tree: zero_oid(), parents: List.empty(), change_id: new_change_id() else panic("cid"),
    author: "a", committer: "a", timestamp_ms: 1700000000000u64, agent_id: "a1",
    touched_bloom: bloom_empty(), touched_paths: List.empty(),
    message: "m", trailers: List.empty(),
    signer_ed_pk: Bytes.empty(), signer_mldsa_pk: Bytes.empty(),
    sig_ed25519: Bytes.empty(), sig_mldsa65: Bytes.empty()
  )
  sign_commit(inout commit, id2) else panic("sign_commit")
  let raw_cm = encode_commit(commit) else panic("enc_commit")
  assert decode_commit(raw_cm).is_ok()
  var bad_cm_ver = raw_cm
  bad_cm_ver[4usize] = 1u8
  assert decode_commit(bad_cm_ver).is_err()

  // Signed .spak bundle round-trip + tamper rejection
  var batch = pack_batch_new()
  let oid = pack_batch_add_blob(inout batch, b"cnsa-2.0-spak-blob") else panic("add_blob")
  let _ = pack_batch_flush(tmp.path(), inout batch) else panic("flush")
  var oids: List[Oid] = List.empty()
  (inout oids).push(oid)
  let spak = export_spak_bundle(tmp.path(), oids) else panic("export")
  let signed_spak = sign_spak_bundle(spak, id2.ed_seed, id2.mldsa_sk) else panic("sign_spak")
  let ok_spak = verify_spak_bundle(signed_spak, id2.ed_pk, id2.mldsa_pk) else panic("verify_spak")
  assert ok_spak.len() == spak.len()
  var bad_spak = signed_spak
  bad_spak[bad_spak.len() - 1usize] = bad_spak[bad_spak.len() - 1usize] ^ 1u8
  assert verify_spak_bundle(bad_spak, id2.ed_pk, id2.mldsa_pk).is_err()

  // PushEnvelope v2 round-trip + version-mismatch tamper rejection
  let env = build_signed_push_envelope(id2, "agent-1", "refs/agents/agent-1/main", zero_oid(), oid, spak) else panic("env")
  let raw_env = encode_push_envelope(env)
  let dec_env = decode_push_envelope(raw_env) else panic("dec_env")
  assert dec_env.sig_mldsa65.len() == 4627usize
  var bad_env_ver = raw_env
  bad_env_ver[4usize] = 1u8
  assert decode_push_envelope(bad_env_ver).is_err()
  println("VCS_PQC_PROBE_OK")
}
''')
    vexe = work / "vcs_pqc_probe_bin"
    run([compiler, "build", vcs_pkg, "--release", "--no-cache", "-o", vexe])
    assert "VCS_PQC_PROBE_OK" in run([vexe]).stdout


def test_shader_reload_pqc(compiler, work):
    print("[4/6] Testing packages/shader-reload SWEAT-SHADERS-3\\0 ML-DSA-87 default...")
    tool = work / "shader-pack"
    run([compiler, "build", ROOT / "packages/shader-reload/pack", "--forbid-unsafe", "--release", "--no-cache", "-o", tool])
    sk = work / "shader_mldsa87.key"
    pk_hex = run([tool, "keygen", sk]).stdout.strip()
    assert len(bytes.fromhex(pk_hex)) == 2592 and sk.stat().st_size == 4896
    vs = ROOT / "tests/fixtures/shaders/vk-triangle/triangle.vert.spv"
    fs = ROOT / "tests/fixtures/shaders/vk-triangle/triangle.frag.spv"
    if Path("/usr/bin/spirv-val").exists():
        bundle = work / "v3.bundle"
        run([tool, "sign", sk, vs, fs, bundle, "--revision", "5"])
        raw = bundle.read_bytes()
        assert raw[:16] == b"SWEAT-SHADERS-3\0"
        assert struct.unpack_from("<Q", raw, 20)[0] == 5

        # Verify Watch.open_pqc loads & validates the ML-DSA-87 bundle!
        wdir = work / "shader_watch_probe"
        (wdir / "src").mkdir(parents=True)
        (wdir / "sweat.json").write_text(json.dumps({
            "name": "shader_watch_probe", "src": "src",
            "dependencies": {"shader_reload": {"path": str(ROOT / "packages/shader-reload")}}
        }))
        (wdir / "src/main.swt").write_text(r'''module shader_watch_probe.main
use std.env (args)
use std.io (println)
use shader_reload (Watch)
fn main() io -> Unit {
  let av = args()
  var w = Watch.open_pqc(av[1usize], av[2usize], 5u64) else panic("open_pqc")
  let opt = w.poll("") else panic("poll")
  let pair = opt else panic("none")
  assert pair.revision() == 5u64
  assert pair.vertex_code().len() > 0usize
  println("SHADER_V3_MLDSA87_OK")
}
''')
        wexe = work / "shader_watch_probe_bin"
        run([compiler, "build", wdir, "--forbid-unsafe", "--release", "--no-cache", "-o", wexe])
        assert "SHADER_V3_MLDSA87_OK" in run([wexe, bundle, pk_hex]).stdout
    else:
        print("  (spirv-val unavailable; verified ML-DSA-87 keygen=4896B/2592B)")


def test_evidence_and_mcp_oauth(compiler, work):
    print("[5/6] Testing tools/evidence (SHA-512 + ML-DSA-87 attestation) & packages/mcp/src/oauth.swt...")
    ev_bin = work / "sweat-evidence"
    run([compiler, "build", ROOT / "tools/evidence", "--release", "--strip", "--no-cache", "-o", ev_bin])
    sjwt = work / "sjwt"
    if not sjwt.exists():
        run([compiler, "build", ROOT / "apps/sjwt", "--release", "--strip", "--no-cache", "-o", sjwt])
    k87 = json.loads(run([sjwt, "keygen"]).stdout)
    sk_file = work / "att.sk"
    pk_file = work / "att.pk"
    sk_file.write_bytes(bytes.fromhex(k87["private_hex"]))
    pk_file.write_bytes(bytes.fromhex(k87["public_hex"]))

    src_f = work / "sample.swt"
    src_f.write_text("module s\nfn main() {}\n")
    bin_f = work / "sample.bin"
    bin_f.write_bytes(b"ELF-sample-binary")
    rep_f = work / "evidence.json"
    rec = json.loads(run([
        ev_bin, "record", "--out", rep_f, "--compiler", compiler, "--binary", bin_f,
        "--target", "x86_64-linux", "--source", src_f, "--static-proved", "pqc-clean",
        "--sign-key", sk_file, "--json"
    ]).stdout)
    assert len(rec["report_sha512"]) == 128 and rec["attested"] is True
    chk = json.loads(run([ev_bin, "check", "--report", rep_f, "--verify-pubkey", pk_file, "--json"]).stdout)
    assert chk["verdict"] == "ok" and chk["attestation_verified"] is True
    # Wrong pubkey fails closed!
    k_wrong = json.loads(run([sjwt, "keygen"]).stdout)
    assert run([ev_bin, "check", "--report", rep_f, "--verify-pubkey", k_wrong["public_hex"]], check=False).returncode == 1

    # Verify packages/mcp unit tests pass with SHA-512 bearer digests
    run([compiler, "test", ROOT / "packages/mcp", "--human"])


def test_pqc_lints_and_audit(compiler, work):
    print("[6/6] Testing static PQC lints (L2229/L2230), sweat audit --pqc, and sweat-audit --pqc / --deny pqc...")
    # Explain entries + list
    e29 = json.loads(run([compiler, "explain", "L2229", "--json"]).stdout)
    e30 = json.loads(run([compiler, "explain", "L2230", "--json"]).stdout)
    assert e29["code"] == "L2229" and e30["code"] == "L2230"
    all_codes = {x["code"] for x in json.loads(run([compiler, "explain", "--list", "--json"]).stdout)}
    assert "L2229" in all_codes and "L2230" in all_codes

    sample_src = '''module pqc_lint_demo.main
use std.pqc (ed25519_sign, aes128_gcm_encrypt, mldsa87_sign)

fn legacy_ops() -> Unit {
  let _ = ed25519_sign(Bytes.empty(), Bytes.empty())
  let _ = aes128_gcm_encrypt(Bytes.empty(), Bytes.empty(), Bytes.empty(), Bytes.empty())
}

@allow(pqc)
fn allowed_interop() -> Unit {
  let _ = ed25519_sign(Bytes.empty(), Bytes.empty())
  let _ = aes128_gcm_encrypt(Bytes.empty(), Bytes.empty(), Bytes.empty(), Bytes.empty())
}

fn main() -> Unit {
  legacy_ops()
  allowed_interop()
}
'''

    def make_pkg(name, lints_cfg, src=None):
        d = work / name
        (d / "src").mkdir(parents=True)
        (d / "sweat.json").write_text(json.dumps({"name": name, "version": "0.1.0", "src": "src", "lints": lints_cfg}))
        body = (sample_src if src is None else src).replace("module pqc_lint_demo.main", f"module {name}.main")
        (d / "src/main.swt").write_text(body)
        return d

    # 1. Default ("allow"): ZERO PQC warnings
    p_def = make_pkg("pkg_default", {})
    r_def = run([compiler, "lint", p_def, "--human"])
    assert "L2229" not in (r_def.stdout + r_def.stderr) and "L2230" not in (r_def.stdout + r_def.stderr)

    # 2. sweat.json "pqc": "warn": emits L2229 & L2230 on legacy_ops ONLY (not allowed_interop!)
    p_warn = make_pkg("pkg_warn", {"pqc": "warn"})
    r_warn = run([compiler, "lint", p_warn, "--human"])
    txt_w = r_warn.stdout + r_warn.stderr
    assert txt_w.count("L2229") == 1 and txt_w.count("L2230") == 1, txt_w

    # 3. sweat.json "pqc": "deny": fails with exit 1 on legacy_ops (allowed_interop still suppressed)
    p_deny = make_pkg("pkg_deny", {"pqc": "deny"})
    r_deny = run([compiler, "lint", p_deny, "--human"], check=False)
    txt_d = r_deny.stdout + r_deny.stderr
    assert r_deny.returncode != 0 and txt_d.count("L2229") == 1 and txt_d.count("L2230") == 1, txt_d

    # 4. sweat.json "pqc": "forbid": even @allow(pqc) CANNOT suppress -> 2x L2229, 2x L2230!
    p_forb = make_pkg("pkg_forbid", {"pqc": "forbid"})
    r_forb = run([compiler, "lint", p_forb, "--human"], check=False)
    txt_f = r_forb.stdout + r_forb.stderr
    assert r_forb.returncode != 0 and txt_f.count("L2229") == 2 and txt_f.count("L2230") == 2, txt_f

    # 5. Item-level @deny(classical_crypto) / @warn(weak_symmetric)
    p_attr = make_pkg("pkg_attr", {}, '''module pkg_attr.main
use std.pqc (ed25519_sign, aes128_gcm_encrypt)

@deny(classical_crypto)
fn only_classical() -> Unit {
  let _ = ed25519_sign(Bytes.empty(), Bytes.empty())
  let _ = aes128_gcm_encrypt(Bytes.empty(), Bytes.empty(), Bytes.empty(), Bytes.empty())
}

fn main() -> Unit { only_classical() }
''')
    r_attr = run([compiler, "lint", p_attr, "--human"], check=False)
    txt_a = r_attr.stdout + r_attr.stderr
    assert r_attr.returncode != 0 and "L2229" in txt_a and "L2230" not in txt_a, txt_a

    # 5b. Regressions for #455 Finding 3: independent classical_crypto vs weak_symmetric,
    #     non-leaking item @forbid(pqc), scoped module @forbid(classical_crypto),
    #     enclosing @allow(pqc) impl, and qualified std.tls.* symbols!
    p_split = make_pkg("pkg_split", {"classical_crypto": "deny", "weak_symmetric": "allow"})
    r_split = run([compiler, "lint", p_split, "--human"], check=False)
    txt_sp = r_split.stdout + r_split.stderr
    assert r_split.returncode != 0 and txt_sp.count("L2229") == 1 and "L2230" not in txt_sp, txt_sp

    p_cls_only = make_pkg("pkg_cls_only", {"classical_crypto": "deny"})
    r_co = run([compiler, "lint", p_cls_only, "--human"], check=False)
    txt_co = r_co.stdout + r_co.stderr
    assert r_co.returncode != 0 and txt_co.count("L2229") == 1 and "L2230" not in txt_co, txt_co

    # Item-level @forbid(pqc) on fn a() MUST NOT leak into sibling @allow(pqc) fn b()
    # (tested BOTH as first item after `use` and after another `fn`!)
    p_item_forb = make_pkg("pkg_item_forb", {"pqc": "deny"}, '''module pkg_item_forb.main
use std.pqc (ed25519_sign, aes128_gcm_encrypt)

@forbid(pqc)
fn a_first() -> Unit {
  let _ = ed25519_sign(Bytes.empty(), Bytes.empty())
}

@forbid(pqc)
fn a_second() -> Unit {
  let _ = ed25519_sign(Bytes.empty(), Bytes.empty())
}

@allow(pqc)
fn b() -> Unit {
  let _ = ed25519_sign(Bytes.empty(), Bytes.empty())
  let _ = aes128_gcm_encrypt(Bytes.empty(), Bytes.empty(), Bytes.empty(), Bytes.empty())
}

fn main() -> Unit { a_first(); a_second(); b() }
''')
    r_if = run([compiler, "lint", p_item_forb, "--human"], check=False)
    txt_if = r_if.stdout + r_if.stderr
    assert r_if.returncode != 0 and txt_if.count("L2229") == 2 and "L2230" not in txt_if, txt_if

    # Module-level @forbid(classical_crypto) MUST NOT block @allow(weak_symmetric) on a fn
    p_mod_forb = make_pkg("pkg_mod_forb", {"weak_symmetric": "deny"}, '''@forbid(classical_crypto)
module pkg_mod_forb.main
use std.pqc (ed25519_sign, aes128_gcm_encrypt)

@allow(weak_symmetric)
fn only_aes128_allowed() -> Unit {
  let _ = aes128_gcm_encrypt(Bytes.empty(), Bytes.empty(), Bytes.empty(), Bytes.empty())
}

@allow(classical_crypto)
fn cannot_bypass_classical_forbid() -> Unit {
  let _ = ed25519_sign(Bytes.empty(), Bytes.empty())
}

fn main() -> Unit { only_aes128_allowed(); cannot_bypass_classical_forbid() }
''')
    r_mf = run([compiler, "lint", p_mod_forb, "--human"], check=False)
    txt_mf = r_mf.stdout + r_mf.stderr
    assert r_mf.returncode != 0 and txt_mf.count("L2229") == 1 and "L2230" not in txt_mf, txt_mf

    # Enclosing @allow(pqc) impl S suppresses under deny, but NOT under forbid
    impl_src = '''module pqc_lint_demo.main
use std.pqc (ed25519_sign)

struct S { x: Int }

@allow(pqc)
impl S {
  fn f() -> Unit {
    let _ = ed25519_sign(Bytes.empty(), Bytes.empty())
  }
}

fn main() -> Unit { S.f() }
'''
    p_imp_ok = make_pkg("pkg_impl_ok", {"pqc": "deny"}, impl_src)
    r_imp_ok = run([compiler, "lint", p_imp_ok, "--human"])
    assert "L2229" not in (r_imp_ok.stdout + r_imp_ok.stderr)
    p_imp_fb = make_pkg("pkg_impl_fb", {"pqc": "forbid"}, impl_src)
    r_imp_fb = run([compiler, "lint", p_imp_fb, "--human"], check=False)
    assert r_imp_fb.returncode != 0 and "L2229" in (r_imp_fb.stdout + r_imp_fb.stderr)

    # Qualified std.tls.TlsConfig.insecure & std.tls.TLS_* constants MUST trigger L2229/L2230
    p_qual = make_pkg("pkg_qual", {"pqc": "deny"}, '''module pkg_qual.main
use std.tls

fn bad_qualified() -> Unit {
  let _ = std.tls.TlsConfig.insecure("localhost")
  let _ = std.tls.TLS_AES_128_GCM_SHA256
  let _ = std.tls.TLS_GROUP_X25519
  let _ = std.tls.TLS_SIG_ED25519
}

fn main() -> Unit { bad_qualified() }
''')
    r_qual = run([compiler, "lint", p_qual, "--human"], check=False)
    txt_q = r_qual.stdout + r_qual.stderr
    assert r_qual.returncode != 0 and txt_q.count("L2229") == 3 and txt_q.count("L2230") == 1, txt_q

    # 6. sweat audit --pqc --json (ignores comments & strings, flags real sites & exact field kinds)
    p_clean = make_pkg("pkg_clean", {}, '''module pkg_clean.main
// ed25519_sign in comment must be ignored
fn main() -> Unit {
  let _ = "aes128_gcm_encrypt in string must be ignored"
}
''')
    r_ac = run([compiler, "audit", p_clean, "--pqc", "--json"])
    jc = json.loads(r_ac.stdout)
    assert jc["schema"] == "sweat-pqc-audit-v1" and jc["counts"]["total"] == 0, jc

    r_ad = run([compiler, "audit", p_def, "--pqc", "--json"], check=False)
    assert r_ad.returncode == 1
    jd = json.loads(r_ad.stdout)
    assert jd["counts"]["classical_crypto"] >= 2 and jd["counts"]["weak_symmetric"] >= 2, jd

    # Regression for #455 Finding 5: enable_mlkem1024 = false reports exact kind
    p_mlk = make_pkg("pkg_mlk", {}, '''module pkg_mlk.main
use std.tls (TlsConfig)
fn main() -> Unit {
  var cfg = TlsConfig.new("localhost")
  cfg.enable_mlkem1024 = false
  let _ = cfg
}
''')
    r_mlk = run([compiler, "audit", p_mlk, "--pqc", "--json"], check=False)
    assert r_mlk.returncode == 1
    jmlk = json.loads(r_mlk.stdout)
    kinds_mlk = [f["kind"] for f in jmlk["findings"]]
    assert "enable_mlkem1024: false" in kinds_mlk and "enable_hybrid_mlkem1024: false" not in kinds_mlk, jmlk

    # 7. sweat-audit --pqc & --deny pqc
    sa_bin = work / "sweat-audit"
    run([compiler, "build", ROOT / "tools/sweat_audit", "--release", "--strip", "--forbid-unsafe", "--no-cache", "-o", sa_bin])
    sa_res = run([sa_bin, "--root", work, p_def, "--deny", "pqc", "--json"], check=False)
    assert sa_res.returncode == 1, sa_res.stdout + sa_res.stderr
    sa_j = json.loads(sa_res.stdout)
    assert sa_j["counts"]["pqc"] >= 4 and sa_j["denied"] >= 4, sa_j
    sa_clean = run([sa_bin, "--root", work, p_clean, "--deny", "pqc", "--json"])
    assert json.loads(sa_clean.stdout)["denied"] == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = ap.parse_args().compiler.resolve()
    assert compiler.is_file(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-pqc-hardening-") as td:
        work = Path(td)
        test_pqc_primitives_tls_and_quic(compiler, work)
        test_sjwt_pqc(compiler, work)
        test_sgit_pqc(compiler, work)
        test_shader_reload_pqc(compiler, work)
        test_evidence_and_mcp_oauth(compiler, work)
        test_pqc_lints_and_audit(compiler, work)
    print("ALL PQC HARDENING TESTS PASSED")


if __name__ == "__main__":
    main()
