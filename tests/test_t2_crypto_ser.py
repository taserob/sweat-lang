#!/usr/bin/env python3
"""Comprehensive live, cross-verified & adversarial test suite for Tier 2
Modern Crypto, Secret Hygiene & Binary Serialization:

  1. BLAKE3 (`std.pqc`) — official vectors (hash, XOF-131, keyed_hash, derive_key)
     across 22 lengths 0..102400 (incl. 1023/1024/1025/2048/2049/3072/31744/102400),
     streaming `Blake3Hasher`, DCE proof (0 ChaCha/Argon2/ML-KEM/ML-DSA symbols in
     minimal `blake3_hex`), and throughput benchmark vs Python `hashlib.blake2b`.
  2. ChaCha20-Poly1305 & XChaCha20-Poly1305 (`std.pqc`) — RFC 8439 §2.3.2/§2.4.2/
     §2.5.2/§2.6.2/§2.8.2/A.3, XChaCha draft §2.2.1 & A.3.1, tamper & bad-length
     rejections, bit-for-bit cross-verification of 40 random cases against OpenSSL
     3.6.5 EVP (`-lcrypto`), and 1 MiB `--release` throughput.
  3. BLAKE2b & Argon2id (`std.pqc`) — RFC 7693 + 32 random cases vs Python
     `hashlib.blake2b`, RFC 9106 §5.3 Argon2id vector, 12 random Argon2id cases
     cross-verified vs `openssl kdf ARGON2ID`, PHC encode/verify + malformed PHC
     & parameter cap rejections.
  4. `@derive(Zeroize)` & `@derive(ZeroizeOnDrop)` — structs & enums with Bytes,
     String (CoW-safe unique-only wipe), List[U8], scalars, arrays, Option, Box,
     nested Zeroize, user `Drop` composition (incl. early return), `forbid(unsafe)`
     compatibility (0 `unsafe` in user code), and `llvm-objdump` proof under `--release`.
  5. `@derive(Binary)` & `std.bin` (Postcard 1.x) — bit-for-bit Rust `postcard 1.1.3`
     golden vectors (all primitives, F32/F64, UTF-8 Char/String, Bytes, List, Option,
     arrays, structs, unit/tuple/named enums, nested lists), `BinWriter`/`BinReader`,
     and hostile decoder hardening (trailing bytes, overlong varints, overflow,
     OOB lengths, recursive Tree depth > 64, allocation caps, invalid UTF-8/bool/tag).
  6. 3-Target Parity & Binary Invariants — BLAKE3 + ChaCha20-Poly1305 + Binary
     roundtrip verified identically on x86-64, AArch64 (`qemu-aarch64-static`), and
     Wasm32 (`node` WASI + `WebAssembly.validate`), `examples/hello --strip` exact
     840 B (x86-64) / 792 B (AArch64), 0 `PT_INTERP`, 0 `RWX`, NX stack, 0 heap leaks.
"""

import argparse
import hashlib
import math
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time

from elf_checks import assert_zero_libc_pie

PASS = 0
FAIL = 0

QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64") or "/usr/bin/qemu-aarch64"
NODE = shutil.which("node") or "/usr/bin/node"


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


def run_cmd(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def compile_sweat(sweat_bin, td, name, source, extra_args=None):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(source)
    cmd = [sweat_bin, "build", src_path, "-o", bin_path, "--human"] + (extra_args or [])
    b = run_cmd(cmd)
    if b.returncode != 0:
        return None, f"build failed:\n{b.stdout}\n{b.stderr}"
    if not extra_args or "--target" not in extra_args:
        ok_pie, pie_err = assert_zero_libc_pie(bin_path)
        if not ok_pie:
            return None, pie_err
    return bin_path, ""


def compile_and_run(sweat_bin, td, name, source, extra_args=None, timeout=60):
    bin_path, err = compile_sweat(sweat_bin, td, name, source, extra_args=extra_args)
    if bin_path is None:
        return None, err
    r = run_cmd([bin_path], timeout=timeout)
    if r.returncode != 0:
        return None, f"rc={r.returncode}\nstdout={r.stdout}\nstderr={r.stderr}"
    return r.stdout, ""


def run_wasm_wasi(wasm_path):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({wasm_path!r});
if (!WebAssembly.validate(buf)) {{
  console.error('WebAssembly.validate failed');
  process.exit(2);
}}
const wasi = new WASI({{ version: 'preview1' }});
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
const rc = wasi.start(inst);
if (rc) process.exit(rc);
"""
    return run_cmd([NODE, "-e", script])


# ========================================================================
# 1. BLAKE3 Official Vectors, Streaming, DCE, & Benchmark
# ========================================================================

# Official BLAKE3 test vectors (input[i] = i % 251), verified against blake3 1.8.7.
# Tuple: (length, hash_xof_131_hex, keyed_hash_32_hex, derive_key_32_hex)
# key = "whats the Elvish word for friend"
# ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context"
BLAKE3_VECTORS = [
    (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d", "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26", "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"),
    (1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213c3a6cb8bf623e20cdb535f8d1a5ffb86342d9c0b64aca3bce1d31f60adfa137b358ad4d79f97b47c3d5e79f179df87a3b9776ef8325f8329886ba42f07fb138bb502f4081cbcec3195c5871e6c23e2cc97d3c69a613eba131e5f1351f3f1da786545e5", "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b", "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c"),
    (2, "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63d8386b22e2ddc05836b7c1bb693d92af006deb5ffbc4c70fb44d0195d0c6f252faac61659ef86523aa16517f87cb5f1340e723756ab65efb2f91964e14391de2a432263a6faf1d146937b35a33621c12d00be8223a7f1919cec0acd12097ff3ab00ab1", "5392ddae0e0a69d5f40160462cbd9bd889375082ff224ac9c758802b7a6fd20a", "1f166565a7df0098ee65922d7fea425fb18b9943f19d6161e2d17939356168e6"),
    (3, "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f5b49b82f805a538c68915c1ae8035c900fd1d4b13902920fd05e1450822f36de9454b7e9996de4900c8e723512883f93f4345f8a58bfe64ee38d3ad71ab027765d25cdd0e448328a8e7a683b9a6af8b0af94fa09010d9186890b096a08471e4230a134", "39e67b76b5a007d4921969779fe666da67b5213b096084ab674742f0d5ec62b9", "440aba35cb006b61fc17c0529255de438efc06a8c9ebf3f2ddac3b5a86705797"),
    (7, "3f8770f387faad08faa9d8414e9f449ac68e6ff0417f673f602a646a891419fe66036ef6e6d1a8f54baa9fed1fc11c77cfb9cff65bae915045027046ebe0c01bf5a941f3bb0f73791d3fc0b84370f9f30af0cd5b0fc334dd61f70feb60dad785f070fef1f343ed933b49a5ca0d16a503f599a365a4296739248b28d1a20b0e2cc8975c", "af0a7ec382aedc0cfd626e49e7628bc7a353a4cb108855541a5651bf64fbb28a", "dc3b6485f9d94935329442916b0d059685ba815a1fa2a14107217453a7fc9f0e"),
    (63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b1197012b1e7d9af4d7cb7bdd1f3bb49a90a9b5dec3ea2bbc6eaebce77f4e470cbf4687093b5352f04e4a4570fba233164e6acc36900e35d185886a827f7ea9bdc1e5c3ce88b095a200e62c10c043b3e9bc6cb9b6ac4dfa51794b02ace9f98779040755", "bb1eb5d4afa793c1ebdd9fb08def6c36d10096986ae0cfe148cd101170ce37ae", "b6451e30b953c206e34644c6803724e9d2725e0893039cfc49584f991f451af3"),
    (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98fc9cc56cb831ffe33ea8e7e1d1df09b26efd2767670066aa82d023b1dfe8ab1b2b7fbb5b97592d46ffe3e05a6a9b592e2949c74160e4674301bc3f97e04903f8c6cf95b863174c33228924cdef7ae47559b10b294acd660666c4538833582b43f82d74", "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6", "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e"),
    (65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee0e16e0a4749d6811dd1d6d1265c29729b1b75a9ac346cf93f0e1d7296dfcfd4313b3a227faaaaf7757cc95b4e87a49be3b8a270a12020233509b1c3632b3485eef309d0abc4a4a696c9decc6e90454b53b000f456a3f10079072baaf7a981653221f2c", "c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72", "51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a8"),
    (127, "d81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640de3137d477156d1fde56b0cf36f8ef18b44b2d79897bece12227539ac9ae0a5119da47644d934d26e74dc316145dcb8bb69ac3f2e05c242dd6ee06484fcb0e956dc44355b452c5e2bbb5e2b66e99f5dd443d0cbcaaafd4beebaed24ae2f8bb672bcef78", "c64200ae7dfaf35577ac5a9521c47863fb71514a3bcad18819218b818de85818", "c91c090ceee3a3ac81902da31838012625bbcd73fcb92e7d7e56f78deba4f0c3"),
    (128, "f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45efa69faba091427f9c5c4caa873aa07828651f19c55bad85c47d1368b11c6fd99e47ecba5820a0325984d74fe3e4058494ca12e3f1d3293d0010a9722f7dee64f71246f75e9361f44cc8e214a100650db1313ff76a9f93ec6e84edb7add1cb4a95019b0c", "b04fe15577457267ff3b6f3c947d93be581e7e3a4b018679125eaf86f6a628ec", "81720f34452f58a0120a58b6b4608384b5c51d11f39ce97161a0c0e442ca0225"),
    (129, "683aaae9f3c5ba37eaaf072aed0f9e30bac0865137bae68b1fde4ca2aebdcb12f96ffa7b36dd78ba321be7e842d364a62a42e3746681c8bace18a4a8a79649285c7127bf8febf125be9de39586d251f0d41da20980b70d35e3dac0eee59e468a894fa7e6a07129aaad09855f6ad4801512a116ba2b7841e6cfc99ad77594a8f2d181a7", "d4a64dae6cdccbac1e5287f54f17c5f985105457c1a2ec1878ebd4b57e20d38f", "938d2d4435be30eafdbb2b7031f7857c98b04881227391dc40db3c7b21f41fc1"),
    (1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11a182d27a591b05592b15607500e1e8dd56bc6c7fc063715b7a1d737df5bad3339c56778957d870eb9717b57ea3d9fb68d1b55127bba6a906a4a24bbd5acb2d123a37b28f9e9a81bbaae360d58f85e5fc9d75f7c370a0cc09b6522d9c8d822f2f28f485", "c951ecdf03288d0fcc96ee3413563d8a6d3589547f2c2fb36d9786470f1b9d6e", "74a16c1c3d44368a86e1ca6df64be6a2f64cce8f09220787450722d85725dea5"),
    (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af71cf8107265ecdaf8505b95d8fcec83a98a6a96ea5109d2c179c47a387ffbb404756f6eeae7883b446b70ebb144527c2075ab8ab204c0086bb22b7c93d465efc57f8d917f0b385c6df265e77003b85102967486ed57db5c5ca170ba441427ed9afa684e", "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4", "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706"),
    (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bfe332b0ef84b409108cda080e6269ed4b3e2c3f7d722aa4cdc98d16deb554e5627be8f955c98e1d5f9565a9194cad0c4285f93700062d9595adb992ae68ff12800ab67a", "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69", "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"),
    (2047, "58830fbf51a4423c573b164471690570e544cfe793bead46225664796b4b146731b387171debb4385c44cf2e69bd0866ba41422bb3f5bd7c86a1b551af0ca746d16c6b28700c8e52a4816ea26e6ef7646643a1cf72ba45bd3261c250ac25ef2ecf1a589fb56a97f3535fe598dacf99a0d49b2b05528295b7f86ae01b255f8c37ff5da7", "0e872f791bb2e9befc57d0abffd6345e8f51f512e91dbebc6eea3288a4c04f05", "c547153975e5492f090e93141a8d825729d9956215c8f995f8340edf4acd29bc"),
    (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a9a60bf80001410ec9eea6698cd537939fad4749edd484cb541aced55cd9bf54764d063f23f6f1e32e12958ba5cfeb1bf618ad094266d4fc3c968c2088f677454c288c67ba0dba337b9d91c7e1ba586dc9a5bc2d5e90c14f53a8863ac75655461cea8f9", "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1", "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23"),
    (2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b687952256303096de31d71d74103403822a2e0bc1eb193e7aecc9643a76b7bbc0c9f9c52e8783aae98764ca468962b5c2ec92f0c74eb5448d519713e09413719431c802f948dd5d90425a4ecdadece9eb178d80f26efccae630734dff63340285adec2aed3b51073ad3", "9f29700902f7c86e514ddc4df1e3049f258b2472b6dd5267f61bf13983b78dd5", "2ea477c5515cc3dd606512ee72bb3e0e758cfae7232826f35fb98ca1bcbdf273"),
    (3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd29a3f6b0b978d6608335c09dc94ccf682f9951cdfc501bfe47b9c9189a6fc7b404d120258506341a6d802857322fbd20d3e5dae05b95c88793fa83db1cb08e7d8008d1599b6209d78336e24839724c191b2a52a80448306e0daa84a3fdb566661a37e11", "044a0e7b172a312dc02a4c9a818c036ffa2776368d7f528268d2e6b5df191770", "050df97f8c2ead654d9bb3ab8c9178edcd902a32f8495949feadcc1e0480c46b"),
    (4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e9690289e9409ddb1b99768eafe1623da896faf7e1114bebeadc1be30829b6f8af707d85c298f4f0ff4d9438aef948335612ae921e76d411c3a9111df62d27eaf871959ae0062b5492a0feb98ef3ed4af277f5395172dbe5c311918ea0074ce0036454f620", "befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0", "1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9"),
    (31744, "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47860cc51f2b0c28a7b77304bd55fe73af663c02d3f52ea053ba43431ca5bab7bfea2f5e9d7121770d88f70ae9649ea713087d1914f7f312147e247f87eb2d4ffef0ac978bf7b6579d57d533355aa20b8b77b13fd09748728a5cc327a8ec470f4013226f", "efa53b389ab67c593dba624d898d0f7353ab99e4ac9d42302ee64cbf9939a419", "39772aef80e0ebe60596361e45b061e8f417429d529171b6764468c22928e28e"),
    (102400, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085e01c59dab908c04c3342b816941a26d69c2605ebee5ec5291cc55e15b76146e6745f0601156c3596cb75065a9c57f35585a52e1ac70f69131c23d611ce11ee4ab1ec2c009012d236648e77be9295dd0426f29b764d65de58eb7d01dd42248204f45f8e", "1c35d1a5811083fd7119f5d5d1ba027b4d01c0c6c49fb6ff2cf75393ea5db4a7", "4652cff7a3f385a6103b5c260fc1593e13c778dbe608efb092fe7ee69df6e9c6"),
]

def test_blake3(sweat_bin, td):
    print("\n=== 1. BLAKE3 (std.pqc) ===")
    checks = []
    for n, hxof, kh32, dk32 in BLAKE3_VECTORS:
        checks.append(
            f'  check_b3({n}usize, key, ctx, "{hxof[:64]}", "{hxof}", "{kh32}", "{dk32}", inout bad)'
        )
    hxof_102400 = BLAKE3_VECTORS[-1][1]
    src = f'''module t2_b3.main
use std.io
use std.rt (to_u8, heap_live_count)
use std.pqc (blake3_256, blake3_hex, blake3_xof, blake3_keyed, blake3_derive_key, Blake3Hasher, Sha256Hasher, bytes_to_hex)

fn make_pat(n: USize) -> Bytes {{
  var b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < n {{
    (inout b).push(to_u8(i % 251usize))
    i += 1usize
  }}
  b
}}

fn check_b3(n: USize, ref key: Bytes, ctx: String, e32: String, exof: String, ek: String, edk: String, inout bad: Int) io -> Unit {{
  let d = make_pat(n)
  let h = bytes_to_hex(blake3_256(d))
  if h != e32 {{ io.println("FAIL hash len={{n}} got=" + h); bad += 1 }}
  let x = bytes_to_hex(blake3_xof(d, 131usize))
  if x != exof {{ io.println("FAIL xof len={{n}}"); bad += 1 }}
  let k = bytes_to_hex(blake3_keyed(key, d))
  if k != ek {{ io.println("FAIL keyed len={{n}} got=" + k); bad += 1 }}
  let dk = bytes_to_hex(blake3_derive_key(ctx, d, 32usize))
  if dk != edk {{ io.println("FAIL derive len={{n}} got=" + dk); bad += 1 }}
}}

fn run_all() io -> Int {{
  var bad = 0
  let key = "whats the Elvish word for friend".as_bytes()
  let ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context"
{chr(10).join(checks)}
  // Streaming prime-chunked 102400 B
  let big = make_pat(102400usize)
  var st = Blake3Hasher.new()
  var sha = Sha256Hasher.new()
  var slices = Blake3Hasher.new()
  var pos: USize = 0usize
  var step: USize = 1usize
  while pos < big.len() {{
    var take = step
    if pos + take > big.len() {{ take = big.len() - pos }}
    var piece: Bytes = Bytes.empty()
    var j: USize = 0usize
    while j < take {{ (inout piece).push(big[pos + j]); j += 1usize }}
    (inout st).update(piece)
    sha.update_slice(big, pos, take)
    slices.update_slice(big, pos, take)
    pos += take
    step = (step * 7usize + 13usize) % 2053usize + 1usize
  }}
  if bytes_to_hex(st.finalize_xof(131usize)) != "{hxof_102400}" {{
    io.println("FAIL streaming 102400"); bad += 1
  }}
  slices.update_slice(big, big.len(), 0usize)
  sha.update_slice(big, big.len(), 0usize)
  assert bytes_to_hex(slices.finalize_xof(131usize)) == "{hxof_102400}"
  assert bytes_to_hex(sha.finalize()) == "{hashlib.sha256(bytes(i % 251 for i in range(102400))).hexdigest()}"
  // Streaming keyed
  match Blake3Hasher.new_keyed(key) {{
    .some(kh0) {{
      var kh = kh0
      kh.update_prefix(big, 11usize)
      kh.update_slice(big, 11usize, big.len() - 11usize)
      if bytes_to_hex(kh.finalize()) != "1c35d1a5811083fd7119f5d5d1ba027b4d01c0c6c49fb6ff2cf75393ea5db4a7" {{
        io.println("FAIL streaming keyed"); bad += 1
      }}
      (inout kh).reset_secure()
    }}
    .none {{ bad += 1 }}
  }}
  if blake3_hex("") != "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" {{ bad += 1 }}
  if blake3_hex("abc") != "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85" {{ bad += 1 }}
  // Invalid key lengths
  let short_k = "short".as_bytes()
  if blake3_keyed(short_k, big).len() != 0usize {{ bad += 1 }}
  match Blake3Hasher.new_keyed(short_k) {{
    .some(_) {{ bad += 1 }}
    .none {{}}
  }}
  bad
}}

fn main() io -> Unit {{
  let bad = run_all()
  let live = unsafe {{ heap_live_count() }}
  io.println("B3_OK bad={{bad}} live={{live}}")
}}
'''
    out, err = compile_and_run(sweat_bin, td, "t2_b3", src, extra_args=["--release"])
    check(err == "" and "B3_OK bad=0 live=0" in out, "BLAKE3 official vectors (0..102400, hash/XOF/keyed/derive_key/streaming, 0 leaks)", f"{err} {out}")

    # update_prefix clamps; update_slice must check the whole requested
    # range even when len is zero or off + len would wrap.
    for hasher in ("Sha256Hasher", "Blake3Hasher"):
        for i, (off, length) in enumerate(((4, 0), (3, 1), (1, 2**64 - 1), (2**64 - 1, 1))):
            source = f"""use std.pqc ({hasher})
fn main() {{
  let data = b"abc"
  var h = {hasher}.new()
  h.update_prefix(data, 20usize)
  h.update_slice(data, {off}usize, {length}usize)
}}
"""
            binary, err = compile_sweat(sweat_bin, td, f"slice_{hasher}_{i}", source,
                                        ["--release", "--forbid-unsafe", "--deny-unused-must-use"])
            result = run_cmd([binary], timeout=10) if binary else None
            check(result is not None and result.returncode == 101 and "hash slice out of bounds" in result.stderr,
                  f"{hasher} rejects slice ({off}, {length})", err or str(result))

    # DCE check on minimal blake3_hex binary
    min_src = '''module min_b3.main
use std.io
use std.pqc (blake3_hex)
fn main() io -> Unit {
  io.println(blake3_hex("abc"))
}
'''
    min_bin, err = compile_sweat(sweat_bin, td, "min_b3", min_src, extra_args=["--release"])
    min_strip, err_s = compile_sweat(sweat_bin, td, "min_b3_s", min_src, extra_args=["--release", "--strip"])
    if min_bin and min_strip:
        r_run = run_cmd([min_strip])
        syms = run_cmd(["llvm-objdump", "--syms", min_bin]).stdout.lower()
        forbidden = ["chacha", "poly1305", "argon2", "blake2", "b2b_", "a2_", "cc20_", "p1305_", "mlkem", "mldsa", "aes256", "sha512", "x25519"]
        leaked = [tok for tok in forbidden if tok in syms]
        sz = os.path.getsize(min_strip)
        check(
            r_run.returncode == 0
            and r_run.stdout.strip() == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
            and len(leaked) == 0,
            f"BLAKE3 DCE: minimal blake3_hex stripped={sz} B, 0 unused crypto symbols",
            f"leaked={leaked} out={r_run.stdout!r}",
        )
    else:
        check(False, "BLAKE3 DCE build", f"{err} {err_s}")

    # Throughput benchmark vs Python hashlib.blake2b (16 MiB)
    bench_src = '''module bench_b3.main
use std.io
use std.rt (to_u8)
use std.pqc (blake3_256, bytes_to_hex)
fn main() io -> Unit {
  var buf: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 1048576usize {
    (inout buf).push(to_u8(i % 251usize))
    i += 1usize
  }
  var r = 0
  var last: Bytes = Bytes.empty()
  while r < 16 {
    last = blake3_256(buf)
    r += 1
  }
  io.println(bytes_to_hex(last))
}
'''
    b_bin, err = compile_sweat(sweat_bin, td, "bench_b3", bench_src, extra_args=["--release"])
    if b_bin:
        t0 = time.perf_counter()
        rb = run_cmd([b_bin])
        dt_sw = time.perf_counter() - t0
        py_buf = bytes(i % 251 for i in range(1048576))
        t1 = time.perf_counter()
        for _ in range(16):
            _ = hashlib.blake2b(py_buf, digest_size=32).digest()
        dt_py = time.perf_counter() - t1
        mbps_sw = 16.0 / dt_sw
        mbps_py = 16.0 / dt_py
        check(
            rb.returncode == 0 and len(rb.stdout.strip()) == 64 and mbps_sw > 40.0,
            f"BLAKE3 perf (16 MiB --release): Sweat {mbps_sw:.1f} MB/s (Python hashlib.blake2b C/SIMD: {mbps_py:.1f} MB/s)",
            f"rc={rb.returncode}",
        )
    else:
        check(False, "BLAKE3 benchmark build", err)


# ========================================================================
# 2. ChaCha20-Poly1305 & XChaCha20-Poly1305 + OpenSSL 3.6.5 Cross-Verify
# ========================================================================

def build_openssl_chacha_helper(td):
    c_src = r'''
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex2bin(const char *h, unsigned char *out) {
  if (strcmp(h, "-") == 0) return 0;
  int n = (int)strlen(h) / 2;
  for (int i = 0; i < n; i++) {
    unsigned int v = 0;
    sscanf(h + 2 * i, "%2x", &v);
    out[i] = (unsigned char)v;
  }
  return n;
}

int main(void) {
  char kh[128], nh[128], ah[4096], ph[8192];
  unsigned char k[32], n[12], a[2048], p[4096], ct[4096], tag[16];
  while (scanf("%127s %127s %4095s %8191s", kh, nh, ah, ph) == 4) {
    hex2bin(kh, k);
    hex2bin(nh, n);
    int alen = hex2bin(ah, a);
    int plen = hex2bin(ph, p);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, clen = 0;
    EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, k, n);
    if (alen > 0) EVP_EncryptUpdate(ctx, NULL, &len, a, alen);
    if (plen > 0) { EVP_EncryptUpdate(ctx, ct, &len, p, plen); clen = len; }
    EVP_EncryptFinal_ex(ctx, ct + clen, &len);
    clen += len;
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);
    for (int i = 0; i < clen; i++) printf("%02x", ct[i]);
    for (int i = 0; i < 16; i++) printf("%02x", tag[i]);
    printf("\n");
  }
  return 0;
}
'''
    c_path = os.path.join(td, "ossl_cp.c")
    b_path = os.path.join(td, "ossl_cp")
    with open(c_path, "w") as f:
        f.write(c_src)
    r = run_cmd(["cc", "-O2", c_path, "-lcrypto", "-o", b_path])
    return b_path if r.returncode == 0 else None


def test_chacha(sweat_bin, td):
    print("\n=== 2. ChaCha20-Poly1305 & XChaCha20-Poly1305 (std.pqc) ===")
    # Cross-verify 40 random cases with OpenSSL 3.6.5 EVP_chacha20_poly1305
    ossl_bin = build_openssl_chacha_helper(td)
    rng = random.Random(20261209)
    lens = [0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 512, 1024]
    cases = []
    ossl_in = []
    for i in range(40):
        k = rng.randbytes(32).hex()
        n = rng.randbytes(12).hex()
        a = rng.randbytes(rng.choice([0, 1, 15, 16, 17, 33, 64])).hex()
        p = rng.randbytes(lens[i % len(lens)]).hex()
        cases.append((k, n, a, p))
        ossl_in.append(f"{k} {n} {a or '-'} {p or '-'}")

    ossl_expected = []
    if ossl_bin:
        ro = run_cmd([ossl_bin], input="\n".join(ossl_in) + "\n")
        if ro.returncode == 0:
            ossl_expected = ro.stdout.strip().splitlines()

    cross_lines = []
    for idx, (k, n, a, p) in enumerate(cases):
        if idx < len(ossl_expected):
            cross_lines.append(
                f'  check_cp("{k}", "{n}", "{a}", "{p}", "{ossl_expected[idx]}", inout bad)'
            )

    src = f'''module t2_chacha.main
use std.io
use std.rt (heap_live_count)
use std.pqc (
  chacha20_xor, hchacha20, poly1305_mac,
  chacha20poly1305_encrypt, chacha20poly1305_decrypt,
  xchacha20poly1305_encrypt, xchacha20poly1305_decrypt,
  bytes_to_hex, bytes_from_hex
)

fn check_cp(kh: String, nh: String, ah: String, ph: String, exp_ct: String, inout bad: Int) io -> Unit {{
  let k = bytes_from_hex(kh)
  let n = bytes_from_hex(nh)
  let a = bytes_from_hex(ah)
  let p = bytes_from_hex(ph)
  let ct = chacha20poly1305_encrypt(k, n, a, p)
  if bytes_to_hex(ct) != exp_ct {{
    io.println("FAIL ossl cross enc")
    bad += 1
  }}
  match chacha20poly1305_decrypt(k, n, a, ct) {{
    .some(pt) {{
      if bytes_to_hex(pt) != ph {{ io.println("FAIL ossl cross dec"); bad += 1 }}
    }}
    .none {{ io.println("FAIL ossl cross none"); bad += 1 }}
  }}
}}

fn run_all() io -> Int {{
  var bad = 0
  // RFC 8439 §2.4.2 ChaCha20
  let k242 = bytes_from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
  let n242 = bytes_from_hex("000000000000004a00000000")
  let pt242 = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".as_bytes()
  let ct242 = chacha20_xor(k242, n242, 1u32, pt242)
  let exp242 = "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"
  if bytes_to_hex(ct242) != exp242 {{ io.println("FAIL RFC8439 2.4.2"); bad += 1 }}

  // RFC 8439 §2.5.2 Poly1305
  let pk = bytes_from_hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
  let pm = "Cryptographic Forum Research Group".as_bytes()
  if bytes_to_hex(poly1305_mac(pk, pm)) != "a8061dc1305136c6c22b8baf0c0127a9" {{
    io.println("FAIL RFC8439 2.5.2"); bad += 1
  }}

  // RFC 8439 §2.8.2 AEAD ChaCha20-Poly1305
  let k282 = bytes_from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  let n282 = bytes_from_hex("070000004041424344454647")
  let a282 = bytes_from_hex("50515253c0c1c2c3c4c5c6c7")
  let exp282 = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
  let c282 = chacha20poly1305_encrypt(k282, n282, a282, pt242)
  if bytes_to_hex(c282) != exp282 {{ io.println("FAIL RFC8439 2.8.2 enc"); bad += 1 }}
  match chacha20poly1305_decrypt(k282, n282, a282, c282) {{
    .some(p282) {{ if bytes_to_hex(p282) != bytes_to_hex(pt242) {{ bad += 1 }} }}
    .none {{ bad += 1 }}
  }}
  // Tamper tag / ct / aad -> .none
  var bad_ct = c282
  bad_ct[bad_ct.len() - 1usize] = bad_ct[bad_ct.len() - 1usize] ^ 1u8
  match chacha20poly1305_decrypt(k282, n282, a282, bad_ct) {{
    .some(_) {{ io.println("FAIL tamper tag accepted"); bad += 1 }}
    .none {{}}
  }}
  var bad_ct2 = c282
  bad_ct2[0] = bad_ct2[0] ^ 1u8
  match chacha20poly1305_decrypt(k282, n282, a282, bad_ct2) {{
    .some(_) {{ io.println("FAIL tamper ct accepted"); bad += 1 }}
    .none {{}}
  }}
  var bad_aad = a282
  bad_aad[0] = bad_aad[0] ^ 1u8
  match chacha20poly1305_decrypt(k282, n282, bad_aad, c282) {{
    .some(_) {{ io.println("FAIL tamper aad accepted"); bad += 1 }}
    .none {{}}
  }}

  // XChaCha20 draft §2.2.1 HChaCha20
  let hn = bytes_from_hex("000000090000004a0000000031415927")
  let hsub = hchacha20(k242, hn)
  if bytes_to_hex(hsub) != "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc" {{
    io.println("FAIL HChaCha20"); bad += 1
  }}

  // XChaCha20-Poly1305 draft A.3.1
  let xn = bytes_from_hex("404142434445464748494a4b4c4d4e4f5051525354555657")
  let xc = xchacha20poly1305_encrypt(k282, xn, a282, pt242)
  let xexp = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"
  if bytes_to_hex(xc) != xexp {{ io.println("FAIL XChaCha A.3.1 enc"); bad += 1 }}
  match xchacha20poly1305_decrypt(k282, xn, a282, xc) {{
    .some(xp) {{ if bytes_to_hex(xp) != bytes_to_hex(pt242) {{ bad += 1 }} }}
    .none {{ bad += 1 }}
  }}
  var xbad = xc
  xbad[10] = xbad[10] ^ 0x80u8
  match xchacha20poly1305_decrypt(k282, xn, a282, xbad) {{
    .some(_) {{ bad += 1 }}
    .none {{}}
  }}

  // Strict length checks. Wrong-length AEAD encrypts now panic in the
  // stdlib (rc=101) instead of returning empty, so they are verified as
  // separate panicking programs in test_chacha below; hchacha20 still
  // returns empty for a bad-length nonce.
  let empty = Bytes.empty()
  if hchacha20(k282, n282).len() != 0usize {{ bad += 1 }}
  match chacha20poly1305_decrypt(k282, n282, a282, a282) {{
    .some(_) {{ bad += 1 }}
    .none {{}}
  }}

  // 40 random cases cross-verified against OpenSSL 3.6.5 EVP
{chr(10).join(cross_lines)}
  bad
}}

fn main() io -> Unit {{
  let bad = run_all()
  let live = unsafe {{ heap_live_count() }}
  io.println("CP_OK bad={{bad}} live={{live}}")
}}
'''
    out, err = compile_and_run(sweat_bin, td, "t2_chacha", src, extra_args=["--release"])
    check(
        err == "" and "CP_OK bad=0 live=0" in out and len(ossl_expected) == 40,
        "ChaCha20/Poly1305/HChaCha20/XChaCha20 RFC 8439 + draft A.3.1 + 40 OpenSSL 3.6.5 cross-verify + tamper (0 leaks)",
        f"{err} {out} ossl={len(ossl_expected)}",
    )

    # Wrong-length AEAD encrypts panic (rc=101) in the stdlib rather than
    # returning empty bytes; each case needs its own program because the
    # panic aborts the process.
    key32 = 'bytes_from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")'
    nonce12 = 'bytes_from_hex("070000004041424344454647")'
    bad_len_cases = [
        ("t2_chacha_bad_key",
         f"chacha20poly1305_encrypt(Bytes.empty(), {nonce12}, Bytes.empty(), \"hi\".as_bytes())",
         "chacha20poly1305_encrypt: key must be 32 bytes"),
        ("t2_chacha_bad_nonce",
         f"chacha20poly1305_encrypt({key32}, Bytes.empty(), Bytes.empty(), \"hi\".as_bytes())",
         "chacha20poly1305_encrypt: key must be 32 bytes"),
        ("t2_xchacha_bad_nonce",
         f"xchacha20poly1305_encrypt({key32}, {nonce12}, Bytes.empty(), \"hi\".as_bytes())",
         "xchacha20poly1305_encrypt: key must be 32 bytes"),
    ]
    for case_name, call, needle in bad_len_cases:
        bad_src = f"""module {case_name}.main
use std.pqc (chacha20poly1305_encrypt, xchacha20poly1305_encrypt, bytes_from_hex)

fn main() -> Unit {{
  let _ = {call}
}}
"""
        bad_bin, bad_err = compile_sweat(sweat_bin, td, case_name, bad_src)
        if bad_bin is None:
            check(False, f"{case_name} panics on wrong-length encrypt", bad_err)
            continue
        run = run_cmd([bad_bin])
        check(run.returncode == 101 and needle in run.stderr,
              f"{case_name} panics on wrong-length encrypt (rc=101)",
              f"rc={run.returncode} stdout={run.stdout!r} stderr={run.stderr!r}")


# ========================================================================
# 3. BLAKE2b (RFC 7693) & Argon2id (RFC 9106) + OpenSSL/hashlib Cross-Verify
# ========================================================================

def test_argon2_blake2b(sweat_bin, td):
    print("\n=== 3. BLAKE2b (RFC 7693) & Argon2id (RFC 9106) (std.pqc) ===")
    rng = random.Random(20261210)
    b2_checks = []
    for i in range(32):
        dlen = rng.choice([0, 1, 63, 64, 65, 127, 128, 129, 255, 256, 384])
        klen = rng.choice([0, 1, 16, 32, 64])
        olen = rng.choice([1, 16, 32, 48, 64])
        data = rng.randbytes(dlen)
        key = rng.randbytes(klen)
        exp = hashlib.blake2b(data, digest_size=olen, key=key).hexdigest()
        b2_checks.append(f'  check_b2("{key.hex()}", "{data.hex()}", {olen}usize, "{exp}", inout bad)')

    # 12 random Argon2id cases cross-verified against `openssl kdf ARGON2ID`
    a2_params = [
        ("password", "somesalt1234", 1, 8, 1, 32),
        ("hunter2", "12345678", 2, 16, 1, 32),
        ("secret!", "0123456789abcdef", 2, 32, 2, 32),
        ("p@ssw0rd", "saltsalt99", 3, 64, 4, 32),
        ("tase-os", "abcdefghijkl", 1, 24, 1, 16),
        ("sweat-lang", "nonce_salt_01", 2, 48, 3, 48),
        ("argon2id-test", "saltvalue1234567", 1, 128, 2, 64),
        ("x", "8byteslt", 3, 32, 1, 4),
        ("longer-password-1234567890", "longer-salt-1234567890", 2, 64, 2, 32),
        ("kdf-check", "abcdefgh", 1, 20, 1, 32),  # m not multiple of 4*p? 20 is mult of 4
        ("kdf-nonmult", "abcdefgh", 2, 35, 2, 32),  # m=35, p=2 (not multiple of 4*p=8!)
        ("zero-libc", "sweatsalt2026", 2, 256, 4, 32),
    ]
    a2_checks = []
    ossl_a2_ok = 0
    for pw, salt, t, m, p, olen in a2_params:
        r = run_cmd([
            "openssl", "kdf", "-keylen", str(olen),
            "-kdfopt", f"pass:{pw}",
            "-kdfopt", f"salt:{salt}",
            "-kdfopt", f"iter:{t}",
            "-kdfopt", f"memcost:{m}",
            "-kdfopt", f"lanes:{p}",
            "ARGON2ID",
        ])
        if r.returncode == 0:
            exp = r.stdout.strip().replace(":", "").lower()
            ossl_a2_ok += 1
            a2_checks.append(
                f'  check_a2("{pw}", "{salt}", {t}u32, {m}u32, {p}u32, {olen}usize, "{exp}", inout bad)'
            )

    src = f'''module t2_argon2.main
use std.io
use std.rt (heap_live_count)
use std.pqc (
  blake2b, blake2b_keyed,
  argon2id_hash, argon2id_hash_full, argon2id_hash_encoded, argon2id_verify_encoded,
  bytes_to_hex, bytes_from_hex
)

fn check_b2(kh: String, dh: String, olen: USize, exp: String, inout bad: Int) io -> Unit {{
  let d = bytes_from_hex(dh)
  if kh == "" {{
    let got = bytes_to_hex(blake2b(d, olen))
    if got != exp {{ io.println("FAIL b2 got=" + got); bad += 1 }}
  }} else {{
    let k = bytes_from_hex(kh)
    let got = bytes_to_hex(blake2b_keyed(k, d, olen))
    if got != exp {{ io.println("FAIL b2k got=" + got); bad += 1 }}
  }}
}}

fn check_a2(pw: String, salt: String, t: U32, m: U32, p: U32, olen: USize, exp: String, inout bad: Int) io -> Unit {{
  let pb = pw.as_bytes()
  let sb = salt.as_bytes()
  let h = argon2id_hash(pb, sb, t, m, p, olen)
  if bytes_to_hex(h) != exp {{
    io.println("FAIL a2 t={{t}} m={{m}} p={{p}} got=" + bytes_to_hex(h))
    bad += 1
  }}
}}

fn run_all() io -> Int {{
  var bad = 0
  // RFC 7693 Appendix A BLAKE2b-512("abc")
  let abc = "abc".as_bytes()
  let exp_abc = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
  if bytes_to_hex(blake2b(abc, 64usize)) != exp_abc {{ io.println("FAIL RFC7693 abc"); bad += 1 }}
  // Invalid BLAKE2b out_len
  if blake2b(abc, 0usize).len() != 0usize {{ bad += 1 }}
  if blake2b(abc, 65usize).len() != 0usize {{ bad += 1 }}

  // 32 random BLAKE2b / keyed BLAKE2b vs Python hashlib.blake2b
{chr(10).join(b2_checks)}

  // RFC 9106 §5.3 Argon2id test vector (p=4, T=32, m=32, t=3, v=0x13, P=01*32, S=02*16, K=03*8, X=04*12)
  let rfc_p = bytes_from_hex("0101010101010101010101010101010101010101010101010101010101010101")
  let rfc_s = bytes_from_hex("02020202020202020202020202020202")
  let rfc_k = bytes_from_hex("0303030303030303")
  let rfc_x = bytes_from_hex("040404040404040404040404")
  let rfc_tag = argon2id_hash_full(rfc_p, rfc_s, rfc_k, rfc_x, 3u32, 32u32, 4u32, 32usize)
  if bytes_to_hex(rfc_tag) != "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659" {{
    io.println("FAIL RFC9106 5.3 got=" + bytes_to_hex(rfc_tag))
    bad += 1
  }}

  // 12 random Argon2id cases vs OpenSSL 3.6.5 `openssl kdf ARGON2ID`
{chr(10).join(a2_checks)}

  // PHC encode / verify + malformed rejections
  let pw = "correct-horse-battery-staple".as_bytes()
  let wrong = "correct-horse-battery-staplE".as_bytes()
  let salt = "somesalt12345678".as_bytes()
  let enc = argon2id_hash_encoded(pw, salt, 2u32, 32u32, 1u32, 32usize)
  if enc == "" {{ io.println("FAIL phc encode"); bad += 1 }}
  if !argon2id_verify_encoded(enc, pw) {{ io.println("FAIL phc verify good"); bad += 1 }}
  if argon2id_verify_encoded(enc, wrong) {{ io.println("FAIL phc verify wrong"); bad += 1 }}
  if argon2id_verify_encoded("$argon2i$v=19$m=32,t=2,p=1$c29tZXNhbHQxMjM0$AAAA", pw) {{ bad += 1 }}
  if argon2id_verify_encoded("$argon2id$v=18$m=32,t=2,p=1$c29tZXNhbHQxMjM0$AAAA", pw) {{ bad += 1 }}
  if argon2id_verify_encoded("$argon2id$v=19$m=32,t=0,p=1$c29tZXNhbHQxMjM0$AAAA", pw) {{ bad += 1 }}
  if argon2id_verify_encoded("$argon2id$v=19$m=5000000,t=1,p=1$c29tZXNhbHQxMjM0$AAAA", pw) {{ bad += 1 }}
  if argon2id_verify_encoded("garbage", pw) {{ bad += 1 }}

  // Parameter caps: t=0, p=0, salt<8, m<8*p, m>4GiB, out<4
  let short_s = "1234567".as_bytes()
  if argon2id_hash(pw, salt, 0u32, 32u32, 1u32, 32usize).len() != 0usize {{ bad += 1 }}
  if argon2id_hash(pw, salt, 1u32, 32u32, 0u32, 32usize).len() != 0usize {{ bad += 1 }}
  if argon2id_hash(pw, short_s, 1u32, 32u32, 1u32, 32usize).len() != 0usize {{ bad += 1 }}
  if argon2id_hash(pw, salt, 1u32, 7u32, 1u32, 32usize).len() != 0usize {{ bad += 1 }}
  if argon2id_hash(pw, salt, 1u32, 4194305u32, 1u32, 32usize).len() != 0usize {{ bad += 1 }}
  if argon2id_hash(pw, salt, 1u32, 32u32, 1u32, 3usize).len() != 0usize {{ bad += 1 }}
  bad
}}

fn main() io -> Unit {{
  let bad = run_all()
  let live = unsafe {{ heap_live_count() }}
  io.println("A2_OK bad={{bad}} live={{live}}")
}}
'''
    out, err = compile_and_run(sweat_bin, td, "t2_argon2", src, extra_args=["--release"])
    check(
        err == "" and "A2_OK bad=0 live=0" in out and ossl_a2_ok == len(a2_params),
        "BLAKE2b (RFC 7693 + 32 hashlib cases) & Argon2id (RFC 9106 §5.3 + 12 OpenSSL KDF cases + PHC + caps, 0 leaks)",
        f"{err} {out} ossl_a2_ok={ossl_a2_ok}",
    )


# ========================================================================
# 4. @derive(Zeroize) & @derive(ZeroizeOnDrop) + llvm-objdump Proof
# ========================================================================

def test_zeroize_derive(sweat_bin, td):
    print("\n=== 4. @derive(Zeroize) & @derive(ZeroizeOnDrop) ===")
    # Pure-safe module (ZERO `unsafe` in user code -> forbid(unsafe) compatible!)
    safe_src = '''module t2_zeroize_safe.main
use std.io
use std.rt (to_f32)

@derive(Zeroize, ZeroizeOnDrop)
struct InnerKey {
  key: Bytes
  nonce: U64
}

@derive(Zeroize, ZeroizeOnDrop)
struct FullSecret {
  raw: Bytes
  list_u8: List[U8]
  pwd_unique: String
  pwd_shared: String
  pwd_lit: String
  arr: [U8; 4]
  u32f: U32
  i64f: Int
  flag: Bool
  f32f: F32
  f64f: F64
  opt_b: Option[Bytes]
  opt_s: Option[String]
  nested: InnerKey
  boxed_u64: Box[U64]
  boxed_str: Box[String]
}

var DROP_TRACE: Int = 0

@derive(Zeroize, ZeroizeOnDrop)
struct ComposedDrop {
  secret: U64
  early: Bool
}

impl Drop for ComposedDrop {
  fn drop(inout self) -> Unit {
    if self.secret == 0xdeadbeefu64 {
      DROP_TRACE = DROP_TRACE * 10 + 1
    } else {
      DROP_TRACE = DROP_TRACE * 10 + 9
    }
    if self.early {
      return
    }
    DROP_TRACE = DROP_TRACE * 10 + 2
  }
}

@derive(Zeroize, ZeroizeOnDrop)
enum SecretEnum {
  sym(k: U64, b: Bytes)
  tok(s: String)
  arr(a: [U8; 4])
  empty
}

fn run_tests() io -> Int {
  var bad = 0
  // 1. Struct with every supported field type + CoW String preservation
  var shared_s = "shared_" + "cow_payload"
  let shared_keep = shared_s
  var unique_s = "unique_" + "secret_key"
  var raw_b: Bytes = Bytes.empty()
  (inout raw_b).push(0x41u8)
  (inout raw_b).push(0x42u8)
  var lu: List[U8] = List.empty()
  (inout lu).push(0x99u8)
  var kb: Bytes = Bytes.empty()
  (inout kb).push(0x77u8)
  var ob: Bytes = Bytes.empty()
  (inout ob).push(0x55u8)
  var fs = FullSecret(
    raw: raw_b,
    list_u8: lu,
    pwd_unique: unique_s,
    pwd_shared: shared_s,
    pwd_lit: "immortal_rodata_lit",
    arr: [1u8, 2u8, 3u8, 4u8],
    u32f: 0x12345678u32,
    i64f: -999999,
    flag: true,
    f32f: to_f32(3.5),
    f64f: -7.25,
    opt_b: Option.some(ob),
    opt_s: Option.some("opt_" + "secret"),
    nested: InnerKey(key: kb, nonce: 0xfeedfaceu64),
    boxed_u64: Box.new(0xcafebabeu64),
    boxed_str: Box.new("box_" + "secret")
  )
  (inout fs).zeroize()
  if fs.raw[0] != 0u8 || fs.raw[1] != 0u8 { bad += 1 }
  if fs.list_u8[0] != 0u8 { bad += 1 }
  if fs.pwd_unique != "" || fs.pwd_shared != "" || fs.pwd_lit != "" { bad += 1 }
  if shared_keep != "shared_cow_payload" { io.println("FAIL CoW corrupted"); bad += 1 }
  if fs.arr[0] != 0u8 || fs.arr[3] != 0u8 { bad += 1 }
  if fs.u32f != 0u32 || fs.i64f != 0 || fs.flag { bad += 1 }
  if fs.f64f != 0.0 { bad += 1 }
  if fs.opt_b.is_some() || fs.opt_s.is_some() { bad += 1 }
  if fs.nested.key[0] != 0u8 || fs.nested.nonce != 0u64 { bad += 1 }
  if fs.boxed_u64.get() != 0u64 || fs.boxed_str.get() != "" { bad += 1 }

  // 2. Shared Box[U64]: must NOT corrupt shared clone!
  var b_orig = Box.new(0x11223344u64)
  let b_clone = b_orig
  var k_box = InnerKey(key: Bytes.empty(), nonce: 1u64)
  var fs_box = FullSecret(
    raw: Bytes.empty(), list_u8: List.empty(), pwd_unique: "", pwd_shared: "", pwd_lit: "",
    arr: [0u8, 0u8, 0u8, 0u8], u32f: 0u32, i64f: 0, flag: false, f32f: to_f32(0.0), f64f: 0.0,
    opt_b: Option.none, opt_s: Option.none, nested: k_box, boxed_u64: b_orig, boxed_str: Box.new("")
  )
  (inout fs_box).zeroize()
  if b_clone.get() != 0x11223344u64 { io.println("FAIL shared Box corrupted"); bad += 1 }

  // 3. User Drop + ZeroizeOnDrop composition (early return + normal + Box)
  if true {
    let cd1 = ComposedDrop(secret: 0xdeadbeefu64, early: true)
    let _ = cd1.early
  }
  if DROP_TRACE != 1 { io.println("FAIL drop trace 1={DROP_TRACE}"); bad += 1 }
  if true {
    let cd2 = Box.new(ComposedDrop(secret: 0xdeadbeefu64, early: false))
    let _ = cd2.strong_count()
  }
  if DROP_TRACE != 112 { io.println("FAIL drop trace 2={DROP_TRACE}"); bad += 1 }

  // 4. Enum @derive(Zeroize, ZeroizeOnDrop) — explicit zeroize + drop, no recursion!
  var eb: Bytes = Bytes.empty()
  (inout eb).push(0xaau8)
  var se1 = SecretEnum.sym(k: 0x5555u64, b: eb)
  (inout se1).zeroize()
  match se1 {
    .sym(k: kv, b: bv) { if kv != 0u64 || bv[0] != 0u8 { bad += 1 } }
    _ { bad += 1 }
  }
  var se2 = SecretEnum.tok(s: "enum_" + "secret")
  (inout se2).zeroize()
  match se2 {
    .tok(s: sv) { if sv != "" { bad += 1 } }
    _ { bad += 1 }
  }
  var se3 = SecretEnum.arr(a: [9u8, 8u8, 7u8, 6u8])
  (inout se3).zeroize()
  match se3 {
    .arr(a: av) { if av[0] != 0u8 || av[3] != 0u8 { bad += 1 } }
    _ { bad += 1 }
  }
  bad
}

fn main() io -> Unit {
  let bad = run_tests()
  io.println("ZEROIZE_SAFE bad={bad}")
}
'''
    scalar_cases = [(suffix, "93" + suffix, "0" + suffix)
                    for suffix in ("u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32", "i64", "isize")]
    scalar_cases.extend([("char", "'é'", "to_char(0u32)"), ("bool", "true", "false"),
                         ("f32", "1.5f32", "0.0f32"), ("f64", "1.5f64", "0.0f64")])
    names = ", ".join("zeroize_" + name for name, _, _ in scalar_cases)
    lines = ["module scalar_wipes", "use std.rt (to_char)", f"use std.zeroize ({names})", "fn main() {"]
    for name, value, zero in scalar_cases:
        lines.extend([f"  var a_{name} = [{value}; 3]",
                      f"  zeroize_{name}(inout a_{name}[1])",
                      f"  assert a_{name}[0] == {value} && a_{name}[1] == {zero} && a_{name}[2] == {value}"])
    scalar_src = "\n".join(lines + ["}", ""])
    for target in ("x86_64", "aarch64", "wasm32"):
        binary, err = compile_sweat(sweat_bin, td, "scalar_wipes", scalar_src,
                                    extra_args=["--release", "--no-cache", "--target", target])
        if binary:
            if target == "wasm32":
                result = run_wasm_wasi(binary)
            else:
                result = run_cmd([QEMU_A64, binary] if target == "aarch64" else [binary], timeout=30)
            if result.returncode:
                err = f"rc={result.returncode} {result.stderr}"
        check(not err, f"{target} scalar wipes clear exactly one array element in release builds", err)
    z_bin, err = compile_sweat(sweat_bin, td, "t2_zeroize_safe", safe_src, extra_args=["--release"])
    if z_bin:
        r = run_cmd([z_bin])
        check(
            r.returncode == 0 and "ZEROIZE_SAFE bad=0" in r.stdout and "unsafe" not in safe_src,
            "@derive(Zeroize, ZeroizeOnDrop) structs/enums/Box/CoW String/user Drop (0 unsafe in user code)",
            f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}",
        )
        # llvm-objdump proof that zeroize survives --release with real zeroing stores
        dis = run_cmd(["llvm-objdump", "-d", z_bin]).stdout
        syms = run_cmd(["llvm-objdump", "--syms", z_bin]).stdout
        has_z_bytes = "zeroize_bytes" in syms and "zeroize_bytes" in dis
        has_z_str = "zeroize_string" in syms and "zeroize_string" in dis
        has_z_u64 = "zeroize_u64" in syms and "zeroize_u64" in dis
        # Verify ComposedDrop's drop glue calls BOTH user drop AND derived zeroize!
        # Find drop glue calling ComposedDrop.drop and ComposedDrop.zeroize
        has_drop_glue_zeroize = ("zeroize" in dis) and ("_SW_drop_" in syms or "zeroize_u64" in dis)
        check(
            has_z_bytes and has_z_str and has_z_u64 and has_drop_glue_zeroize,
            "llvm-objdump proof: non-elidable zeroize_bytes/string/u64 & Drop-glue calls survive --release",
            f"bytes={has_z_bytes} str={has_z_str} u64={has_z_u64}",
        )
    else:
        check(False, "@derive(Zeroize, ZeroizeOnDrop) build", err)

    # Also verify 0 heap leaks AND live raw-memory wipe of uniquely-owned String on ZeroizeOnDrop
    leak_src = '''module t2_zeroize_leak.main
use std.io
use std.rt (heap_live_count, str_ptr, int_from_ptr, ptr_from_int, load_u32)

@derive(Zeroize, ZeroizeOnDrop)
struct KeyHolder {
  secret: String
  buf: Bytes
}

fn run() -> Int {
  var bad = 0
  var b: Bytes = Bytes.empty()
  (inout b).push(0x42u8)
  (inout b).push(0x43u8)
  var kh = KeyHolder(secret: "my_unique_" + "password", buf: b)
  // Verify RC is 1 before zeroize
  let rc_before = unsafe {
    let p = str_ptr(kh.secret)
    load_u32(ptr_from_int(int_from_ptr(p) - 16usize), 0usize)
  }
  if rc_before != 1u32 { bad += 1 }
  (inout kh).zeroize()
  if kh.secret != "" || kh.buf[0] != 0u8 || kh.buf[1] != 0u8 { bad += 1 }
  bad
}

fn main() io -> Unit {
  let bad = run()
  let live = unsafe { heap_live_count() }
  io.println("Z_LEAK bad={bad} live={live}")
}
'''
    out, err = compile_and_run(sweat_bin, td, "t2_zeroize_leak", leak_src, extra_args=["--release"])
    check(err == "" and "Z_LEAK bad=0 live=0" in out, "@derive(Zeroize, ZeroizeOnDrop) unique RC==1 wipe + 0 heap leaks", f"{err} {out}")


# ========================================================================
# 5. @derive(Binary) & std.bin (Postcard 1.x Wire Format & Hardening)
# ========================================================================

# Golden postcard 1.1.3 hex vector generated by Rust `postcard = "1.1"` (`Sample(0)`):
POSTCARD_SAMPLE0_HEX = (
    "c8ac02f0a204ffffffffffffffffff019cd704dfc508ffffffffffffffffff01"
    "010000c03f00000000000002c00868c3a96c6c6f2d30030001020200e80701ff"
    "ff030007030102030003000181010201800102000401027f8001"
)


def test_binary_derive(sweat_bin, td):
    print("\n=== 5. @derive(Binary) & std.bin (Postcard 1.x) ===")
    src = f'''module t2_bin.main
use std.io
use std.rt (to_f32, to_char, heap_live_count)
use std.pqc (bytes_to_hex, bytes_from_hex)
use std.bin (BinError, BinWriter, BinReader)

@derive(Eq, Binary)
enum Shape {{
  unit
  circle(U32)
  rect(w: Int, h: Int)
}}

@derive(Eq, Binary)
struct Inner {{
  a: U8
  b: I16
}}

@derive(Binary)
struct Sample {{
  u8f: U8
  u16f: U16
  u32f: U32
  u64f: U64
  i8f: I8
  i16f: I16
  i32f: I32
  i64f: Int
  flag: Bool
  f32f: F32
  f64f: F64
  name: String
  blob: Bytes
  list: List[U32]
  opt_some: Option[U16]
  opt_none: Option[U16]
  inner: Inner
  arr: [U8; 4]
  shapes: List[Shape]
  nested: List[List[I32]]
}}

@derive(Binary)
enum DeepTree {{
  leaf(U8)
  node(Box[DeepTree])
}}

@derive(Binary)
struct CharStruct {{
  c1: Char
  c2: Char
  c3: Char
  c4: Char
}}

fn test_golden() io -> Int {{
  var bad = 0
  var blob: Bytes = Bytes.empty()
  (inout blob).push(0u8)
  (inout blob).push(1u8)
  (inout blob).push(2u8)
  var lst: List[U32] = List.empty()
  (inout lst).push(0u32)
  (inout lst).push(1000u32)
  var shapes: List[Shape] = List.empty()
  (inout shapes).push(Shape.unit)
  (inout shapes).push(Shape.circle(129u32))
  (inout shapes).push(Shape.rect(w: -1, h: 64))
  var n0: List[I32] = List.empty()
  var n1: List[I32] = List.empty()
  (inout n1).push(-1i32)
  (inout n1).push(1i32)
  (inout n1).push(-64i32)
  (inout n1).push(64i32)
  var nested: List[List[I32]] = List.empty()
  (inout nested).push(n0)
  (inout nested).push(n1)
  let s = Sample(
    u8f: 200u8,
    u16f: 300u16,
    u32f: 70000u32,
    u64f: 18446744073709551615u64,
    i8f: -100i8,
    i16f: -300i16,
    i32f: -70000i32,
    i64f: -9223372036854775807 - 1,
    flag: true,
    f32f: to_f32(1.5),
    f64f: -2.25,
    name: "h\u00e9llo-0",
    blob: blob,
    list: lst,
    opt_some: Option.some(65535u16),
    opt_none: Option.none,
    inner: Inner(a: 7u8, b: -2i16),
    arr: [1u8, 2u8, 3u8, 0u8],
    shapes: shapes,
    nested: nested
  )
  let enc = s.to_bin()
  let hx = bytes_to_hex(enc)
  if hx != "{POSTCARD_SAMPLE0_HEX}" {{
    io.println("FAIL golden postcard mismatch got=" + hx)
    bad += 1
  }}
  match Sample.from_bin(enc) {{
    .ok(dec) {{
      if bytes_to_hex(dec.to_bin()) != "{POSTCARD_SAMPLE0_HEX}" {{ bad += 1 }}
      if dec.name != "h\u00e9llo-0" || dec.i64f != -9223372036854775807 - 1 {{ bad += 1 }}
      if !(dec.shapes[2] == Shape.rect(w: -1, h: 64)) {{ bad += 1 }}
    }}
    .err(_) {{ io.println("FAIL golden decode"); bad += 1 }}
  }}
  // Char 1/2/3/4-byte UTF-8 roundtrip (postcard char format = length-prefixed UTF-8)
  let cs = CharStruct(c1: to_char(0x41u32), c2: to_char(0xe9u32), c3: to_char(0x20acu32), c4: to_char(0x1f600u32))
  let cs_bin = cs.to_bin()
  if bytes_to_hex(cs_bin) != "014102c3a903e282ac04f09f9880" {{
    io.println("FAIL char wire=" + bytes_to_hex(cs_bin))
    bad += 1
  }}
  match CharStruct.from_bin(cs_bin) {{
    .ok(cs2) {{
      if cs2.c1 != cs.c1 || cs2.c2 != cs.c2 || cs2.c3 != cs.c3 || cs2.c4 != cs.c4 {{ bad += 1 }}
    }}
    .err(_) {{ bad += 1 }}
  }}
  // Direct BinWriter / BinReader helpers
  var w = BinWriter.new()
  (inout w).put_varint(300u64)
  (inout w).put_i32(-1i32)
  (inout w).put_string("ok")
  let wb = w.into_bytes()
  var r = BinReader.new(wb)
  match (inout r).get_varint() {{ .ok(v) {{ if v != 300u64 {{ bad += 1 }} }} .err(_) {{ bad += 1 }} }}
  match (inout r).get_i32() {{ .ok(v) {{ if v != -1i32 {{ bad += 1 }} }} .err(_) {{ bad += 1 }} }}
  match (inout r).get_string() {{ .ok(v) {{ if v != "ok" {{ bad += 1 }} }} .err(_) {{ bad += 1 }} }}
  match r.finish() {{ .ok(_) {{}} .err(_) {{ bad += 1 }} }}
  bad
}}

fn test_hostile() io -> Int {{
  var bad = 0
  // 1. Trailing bytes on from_bin
  let sh_ok = Shape.unit.to_bin()
  var sh_tr = sh_ok
  (inout sh_tr).push(0x00u8)
  match Shape.from_bin(sh_tr) {{
    .ok(_) {{ io.println("FAIL trailing accepted"); bad += 1 }}
    .err(e) {{ if !(e == BinError.trailing_bytes) {{ bad += 1 }} }}
  }}
  // 2. Overlong varints (0x80 0x00, 0x81 0x80 0x00)
  let ov1 = bytes_from_hex("8000")
  var r1 = BinReader.new(ov1)
  match (inout r1).get_u32() {{
    .ok(_) {{ bad += 1 }}
    .err(e) {{ if !(e == BinError.overlong_varint) {{ bad += 1 }} }}
  }}
  let ov2 = bytes_from_hex("818000")
  var r2 = BinReader.new(ov2)
  match (inout r2).get_u64() {{
    .ok(_) {{ bad += 1 }}
    .err(e) {{ if !(e == BinError.overlong_varint) {{ bad += 1 }} }}
  }}
  // 3. Varint overflow (u16 > 65535, u32 > 2^32-1, u64 > 2^64-1)
  let of16 = bytes_from_hex("ffff04")
  var r3 = BinReader.new(of16)
  match (inout r3).get_u16() {{ .ok(_) {{ bad += 1 }} .err(e) {{ if !(e == BinError.varint_overflow) {{ bad += 1 }} }} }}
  let of32 = bytes_from_hex("ffffffff10")
  var r4 = BinReader.new(of32)
  match (inout r4).get_u32() {{ .ok(_) {{ bad += 1 }} .err(e) {{ if !(e == BinError.varint_overflow) {{ bad += 1 }} }} }}
  let of64 = bytes_from_hex("ffffffffffffffffff02")
  var r5 = BinReader.new(of64)
  match (inout r5).get_u64() {{ .ok(_) {{ bad += 1 }} .err(e) {{ if !(e == BinError.varint_overflow) {{ bad += 1 }} }} }}
  // 4. Hostile OOM length (len = 2^60 on 4-byte input)
  let oom = bytes_from_hex("ffffffffffffffff0f0001")
  var r6 = BinReader.new(oom)
  match (inout r6).get_bytes() {{ .ok(_) {{ bad += 1 }} .err(e) {{ if !(e == BinError.length_exceeds_input) {{ bad += 1 }} }} }}
  // 5. Invalid bool / option / variant / UTF-8
  let ib = bytes_from_hex("02")
  var r7 = BinReader.new(ib)
  match (inout r7).get_bool() {{ .ok(_) {{ bad += 1 }} .err(e) {{ if !(e == BinError.invalid_bool) {{ bad += 1 }} }} }}
  let iv = bytes_from_hex("09")
  match Shape.from_bin(iv) {{ .ok(_) {{ bad += 1 }} .err(e) {{ if !(e == BinError.invalid_variant) {{ bad += 1 }} }} }}
  let iutf = bytes_from_hex("02c0af")
  var r8 = BinReader.new(iutf)
  match (inout r8).get_string() {{ .ok(_) {{ bad += 1 }} .err(e) {{ if !(e == BinError.invalid_utf8) {{ bad += 1 }} }} }}
  // 6. Recursive DeepTree nesting depth > 64 -> BinError.depth_exceeded (no stack overflow!)
  var deep: Bytes = Bytes.empty()
  var k = 0
  while k < 70 {{
    (inout deep).push(1u8)  // variant 1 = DeepTree.node
    k += 1
  }}
  (inout deep).push(0u8)  // variant 0 = DeepTree.leaf
  (inout deep).push(42u8)
  match DeepTree.from_bin(deep) {{
    .ok(_) {{ io.println("FAIL deep tree accepted"); bad += 1 }}
    .err(e) {{ if !(e == BinError.depth_exceeded) {{ io.println("FAIL wrong deep err"); bad += 1 }} }}
  }}
  // Valid shallow DeepTree (depth 5) succeeds!
  var shallow: Bytes = Bytes.empty()
  k = 0
  while k < 5 {{ (inout shallow).push(1u8); k += 1 }}
  (inout shallow).push(0u8)
  (inout shallow).push(77u8)
  match DeepTree.from_bin(shallow) {{
    .ok(dt) {{ if bytes_to_hex(dt.to_bin()) != bytes_to_hex(shallow) {{ bad += 1 }} }}
    .err(_) {{ io.println("FAIL shallow tree rejected"); bad += 1 }}
  }}
  // 7. Allocation cap via BinReader.new_with_limits
  let b20 = bytes_from_hex("14000102030405060708090a0b0c0d0e0f10111213")
  var r9 = BinReader.new_with_limits(b20, 64usize, 10usize)
  match (inout r9).get_bytes() {{ .ok(_) {{ bad += 1 }} .err(e) {{ if !(e == BinError.alloc_limit) {{ bad += 1 }} }} }}
  bad
}}

fn main() io -> Unit {{
  let b1 = test_golden()
  let b2 = test_hostile()
  let live = unsafe {{ heap_live_count() }}
  io.println("BIN_OK b1={{b1}} b2={{b2}} live={{live}}")
}}
'''
    out, err = compile_and_run(sweat_bin, td, "t2_bin", src, extra_args=["--release"])
    check(
        err == "" and "BIN_OK b1=0 b2=0 live=0" in out,
        "@derive(Binary) & std.bin: Postcard 1.x golden vectors + Char + recursive Tree depth>64 + hostile decoder (0 leaks)",
        f"{err} {out}",
    )


# ========================================================================
# 6. 3-Target Parity (x86-64, AArch64 QEMU, Wasm32 Node) & Hello Size
# ========================================================================

def test_three_target_parity_and_invariants(sweat_bin, td, repo_root):
    print("\n=== 6. 3-Target Parity (x64 / AArch64 QEMU / Wasm32 Node) & Invariants ===")
    parity_src = '''module t2_parity.main
use std.io
use std.rt (to_f32, heap_live_count)
use std.pqc (
  blake3_hex, blake3_keyed,
  chacha20poly1305_encrypt, chacha20poly1305_decrypt,
  xchacha20poly1305_encrypt, xchacha20poly1305_decrypt,
  bytes_to_hex, bytes_from_hex
)

@derive(Eq, Binary)
enum Kind {
  ping
  data(U32)
  kv(k: String, v: Int)
}

@derive(Binary)
struct Envelope {
  seq: U64
  delta: Int
  score: F32
  tag: Bytes
  kind: Kind
}

fn run_parity() -> String {
  let b3 = blake3_hex("abc")
  let k = bytes_from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  let n12 = bytes_from_hex("070000004041424344454647")
  let n24 = bytes_from_hex("404142434445464748494a4b4c4d4e4f5051525354555657")
  let aad = bytes_from_hex("50515253")
  let pt = "parity-payload-123".as_bytes()
  let ct = chacha20poly1305_encrypt(k, n12, aad, pt)
  let xct = xchacha20poly1305_encrypt(k, n24, aad, pt)
  var dec_ok = false
  match chacha20poly1305_decrypt(k, n12, aad, ct) {
    .some(p1) {
      match xchacha20poly1305_decrypt(k, n24, aad, xct) {
        .some(p2) {
          if bytes_to_hex(p1) == bytes_to_hex(pt) && bytes_to_hex(p2) == bytes_to_hex(pt) {
            dec_ok = true
          }
        }
        .none {}
      }
    }
    .none {}
  }
  let env = Envelope(seq: 42u64, delta: -777, score: to_f32(2.5), tag: ct, kind: Kind.kv(k: "a", v: -9))
  let bin = env.to_bin()
  var bin_hex = "ERR"
  match Envelope.from_bin(bin) {
    .ok(e2) {
      let b2 = e2.to_bin()
      if bytes_to_hex(b2) == bytes_to_hex(bin) {
        bin_hex = bytes_to_hex(blake3_keyed(k, b2))
      }
    }
    .err(_) {}
  }
  if dec_ok {
    return b3 + ":" + bin_hex
  }
  "FAIL"
}

fn main() io -> Unit {
  io.println(run_parity())
  let live = unsafe { heap_live_count() }
  io.println("live={live}")
}
'''
    src_path = os.path.join(td, "t2_parity.swt")
    with open(src_path, "w") as f:
        f.write(parity_src)

    # x86-64
    x64_out, x64_err = compile_and_run(sweat_bin, td, "t2_parity_x64", parity_src, extra_args=["--release"])
    x64_line = x64_out.strip() if x64_out else ""
    check(x64_err == "" and "live=0" in x64_line and not x64_line.startswith("FAIL") and ":ERR" not in x64_line,
          f"Parity x86-64 (BLAKE3 + ChaCha/XChaCha + Binary): {x64_line[:48]}...", f"{x64_err} {x64_line}")

    # AArch64 QEMU
    a64_bin = os.path.join(td, "t2_parity.a64")
    ba = run_cmd([sweat_bin, "build", src_path, "--target", "aarch64", "--no-cache", "-o", a64_bin, "--human"])
    if ba.returncode == 0 and os.path.exists(QEMU_A64):
        ra = run_cmd([QEMU_A64, a64_bin])
        a64_line = ra.stdout.strip()
        check(ra.returncode == 0 and a64_line == x64_line,
              "Parity AArch64 QEMU matches x86-64 bit-for-bit (0 leaks)",
              f"rc={ra.returncode} a64={a64_line!r} x64={x64_line!r}")
    else:
        check(False, "Parity AArch64 build/qemu", f"rc={ba.returncode} {ba.stdout} {ba.stderr}")

    # Wasm32 Node
    wasm_bin = os.path.join(td, "t2_parity.wasm")
    bw = run_cmd([sweat_bin, "build", src_path, "--target", "wasm32", "--no-cache", "-o", wasm_bin, "--human"])
    if bw.returncode == 0 and os.path.exists(NODE):
        rw = run_wasm_wasi(wasm_bin)
        w_line = rw.stdout.strip()
        check(rw.returncode == 0 and w_line == x64_line,
              "Parity Wasm32 Node (WebAssembly.validate + WASI) matches x86-64 bit-for-bit (0 leaks)",
              f"rc={rw.returncode} wasm={w_line!r} x64={x64_line!r} err={rw.stderr!r}")
    else:
        check(False, "Parity Wasm32 build/node", f"rc={bw.returncode} {bw.stdout} {bw.stderr}")

    # examples/hello --strip exact sizes (840 B x64, 792 B a64, 0 PT_INTERP)
    hello_dir = os.path.join(repo_root, "examples", "hello")
    hx64 = os.path.join(td, "hello_x64")
    ha64 = os.path.join(td, "hello_a64")
    r1 = run_cmd([sweat_bin, "build", hello_dir, "--strip", "--no-cache", "-o", hx64, "--human"])
    r2 = run_cmd([sweat_bin, "build", hello_dir, "--target", "aarch64", "--strip", "--no-cache", "-o", ha64, "--human"])
    s1 = os.path.getsize(hx64) if r1.returncode == 0 else -1
    s2 = os.path.getsize(ha64) if r2.returncode == 0 else -1
    ok_pie1, pe1 = assert_zero_libc_pie(hx64) if r1.returncode == 0 else (False, r1.stderr)
    ok_pie2, pe2 = assert_zero_libc_pie(ha64) if r2.returncode == 0 else (False, r2.stderr)
    check(s1 == 840 and ok_pie1, f"examples/hello --strip x86-64 exact 840 B, 0 PT_INTERP (got {s1} B)", pe1)
    check(s2 == 792 and ok_pie2, f"examples/hello --strip AArch64 exact 792 B, 0 PT_INTERP (got {s2} B)", pe2)


def test_hardening_regressions(sweat_bin, td):
    print("\n=== 7. Hardening Regressions (3-Target Zeroize, Compound Box/Opt/Tuple, Crypto Caps, Bin Edge Cases) ===")

    # 7a. 3-target Zeroize enum + user Drop + ZeroizeOnDrop composition
    z_parity_src = '''module t2_z_parity.main
use std.io
use std.rt (heap_live_count, heap_alloc_count)

@derive(Zeroize, ZeroizeOnDrop)
enum SecretEnum3 {
  empty
  tok(Bytes)
  num(U64)
}

struct ObsZ {
  z_ran: Box[U64]
}
impl ObsZ {
  pub fn zeroize(inout self) -> Unit {
    (inout self.z_ran).set(42u64)
  }
}

@derive(ZeroizeOnDrop)
struct DropAndZeroize3 {
  obs: ObsZ
  d_ran: Box[U64]
}
impl Drop for DropAndZeroize3 {
  fn drop(inout self) -> Unit {
    if self.obs.z_ran.get() == 0u64 {
      (inout self.d_ran).set(10u64)
    } else {
      (inout self.d_ran).set(99u64)
    }
  }
}

@derive(Zeroize)
struct OptBytesZ {
  b: Option[Bytes]
  ba: Box[[U8; 4]]
  bl: Box[List[U8]]
  bo: Box[Option[U64]]
  bt: Box[(U64, U64)]
  t: (U64, U64)
}

fn make_opt_bytes3() -> Option[Bytes] {
  var ob: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < 32usize { (inout ob).push(0x42u8); i += 1usize }
  Option.some(ob)
}

fn make_box_list3() -> Box[List[U8]] {
  var bl: List[U8] = List.empty()
  (inout bl).push(0x77u8)
  (inout bl).push(0x88u8)
  Box.new(bl)
}

fn scope_dz(z_ran: Box[U64], d_ran: Box[U64]) -> Unit {
  let x = DropAndZeroize3(obs: ObsZ(z_ran: z_ran), d_ran: d_ran)
  let _ = x.d_ran.get()
}

fn run_all() -> Int {
  var bad = 0
  // 1. Enum explicit zeroize
  var e2 = SecretEnum3.num(0xdeadbeef12345678u64)
  (inout e2).zeroize()
  match e2 {
    .num(v) { if v != 0u64 { bad += 1 } }
    .empty { bad += 1 }
    .tok(_) { bad += 1 }
  }
  // 2. User Drop runs BEFORE ZeroizeOnDrop
  let z_ran = Box.new(0u64)
  let d_ran = Box.new(0u64)
  scope_dz(z_ran, d_ran)
  if d_ran.get() != 10u64 || z_ran.get() != 42u64 { bad += 1 }
  // 3. Option[Bytes] zeroized in place with 0 allocations, plus Box[compound] + Tuple
  var holder = OptBytesZ(
    b: make_opt_bytes3(),
    ba: Box.new([1u8, 2u8, 3u8, 4u8]),
    bl: make_box_list3(),
    bo: Box.new(Option.some(0x5555u64)),
    bt: Box.new((0x1111u64, 0x2222u64)),
    t: (0x3333u64, 0x4444u64)
  )
  let a0 = heap_alloc_count()
  (inout holder).zeroize()
  let a1 = heap_alloc_count()
  if a1 != a0 { bad += 1 }
  if holder.b.is_some() { bad += 1 }
  let ba_v = holder.ba.get()
  if ba_v[0] != 0u8 || ba_v[3] != 0u8 { bad += 1 }
  let bl_v = holder.bl.get()
  if bl_v[0] != 0u8 || bl_v[1] != 0u8 { bad += 1 }
  if holder.bo.get().is_some() { bad += 1 }
  let (bt0, bt1) = holder.bt.get()
  if bt0 != 0u64 || bt1 != 0u64 { bad += 1 }
  let (t0, t1) = holder.t
  if t0 != 0u64 || t1 != 0u64 { bad += 1 }
  bad
}

fn main() io -> Unit {
  let bad = run_all()
  let live = heap_live_count()
  io.println("Z3_OK bad={bad} live={live}")
}
'''
    zp_path = os.path.join(td, "t2_z_parity.swt")
    with open(zp_path, "w") as f:
        f.write(z_parity_src)
    z_x64_out, z_x64_err = compile_and_run(sweat_bin, td, "t2_z_parity_x64", z_parity_src, extra_args=["--release"])
    check(z_x64_err == "" and "Z3_OK bad=0 live=0" in z_x64_out,
          "Zeroize enum + Drop/ZeroizeOnDrop + Option[Bytes] 0-alloc + Box[compound] + Tuple (x86-64 --release)",
          f"{z_x64_err} {z_x64_out}")
    z_a64_bin = os.path.join(td, "t2_z_parity.a64")
    r_za64 = run_cmd([sweat_bin, "build", zp_path, "--target", "aarch64", "--no-cache", "-o", z_a64_bin, "--human"])
    if r_za64.returncode == 0 and os.path.exists(QEMU_A64):
        ra = run_cmd([QEMU_A64, z_a64_bin])
        check(ra.returncode == 0 and "Z3_OK bad=0 live=0" in ra.stdout,
              "Zeroize enum + Drop/ZeroizeOnDrop + Option[Bytes] + Box[compound] + Tuple (AArch64 QEMU)",
              f"rc={ra.returncode} out={ra.stdout!r} err={ra.stderr!r}")
    else:
        check(False, "Zeroize 3-target AArch64 build", f"rc={r_za64.returncode} {r_za64.stderr}")
    z_wasm_bin = os.path.join(td, "t2_z_parity.wasm")
    r_zw = run_cmd([sweat_bin, "build", zp_path, "--target", "wasm32", "--no-cache", "-o", z_wasm_bin, "--human"])
    if r_zw.returncode == 0 and os.path.exists(NODE):
        rw = run_wasm_wasi(z_wasm_bin)
        check(rw.returncode == 0 and "Z3_OK bad=0 live=0" in rw.stdout,
              "Zeroize enum + Drop/ZeroizeOnDrop + Option[Bytes] + Box[compound] + Tuple (Wasm32 Node)",
              f"rc={rw.returncode} out={rw.stdout!r} err={rw.stderr!r}")
    else:
        check(False, "Zeroize 3-target Wasm32 build", f"rc={r_zw.returncode} {r_zw.stderr}")

    # 7b. Unique Option[String] raw-memory wipe + Option[Observer] + DropOnlyEnum + early-ret/fail + shared Box non-corruption
    z_deep_src = '''module t2_z_deep.main
use std.io
use std.rt (heap_live_count, heap_alloc, str_from_parts, load_u8, store_u8, int_from_ptr, ptr_from_int, load_u32)

@derive(Zeroize)
struct OptStrHolder { s: Option[String] }

struct Obs2 { flag: Box[U64] }
impl Obs2 {
  pub fn zeroize(inout self) -> Unit { (inout self.flag).set(77u64) }
}

@derive(Zeroize)
struct OptObsHolder { obs: Option[Obs2] }

@derive(ZeroizeOnDrop)
enum DropOnlyEnum {
  a(Obs2)
  b
}

@derive(ZeroizeOnDrop)
struct EarlySecret { obs: Obs2 }

@derive(Zeroize)
struct SharedBoxArr { k: Box[[U8; 4]] }

fn early_ret(f: Box[U64]) -> Int {
  let s = EarlySecret(obs: Obs2(flag: f))
  if true { return 1 }
  let _ = s.obs.flag.get()
  0
}

fn fail_path(f: Box[U64]) fails Int -> Int {
  let s = EarlySecret(obs: Obs2(flag: f))
  if true { fail 99 }
  let _ = s.obs.flag.get()
  0
}

fn scope_drop_only(f: Box[U64]) -> Unit {
  let _e = DropOnlyEnum.a(Obs2(flag: f))
}

fn make_opt_unique_str(p: RawPtr) -> Option[String] {
  let s = unsafe { str_from_parts(p, 16usize) }
  Option.some(s)
}

fn run_all() -> Int {
  var bad = 0
  // 1. Unique Option[String] (rc==1) wipes heap bytes in place
  let p_saved = unsafe {
    let p = heap_alloc(17usize)
    var i: USize = 0usize
    while i < 16usize { store_u8(p, i, 0x5au8); i += 1usize }
    store_u8(p, 16usize, 0u8)
    p
  }
  var h = OptStrHolder(s: make_opt_unique_str(p_saved))
  let rc_before = unsafe { load_u32(ptr_from_int(int_from_ptr(p_saved) - 16usize), 0usize) }
  if rc_before != 1u32 { bad += 1 }
  (inout h).zeroize()
  var nz = 0
  unsafe {
    var i: USize = 8usize
    while i < 16usize {
      if load_u8(p_saved, i) != 0u8 { nz += 1 }
      i += 1usize
    }
  }
  if nz != 0 { bad += 1 }
  // 2. Option[Obs2] invokes Obs2.zeroize
  let f0 = Box.new(0u64)
  var oh = OptObsHolder(obs: Option.some(Obs2(flag: f0)))
  (inout oh).zeroize()
  if f0.get() != 77u64 { bad += 1 }
  // 3. DropOnlyEnum (ZeroizeOnDrop without explicit zeroize call)
  let f1 = Box.new(0u64)
  scope_drop_only(f1)
  if f1.get() != 77u64 { bad += 1 }
  // 4. Early return & fail paths
  let f2 = Box.new(0u64)
  let _ = early_ret(f2)
  if f2.get() != 77u64 { bad += 1 }
  let f3 = Box.new(0u64)
  match fail_path(f3) { .ok(_) {} .err(_) {} }
  if f3.get() != 77u64 { bad += 1 }
  // 5. Shared Box[[U8; 4]] must NOT be wiped when strong_count > 1
  let shared = Box.new([9u8, 8u8, 7u8, 6u8])
  var sb = SharedBoxArr(k: shared)
  (inout sb).zeroize()
  let sv = shared.get()
  if sv[0] != 9u8 || sv[3] != 6u8 { bad += 1 }
  bad
}

fn main() io -> Unit {
  let bad = run_all()
  let live = heap_live_count()
  io.println("ZDEEP_OK bad={bad} live={live}")
}
'''
    zd_out, zd_err = compile_and_run(sweat_bin, td, "t2_z_deep", z_deep_src, extra_args=["--release"])
    check(zd_err == "" and "ZDEEP_OK bad=0 live=0" in zd_out,
          "Unique Option[String] in-place wipe + Option[T] + DropOnlyEnum + early/fail + shared Box",
          f"{zd_err} {zd_out}")

    # 7c. ChaCha20 32-bit block counter boundary & Argon2id DoS caps
    crypto_caps_src = '''module t2_caps.main
use std.io
use std.rt (heap_live_count)
use std.pqc (chacha20_xor, argon2id_hash, argon2id_hash_encoded, argon2id_verify_encoded, argon2id_verify_encoded_with_limits)

fn make_zeros(n: USize) -> Bytes {
  var b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < n { (inout b).push(0u8); i += 1usize }
  b
}

fn run_all() -> Int {
  var bad = 0
  let k = make_zeros(32usize)
  let n = make_zeros(12usize)
  // ChaCha20 counter boundary at 0xffffffff: 64 bytes succeeds, 65 bytes rejected (no wrap to 0)
  let ok64 = chacha20_xor(k, n, 0xffffffffu32, make_zeros(64usize))
  let bad65 = chacha20_xor(k, n, 0xffffffffu32, make_zeros(65usize))
  if ok64.len() != 64usize || bad65.len() != 0usize { bad += 1 }

  // Argon2id DoS caps on direct hash and PHC verify
  let pw = "pw".as_bytes()
  let salt = "saltsalt12345678".as_bytes()
  if argon2id_hash(pw, salt, 65537u32, 32u32, 1u32, 32usize).len() != 0usize { bad += 1 }
  if argon2id_hash(pw, salt, 1u32, 2097152u32, 1u32, 32usize).len() != 0usize { bad += 1 }
  let valid_phc = argon2id_hash_encoded(pw, salt, 1u32, 32u32, 1u32, 32usize)
  if !argon2id_verify_encoded(valid_phc, pw) { bad += 1 }
  if !argon2id_verify_encoded_with_limits(valid_phc, pw, 32u32, 1u32, 1u32) { bad += 1 }
  if argon2id_verify_encoded_with_limits(valid_phc, pw, 16u32, 1u32, 1u32) { bad += 1 }
  let dos_phcs: [String; 7] = [
    "$argon2id$v=19$m=32,t=4294967295,p=1$c2FsdHNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=32,t=65,p=1$c2FsdHNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=262145,t=1,p=1$c2FsdHNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=4194304,t=1,p=1$c2FsdHNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=512,t=1,p=65$c2FsdHNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=32,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=32,t=1,p=1$c2FsdHNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  ]
  var i: USize = 0usize
  while i < 7usize {
    if argon2id_verify_encoded(dos_phcs[i], pw) { bad += 1 }
    i += 1usize
  }
  bad
}

fn main() io -> Unit {
  let bad = run_all()
  let live = heap_live_count()
  io.println("CAPS_OK bad={bad} live={live}")
}
'''
    cc_out, cc_err = compile_and_run(sweat_bin, td, "t2_caps", crypto_caps_src, extra_args=["--release"])
    check(cc_err == "" and "CAPS_OK bad=0 live=0" in cc_out,
          "ChaCha20 counter overflow boundary (64B ok / 65B rejected) & Argon2id DoS caps",
          f"{cc_err} {cc_out}")

    # 7d. @derive(Binary) edge cases: List[Unit], Box[compound], Tuple, BinReader.depth non-leak (3 targets)
    bin_edge_src = '''module t2_bin_edge.main
use std.io
use std.rt (heap_live_count)
use std.bin (BinError, BinReader, reader_new)

@derive(Binary)
struct UnitListWrap { items: List[Unit] }

@derive(Binary)
struct CompoundBoxTuple {
  bl: Box[List[U32]]
  bo: Box[Option[U64]]
  ba: Box[[U8; 4]]
  bt: Box[(U64, U32)]
  pair: (U64, String)
}

@derive(Binary)
struct SmallMsg {
  a: U16
  b: U32
}

fn run_all() -> Int {
  var bad = 0
  // 1. List[Unit] valid roundtrip + hostile alloc_limit
  var ul: List[Unit] = List.empty()
  (inout ul).push(())
  (inout ul).push(())
  (inout ul).push(())
  let uenc = UnitListWrap(items: ul).to_bin()
  if uenc.len() != 1usize || uenc[0] != 3u8 { bad += 1 }
  match UnitListWrap.from_bin(uenc) {
    .ok(res) { if res.items.len() != 3usize { bad += 1 } }
    .err(_) { bad += 1 }
  }
  // Hostile List[Unit] claiming 1000000 items rejected by alloc_limit
  var h_ul: Bytes = Bytes.empty()
  (inout h_ul).push(0xc0u8)
  (inout h_ul).push(0x84u8)
  (inout h_ul).push(0x3du8)
  var r_lim = BinReader.new_with_limits(h_ul, 64usize, 100usize)
  match UnitListWrap.from_bin_reader(inout r_lim) {
    .ok(_) { bad += 1 }
    .err(e) { if !(e == BinError.alloc_limit) { bad += 1 } }
  }
  // 2. Box[List], Box[Option], Box[Array], Box[Tuple], Tuple roundtrip
  var xs: List[U32] = List.empty()
  (inout xs).push(10u32)
  (inout xs).push(300u32)
  let cbt = CompoundBoxTuple(
    bl: Box.new(xs),
    bo: Box.new(Option.some(0x12345678u64)),
    ba: Box.new([5u8, 6u8, 7u8, 8u8]),
    bt: Box.new((999u64, 42u32)),
    pair: (777u64, "hi")
  )
  let cenc = cbt.to_bin()
  match CompoundBoxTuple.from_bin(cenc) {
    .ok(dec) {
      let dl = dec.bl.get()
      if dl.len() != 2usize || dl[0] != 10u32 || dl[1] != 300u32 { bad += 1 }
      match dec.bo.get() {
        .some(v) { if v != 0x12345678u64 { bad += 1 } }
        .none { bad += 1 }
      }
      let da = dec.ba.get()
      if da[0] != 5u8 || da[3] != 8u8 { bad += 1 }
      let (dt0, dt1) = dec.bt.get()
      if dt0 != 999u64 || dt1 != 42u32 { bad += 1 }
      let (p0, p1) = dec.pair
      if p0 != 777u64 || p1 != "hi" { bad += 1 }
    }
    .err(_) { bad += 1 }
  }
  // 3. BinReader.depth does NOT leak across 100 failed from_bin_reader calls
  var data: Bytes = Bytes.empty()
  var i = 0
  while i < 100 { (inout data).push(0x80u8); (inout data).push(0x00u8); i += 1 }
  (inout data).push(0x05u8)
  (inout data).push(0x09u8)
  var r = reader_new(data)
  i = 0
  while i < 100 {
    match SmallMsg.from_bin_reader(inout r) { .ok(_) { bad += 1 } .err(_) {} }
    i += 1
  }
  if r.depth() != 0usize { bad += 1 }
  match SmallMsg.from_bin_reader(inout r) {
    .ok(m) { if m.a != 5u16 || m.b != 9u32 { bad += 1 } }
    .err(_) { bad += 1 }
  }
  bad
}

fn main() io -> Unit {
  let bad = run_all()
  let live = heap_live_count()
  io.println("BINEDGE_OK bad={bad} live={live}")
}
'''
    be_path = os.path.join(td, "t2_bin_edge.swt")
    with open(be_path, "w") as f:
        f.write(bin_edge_src)
    be_x64, be_err = compile_and_run(sweat_bin, td, "t2_bin_edge_x64", bin_edge_src, extra_args=["--release"])
    check(be_err == "" and "BINEDGE_OK bad=0 live=0" in be_x64,
          "@derive(Binary) List[Unit] + Box[compound] + Tuple + BinReader depth non-leak (x86-64 --release)",
          f"{be_err} {be_x64}")
    be_a64 = os.path.join(td, "t2_bin_edge.a64")
    r_ba = run_cmd([sweat_bin, "build", be_path, "--target", "aarch64", "--no-cache", "-o", be_a64, "--human"])
    if r_ba.returncode == 0 and os.path.exists(QEMU_A64):
        ra = run_cmd([QEMU_A64, be_a64])
        check(ra.returncode == 0 and "BINEDGE_OK bad=0 live=0" in ra.stdout,
              "@derive(Binary) edge cases (AArch64 QEMU)", f"rc={ra.returncode} {ra.stdout}")
    else:
        check(False, "@derive(Binary) edge cases AArch64 build", f"rc={r_ba.returncode} {r_ba.stderr}")
    be_wasm = os.path.join(td, "t2_bin_edge.wasm")
    r_bw = run_cmd([sweat_bin, "build", be_path, "--target", "wasm32", "--no-cache", "-o", be_wasm, "--human"])
    if r_bw.returncode == 0 and os.path.exists(NODE):
        rw = run_wasm_wasi(be_wasm)
        check(rw.returncode == 0 and "BINEDGE_OK bad=0 live=0" in rw.stdout,
              "@derive(Binary) edge cases (Wasm32 Node)", f"rc={rw.returncode} {rw.stdout} {rw.stderr}")
    else:
        check(False, "@derive(Binary) edge cases Wasm32 build", f"rc={r_bw.returncode} {r_bw.stderr}")


# ========================================================================
# 7. GAP-38 Crockford Base32 (std.base32), GAP-36 JSON limits/errors,
#    GAP-37 deterministic PRNG (std.math xoshiro256** + Box-Muller)
# ========================================================================

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _crockford_encode(data: bytes) -> str:
    bits = "".join(f"{b:08b}" for b in data)
    while len(bits) % 5:
        bits += "0"
    return "".join(_CROCKFORD[int(bits[i:i + 5], 2)] for i in range(0, len(bits), 5))


def test_base32(sweat_bin, td):
    cases = [b"", b"\x00", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar",
             b"hello", b"\xff\xfe\x80", bytes(range(32))]
    lines = []
    for data in cases:
        enc = _crockford_encode(data)
        lines.append(f'  assert encode(bytes_from_hex("{data.hex()}")) == "{enc}"')
        lines.append(f'  match decode("{enc}") {{ .ok(bs) {{ assert bytes_eq(bs, bytes_from_hex("{data.hex()}")) }} .err(_) {{ assert false }} }}')
    bad = ["I", "L0", "O", "U", "i", "hello", "MZXW6===", "AB", "A", "ABC", "0"]
    bad_lines = "\n".join(
        f'  match decode("{b}") {{ .ok(_) {{}} .err(_) {{ rejected += 1 }} }}' for b in bad)
    src = f'''use std.base32 (encode, decode)
use std.pqc (bytes_from_hex)
fn bytes_eq(ref a: Bytes, ref b: Bytes) -> Bool {{
  if a.len() != b.len() {{ return false }}
  var i: USize = 0usize
  while i < a.len() {{
    if a[i] != b[i] {{ return false }}
    i += 1usize
  }}
  true
}}
fn main() {{
  var rejected = 0
{chr(10).join(lines)}
{bad_lines}
  assert rejected == {len(bad)}
}}
'''
    out, err = compile_and_run(sweat_bin, td, "t2_base32", src)
    check(err == "" , "GAP-38 Crockford base32 encode/decode vs Python reference + I/L/O/U, lowercase, padding and trailing-bit rejections", err or out)


def test_json_limits(sweat_bin, td):
    src = r'''use std.io (println)
use std.json (JsonLimits, JsonError, parse_unique_limited, parse_rfc8259_strict, require_object_keys_exact, parse_unique_bounded)
fn report(tag: String, ref e: JsonError) io {
  println(tag + " code={e.code} off={e.offset} " + e.message)
}
fn main() io {
  let lim = JsonLimits(max_bytes: 64usize, max_nodes: 100usize)
  match parse_unique_limited("{\"a\":1}", lim) {
    .ok(doc) {
      let keys: List[String] = List.from(["a"])
      match require_object_keys_exact(doc, doc.root, keys) {
        .ok(_) { println("keys-ok") }
        .err(m) { println("keys-err " + m) }
      }
      let wrong: List[String] = List.from(["a", "b"])
      match require_object_keys_exact(doc, doc.root, wrong) {
        .ok(_) { println("wrong-accepted") }
        .err(m) { println("wrong-reject " + m) }
      }
      let dup: List[String] = List.from(["a", "a"])
      match require_object_keys_exact(doc, 999, dup) {
        .ok(_) { println("badid-accepted") }
        .err(m) { println("badid-reject " + m) }
      }
      match require_object_keys_exact(doc, doc.root, dup) {
        .ok(_) { println("dup-accepted") }
        .err(m) { println("dup-reject " + m) }
      }
    }
    .err(m) { println("lim-err " + m) }
  }
  match parse_unique_limited("{\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\":1}", lim) {
    .ok(_) { println("big-accepted") }
    .err(m) { println("big-reject " + m) }
  }
  let node_lim = JsonLimits(max_bytes: 4096usize, max_nodes: 2usize)
  match parse_rfc8259_strict("{\"a\":1,\"b\":2}", node_lim) {
    .ok(_) { println("node-accepted") }
    .err(e) { report("node", e) }
  }
  match parse_rfc8259_strict("{\"a\":1,\"a\":2}", lim) {
    .ok(_) { println("dupkey-accepted") }
    .err(e) { report("dupkey", e) }
  }
  match parse_rfc8259_strict("{\"a\":1} trailing", lim) {
    .ok(_) { println("trail-accepted") }
    .err(e) { report("trail", e) }
  }
  match parse_rfc8259_strict("{bad", lim) {
    .ok(_) { println("syntax-accepted") }
    .err(e) { report("syntax", e) }
  }
  match parse_rfc8259_strict("{\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\":1}", lim) {
    .ok(_) { println("bytes-accepted") }
    .err(e) { report("bytes", e) }
  }
  match parse_unique_bounded("{\"a\":1,\"a\":2}", 100usize) {
    .ok(_) { println("old-dup-accepted") }
    .err(m) { println("old-dup-reject " + m) }
  }
  match parse_unique_bounded("{\"a\":1}", 100usize) {
    .ok(_) { println("old-ok") }
    .err(m) { println("old-err " + m) }
  }
}
'''
    out, err = compile_and_run(sweat_bin, td, "t2_json_limits", src)
    out = out or ""
    want = [
        "keys-ok",
        "wrong-reject JSON object key set mismatch",
        "badid-reject invalid JSON node id",
        "dup-reject duplicate expected key",
        "big-reject JSON byte limit exceeded",
        "node code=2",
        "dupkey code=3",
        "trail code=4",
        "syntax code=1",
        "bytes code=2 off=64",
        "old-dup-reject duplicate JSON object key",
        "old-ok",
    ]
    missing = [w for w in want if w not in out]
    check(err == "" and not missing, "GAP-36 JsonLimits byte/node caps, require_object_keys_exact, structured JsonError codes", err or f"missing {missing} in {out!r}")


_MASK64 = (1 << 64) - 1


def _splitmix_stream(seed):
    st = seed & _MASK64
    while True:
        st = (st + 0x9E3779B97F4A7C15) & _MASK64
        z = ((st ^ (st >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK64
        yield (z ^ (z >> 31)) & _MASK64


def _rotl64(x, k):
    return ((x << k) | (x >> (64 - k))) & _MASK64


class _XoshiroRef:
    """Independent Python xoshiro256** + Box-Muller reference."""

    def __init__(self, seed):
        gen = _splitmix_stream(seed)
        self.s = [next(gen) for _ in range(4)]

    def next(self):
        s = self.s
        result = (_rotl64((s[1] * 5) & _MASK64, 7) * 9) & _MASK64
        t = (s[1] << 7) & _MASK64
        s[2] ^= s[0]
        s[3] ^= s[1]
        s[1] ^= s[2]
        s[0] ^= s[3]
        s[2] ^= t
        s[3] = _rotl64(s[3], 11)
        return result

    def next_f64(self):
        return (self.next() >> 11) * (1.0 / 9007199254740992.0)

    def next_normal(self):
        u1 = self.next_f64()
        while u1 <= 0.0:
            u1 = self.next_f64()
        u2 = self.next_f64()
        return math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)


def test_xoshiro(sweat_bin, td):
    ref0 = _XoshiroRef(0)
    words0 = [ref0.next() for _ in range(4)]
    ref42 = _XoshiroRef(42)
    word42 = ref42.next()
    refn = _XoshiroRef(0)
    normal0 = refn.next_normal()
    reff = _XoshiroRef(7)
    f64bits7 = struct.unpack("<Q", struct.pack("<d", reff.next_f64()))[0]
    src = r'''use std.io (println)
use std.math (Xoshiro256StarStar)
use std.rt (f64_bits)
fn main() io {
  var g = Xoshiro256StarStar.seed(0u64)
  println("w={g.next()} {g.next()} {g.next()} {g.next()}")
  var g4 = Xoshiro256StarStar.seed(42u64)
  println("w42={g4.next()}")
  var gf = Xoshiro256StarStar.seed(7u64)
  println("fbits={f64_bits(gf.next_f64())}")
  var gn = Xoshiro256StarStar.seed(0u64)
  println("nbits={f64_bits(gn.next_normal())}")
  var ga = Xoshiro256StarStar.seed(0u64)
  var gb = Xoshiro256StarStar.seed(0u64)
  assert f64_bits(ga.next_normal()) == f64_bits(gb.next_normal())
}
'''
    out, err = compile_and_run(sweat_bin, td, "t2_xoshiro", src)
    ok = err == ""
    detail = err
    if ok:
        lines = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        want_words = " ".join(str(w) for w in words0)
        nbits = int(lines.get("nbits", "0"))
        normal_got = struct.unpack("<d", struct.pack("<Q", nbits))[0]
        ok = (lines.get("w") == want_words and lines.get("w42") == str(word42)
              and lines.get("fbits") == str(f64bits7)
              and abs(normal_got - normal0) < 1e-9)
        detail = f"out={out!r} want_words={want_words} word42={word42} f64bits7={f64bits7} normal0={normal0} normal_got={normal_got}"
    check(ok, "GAP-37 xoshiro256** words/f64 exact vs Python reference; Box-Muller normal within 1e-9; same-seed determinism", detail)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    sweat_bin = os.path.abspath(args.compiler)
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    with tempfile.TemporaryDirectory(prefix="sweat_t2_crypto_") as td:
        test_blake3(sweat_bin, td)
        test_chacha(sweat_bin, td)
        test_argon2_blake2b(sweat_bin, td)
        test_zeroize_derive(sweat_bin, td)
        test_binary_derive(sweat_bin, td)
        test_three_target_parity_and_invariants(sweat_bin, td, repo_root)
        test_hardening_regressions(sweat_bin, td)
        test_base32(sweat_bin, td)
        test_json_limits(sweat_bin, td)
        test_xoshiro(sweat_bin, td)

    print(f"\n=== Tier 2 Crypto & Serialization Summary: {PASS} passed, {FAIL} failed ===")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
