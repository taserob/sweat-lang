#!/usr/bin/env python3
"""End-to-end verification suite for Sweat GPU Compute (`packages/sweat-gpu`) & Local AI Tensors (`packages/tensor`).

Covers:
  1. Static checks, strict security lints (0 warnings on `packages/tensor`), strict `@forbid(unsafe)`
     safety audit, leak-checked unit tests (`--check-leaks --report-allocs`), and `apps/sgpu` compatibility.
  2. Pure-Sweat typed SPIR-V 1.3 compute builder (`SpirvBuilder`):
     - All 10 built-in generated kernels (vec_add, vec_mul, vec_fma, tiled shared-memory GEMM,
       quantized Q8_0 matvec, Softmax, RMSNorm, ReLU, SiLU, GELU) + custom user shader
     - Validated via BOTH Sweat's `reflect_spirv`/`validate_shader_module` AND Khronos `spirv-val --target-env vulkan1.3`
     - Executed on BOTH deterministic CPU SPIR-V 1.3 VM (`mock`) AND live headless Vulkan 1.3 (if available)
     - Multi-pass & diamond `ComputeGraph` DAG hazard analysis (RAW/WAR/WAW), coalesced barriers,
       timeline semaphore schedule, and BLAKE3 pipeline cache verification
     - Exact numerical parity against Python/NumPy (< 1e-4) and exact mock == Vulkan parity
  3. Zero-libc Safetensors & GGUF v2/v3 binary readers:
     - Python-generated multi-dtype Safetensors (`F32`/`F16`/`I8`/`U8`) + 11 malformed/overflow/duplicate-key fuzz cases
     - Python-generated GGUF v2 & v3 files covering all 13 metadata types, custom alignment,
       and `F32`/`F16`/`Q8_0`/`Q4_0` tensors + 14 malformed/DoS/overflow fuzz cases
  4. High-performance SIMD + `TaskPool` multi-core GEMM & `Q8_0`/`Q4_0` quantized kernels:
     - Exact NumPy parity (< 1e-4) for F32 GEMM (`naive`, `f32x8`, `simd`, `TaskPool` multi-core) and Q8_0/Q4_0
     - Measured release-mode 512x512 GFLOP/s, SIMD speedup vs naive, and multi-core `TaskPool` speedup
  5. Full 2-layer Llama-style Transformer loaded from a real Python-generated GGUF v3 file:
     - Multi-token forward pass with GQA + RoPE + KV-cache + SwiGLU FFN (`F32` exact + `Q8_0`/`Q4_0` quantized)
     - Exact numerical parity against Python/NumPy reference (< 1e-4 across all logits), deterministic sampling,
       zero-libc static PIE check (0 PT_INTERP), and 0 memory leaks (`heap_live_count` verified)!
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent


def resolve_compiler(explicit: str | None = None) -> Path:
    if explicit:
        p = Path(explicit).resolve()
        if p.is_file():
            return p
    local = ROOT / "build" / "sweat-stage2"
    if local.is_file():
        return local
    # Fallback for git worktrees: look in common git repo root
    proc = subprocess.run(
        ["git", "rev-parse", "--git-common-dir"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        common = Path(proc.stdout.strip())
        if not common.is_absolute():
            common = (ROOT / common).resolve()
        cand = common.parent / "build" / "sweat-stage2"
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"could not locate sweat-stage2 compiler (checked {local})")


def run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
    timeout: int = 180,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=cwd or ROOT, text=True, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def check_zero_libc_pie(binary: Path) -> None:
    data = binary.read_bytes()
    assert data[:4] == b"\x7fELF" and data[4] == 2, f"{binary} is not ELF64"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    pt_interp = 0
    rwx = 0
    nx_stack = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        if p_type == 3:
            pt_interp += 1
        if (p_flags & 7) == 7:
            rwx += 1
        if p_type == 0x6474E551:
            nx_stack = (p_flags & 1) == 0
    assert pt_interp == 0, f"expected zero-libc static PIE (0 PT_INTERP), got {pt_interp}"
    assert rwx == 0, f"expected 0 RWX segments, got {rwx}"
    assert nx_stack, "expected NX PT_GNU_STACK"


# =========================================================================
# Python/NumPy Reference Helpers (GGUF, Safetensors, Q8_0, Q4_0, Transformer)
# =========================================================================


def quantize_q8_0_np(arr: np.ndarray) -> bytes:
    flat = np.asarray(arr, dtype=np.float32).reshape(-1)
    assert flat.size % 32 == 0
    out = bytearray()
    for b in range(0, flat.size, 32):
        blk = flat[b : b + 32]
        amax = float(np.max(np.abs(blk)))
        d = np.float16(amax / 127.0)
        df = float(np.float32(d))
        inv = (1.0 / df) if df != 0.0 else 0.0
        out.extend(d.tobytes())
        qs = np.clip(np.floor(blk * inv + 0.5), -127, 127).astype(np.int8)
        out.extend(qs.tobytes())
    return bytes(out)


def dequantize_q8_0_np(raw: bytes, shape: tuple[int, ...]) -> np.ndarray:
    numel = int(np.prod(shape))
    out = np.empty(numel, dtype=np.float32)
    for bi in range(numel // 32):
        off = bi * 34
        d = float(np.frombuffer(raw, dtype=np.float16, count=1, offset=off)[0])
        qs = np.frombuffer(raw, dtype=np.int8, count=32, offset=off + 2).astype(np.float32)
        out[bi * 32 : (bi + 1) * 32] = qs * d
    return out.reshape(shape)


def quantize_q4_0_np(arr: np.ndarray) -> bytes:
    flat = np.asarray(arr, dtype=np.float32).reshape(-1)
    assert flat.size % 32 == 0
    out = bytearray()
    for b in range(0, flat.size, 32):
        blk = flat[b : b + 32]
        idx = int(np.argmax(np.abs(blk)))
        max_val = float(blk[idx])
        d = np.float16(max_val / -8.0)
        df = float(np.float32(d))
        inv = (1.0 / df) if df != 0.0 else 0.0
        out.extend(d.tobytes())
        for j in range(16):
            q0 = max(0, min(15, int(math.floor(float(blk[j]) * inv + 8.5))))
            q1 = max(0, min(15, int(math.floor(float(blk[16 + j]) * inv + 8.5))))
            out.append(q0 | (q1 << 4))
    return bytes(out)


def dequantize_q4_0_np(raw: bytes, shape: tuple[int, ...]) -> np.ndarray:
    numel = int(np.prod(shape))
    out = np.empty(numel, dtype=np.float32)
    for bi in range(numel // 32):
        off = bi * 18
        d = float(np.frombuffer(raw, dtype=np.float16, count=1, offset=off)[0])
        packed = np.frombuffer(raw, dtype=np.uint8, count=16, offset=off + 2)
        lo = (packed & 0x0F).astype(np.int32) - 8
        hi = (packed >> 4).astype(np.int32) - 8
        out[bi * 32 : bi * 32 + 16] = lo.astype(np.float32) * d
        out[bi * 32 + 16 : (bi + 1) * 32] = hi.astype(np.float32) * d
    return out.reshape(shape)


def build_safetensors_bytes(tensors: dict[str, tuple[str, tuple[int, ...], bytes]], meta: dict[str, str] | None = None) -> bytes:
    header: dict[str, object] = {}
    if meta:
        header["__metadata__"] = meta
    payload = bytearray()
    for name, (dtype, shape, raw) in tensors.items():
        start = len(payload)
        payload.extend(raw)
        end = len(payload)
        header[name] = {"dtype": dtype, "shape": list(shape), "data_offsets": [start, end]}
    hdr_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return struct.pack("<Q", len(hdr_bytes)) + hdr_bytes + bytes(payload)


def gguf_pack_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("<Q", len(b)) + b


def gguf_pack_kv(key: str, vtype: int, val: object) -> bytes:
    out = bytearray()
    out.extend(gguf_pack_str(key))
    out.extend(struct.pack("<I", vtype))
    if vtype == 0:
        out.extend(struct.pack("<B", int(val)))
    elif vtype == 1:
        out.extend(struct.pack("<b", int(val)))
    elif vtype == 2:
        out.extend(struct.pack("<H", int(val)))
    elif vtype == 3:
        out.extend(struct.pack("<h", int(val)))
    elif vtype == 4:
        out.extend(struct.pack("<I", int(val)))
    elif vtype == 5:
        out.extend(struct.pack("<i", int(val)))
    elif vtype == 6:
        out.extend(struct.pack("<f", float(val)))
    elif vtype == 7:
        out.extend(struct.pack("<B", 1 if val else 0))
    elif vtype == 8:
        out.extend(gguf_pack_str(str(val)))
    elif vtype == 9:
        elem_type, elems = val  # type: ignore[misc]
        out.extend(struct.pack("<IQ", elem_type, len(elems)))
        for e in elems:
            if elem_type == 8:
                out.extend(gguf_pack_str(str(e)))
            elif elem_type == 4:
                out.extend(struct.pack("<I", int(e)))
            elif elem_type == 5:
                out.extend(struct.pack("<i", int(e)))
            elif elem_type == 6:
                out.extend(struct.pack("<f", float(e)))
            else:
                raise ValueError(f"unsupported array elem type {elem_type}")
    elif vtype == 10:
        out.extend(struct.pack("<Q", int(val)))
    elif vtype == 11:
        out.extend(struct.pack("<q", int(val)))
    elif vtype == 12:
        out.extend(struct.pack("<d", float(val)))
    else:
        raise ValueError(f"unsupported vtype {vtype}")
    return bytes(out)


def build_gguf_bytes(
    version: int,
    kvs: list[tuple[str, int, object]],
    tensors: list[tuple[str, tuple[int, ...], int, bytes]],
    alignment: int = 32,
) -> bytes:
    out = bytearray()
    out.extend(b"GGUF")
    out.extend(struct.pack("<IQQ", version, len(tensors), len(kvs)))
    for k, vt, v in kvs:
        out.extend(gguf_pack_kv(k, vt, v))
    rel_offsets: list[int] = []
    cur_rel = 0
    for name, shape, ggml_type, raw in tensors:
        rem = cur_rel % alignment
        if rem:
            cur_rel += alignment - rem
        rel_offsets.append(cur_rel)
        out.extend(gguf_pack_str(name))
        out.extend(struct.pack("<I", len(shape)))
        # GGUF stores reversed GGML dimensions (ne0 = innermost, ne1 = rows, ...)
        for dim in reversed(shape):
            out.extend(struct.pack("<Q", dim))
        out.extend(struct.pack("<IQ", ggml_type, cur_rel))
        cur_rel += len(raw)
    rem = len(out) % alignment
    if rem:
        out.extend(b"\x00" * (alignment - rem))
    base = len(out)
    for (_, _, _, raw), rel in zip(tensors, rel_offsets):
        want = base + rel
        if len(out) < want:
            out.extend(b"\x00" * (want - len(out)))
        out.extend(raw)
    return bytes(out)


def np_rms_norm(x: np.ndarray, w: np.ndarray, eps: float) -> np.ndarray:
    x64 = x.astype(np.float64)
    inv = 1.0 / np.sqrt(np.mean(x64 * x64, axis=-1, keepdims=True) + eps)
    return (x64 * inv).astype(np.float32) * w.astype(np.float32)


def np_softmax(x: np.ndarray) -> np.ndarray:
    x64 = x.astype(np.float64)
    x64 = x64 - np.max(x64, axis=-1, keepdims=True)
    e = np.exp(x64)
    return (e / np.sum(e, axis=-1, keepdims=True)).astype(np.float32)


def np_silu(x: np.ndarray) -> np.ndarray:
    x32 = x.astype(np.float32)
    return x32 / (1.0 + np.exp(-x32))


def np_gelu_tanh(x: np.ndarray) -> np.ndarray:
    x64 = x.astype(np.float64)
    return (0.5 * x64 * (1.0 + np.tanh(math.sqrt(2.0 / math.pi) * (x64 + 0.044715 * x64**3)))).astype(np.float32)


def np_rope(x: np.ndarray, pos: int, head_dim: int, theta: float) -> np.ndarray:
    n_heads = x.size // head_dim
    out = x.astype(np.float32).copy().reshape(n_heads, head_dim)
    for pair in range(head_dim // 2):
        freq = 1.0 / (theta ** ((2.0 * pair) / head_dim))
        ang = pos * freq
        c, s = np.float32(math.cos(ang)), np.float32(math.sin(ang))
        x0 = out[:, 2 * pair].copy()
        x1 = out[:, 2 * pair + 1].copy()
        out[:, 2 * pair] = x0 * c - x1 * s
        out[:, 2 * pair + 1] = x0 * s + x1 * c
    return out.reshape(-1)


def np_transformer_forward(
    weights: dict[str, np.ndarray],
    cfg: dict[str, object],
    tokens: list[int],
) -> list[np.ndarray]:
    n_layers = int(cfg["n_layers"])
    n_heads = int(cfg["n_heads"])
    n_kv_heads = int(cfg["n_kv_heads"])
    head_dim = int(cfg["head_dim"])
    eps = float(cfg["rms_eps"])
    theta = float(cfg["rope_theta"])
    kv_group = n_heads // n_kv_heads
    k_cache: list[list[np.ndarray]] = [[] for _ in range(n_layers)]
    v_cache: list[list[np.ndarray]] = [[] for _ in range(n_layers)]
    all_logits: list[np.ndarray] = []

    for pos, tok in enumerate(tokens):
        x = weights["token_embd.weight"][tok].astype(np.float32).copy()
        for l in range(n_layers):
            h = np_rms_norm(x, weights[f"blk.{l}.attn_norm.weight"], eps)
            q = weights[f"blk.{l}.attn_q.weight"] @ h
            k = weights[f"blk.{l}.attn_k.weight"] @ h
            v = weights[f"blk.{l}.attn_v.weight"] @ h
            q = np_rope(q, pos, head_dim, theta)
            k = np_rope(k, pos, head_dim, theta)
            k_cache[l].append(k.reshape(n_kv_heads, head_dim))
            v_cache[l].append(v.reshape(n_kv_heads, head_dim))

            attn_out = np.zeros(n_heads * head_dim, dtype=np.float32)
            qh = q.reshape(n_heads, head_dim)
            ks = np.stack(k_cache[l], axis=0)  # [T, n_kv_heads, head_dim]
            vs = np.stack(v_cache[l], axis=0)
            for hi in range(n_heads):
                kvh = hi // kv_group
                scores = (ks[:, kvh, :] @ qh[hi]) / math.sqrt(head_dim)
                probs = np_softmax(scores)
                attn_out[hi * head_dim : (hi + 1) * head_dim] = probs @ vs[:, kvh, :]
            x = x + (weights[f"blk.{l}.attn_output.weight"] @ attn_out)

            h2 = np_rms_norm(x, weights[f"blk.{l}.ffn_norm.weight"], eps)
            gate = np_silu(weights[f"blk.{l}.ffn_gate.weight"] @ h2)
            up = weights[f"blk.{l}.ffn_up.weight"] @ h2
            x = x + (weights[f"blk.{l}.ffn_down.weight"] @ (gate * up))

        normed = np_rms_norm(x, weights["output_norm.weight"], eps)
        logits = weights["output.weight"] @ normed
        all_logits.append(logits.astype(np.float32))
    return all_logits


# =========================================================================
# Test Phases
# =========================================================================


def phase_static_and_unit_tests(sweatc: Path) -> dict[str, int]:
    print("\n=== Phase 1: Static Checks, Lints, Safety Audits & Unit Tests ===")
    # packages/sweat-gpu
    run([str(sweatc), "check", "packages/sweat-gpu", "--human"])
    run([str(sweatc), "check", "packages/sweat-gpu", "--features", "vulkan", "--human"])
    lint_gpu = run([str(sweatc), "lint", "packages/sweat-gpu", "--strict-security", "--json"], check=False)
    diags = [json.loads(line) for line in (lint_gpu.stderr + "\n" + lint_gpu.stdout).splitlines() if line.strip().startswith("{")]
    non_doc_gpu = [d for d in diags if d.get("code") != "L2204"]
    assert len(non_doc_gpu) == 0, f"unexpected sweat-gpu lint diagnostics: {non_doc_gpu[:5]}"
    new_gpu_diags = [
        d for d in diags
        if any(k in (d.get("file") or "") for k in ("spirv_builder.swt", "compute_graph.swt"))
    ]
    assert len(new_gpu_diags) == 0, f"expected 0 lint warnings in spirv_builder/compute_graph, got: {new_gpu_diags[:5]}"

    t_gpu = run([str(sweatc), "test", "packages/sweat-gpu", "--check-leaks", "--report-allocs", "--human"])
    gpu_passed = sum(1 for ln in t_gpu.stdout.splitlines() if ln.startswith("[PASS]"))
    assert gpu_passed >= 17 and "0 failed" in t_gpu.stdout, f"unexpected sweat-gpu test output:\n{t_gpu.stdout}"

    # Verify apps/sgpu backward compatibility (check default + vulkan)
    run([str(sweatc), "check", "apps/sgpu", "--human"])
    run([str(sweatc), "check", "apps/sgpu", "--features", "vulkan", "--human"])

    # packages/tensor — strict zero-warning lint & strict @forbid(unsafe) audit!
    run([str(sweatc), "check", "packages/tensor", "--human"])
    run([str(sweatc), "lint", "packages/tensor", "--strict-security", "--deny-warnings"])
    sa = run([str(sweatc), "safety-audit", "packages/tensor", "--strict"])
    assert "0 safety-boundary finding(s)" in sa.stdout, f"unexpected safety-audit output:\n{sa.stdout}"
    assert "0 trusted assumption(s)" in sa.stdout, f"expected 0 trusted assumptions:\n{sa.stdout}"

    t_ten = run([str(sweatc), "test", "packages/tensor", "--check-leaks", "--report-allocs", "--human"])
    ten_passed = sum(1 for ln in t_ten.stdout.splitlines() if ln.startswith("[PASS]"))
    assert ten_passed >= 7 and "0 failed" in t_ten.stdout, f"unexpected tensor test output:\n{t_ten.stdout}"

    print(f"[PASS] Phase 1: sweat-gpu ({gpu_passed} tests, 0 leaks), apps/sgpu compat OK, tensor ({ten_passed} tests, 0 warnings, 100% @forbid(unsafe), 0 leaks)")
    return {"sweat_gpu_unit": gpu_passed, "tensor_unit": ten_passed}


def phase_spirv_builder_and_compute_graph(sweatc: Path, work: Path) -> dict[str, object]:
    print("\n=== Phase 2: Pure-Sweat SPIR-V 1.3 Builder, spirv-val & Dual-Backend ComputeGraph ===")
    spirv_val = shutil.which("spirv-val")
    pkg = work / "gpu_verify_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(
        json.dumps({
            "name": "gpu_verify",
            "version": "0.1.0",
            "src": "src",
            "dependencies": {
                "sweat_gpu": {"path": str(ROOT / "packages" / "sweat-gpu")},
                "tensor": {"path": str(ROOT / "packages" / "tensor")},
            },
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
        }),
        encoding="utf-8",
    )

    # Pre-build deterministic Q8_0 weights via Python/NumPy so GPU Q8_0 matches NumPy exactly
    rng = np.random.default_rng(2026)
    mat_a = rng.uniform(-1.5, 1.5, size=(11, 13)).astype(np.float32)
    mat_b = rng.uniform(-1.5, 1.5, size=(13, 9)).astype(np.float32)
    mat_c_ref = mat_a @ mat_b

    w_q8_f32 = rng.uniform(-2.0, 2.0, size=(6, 64)).astype(np.float32)
    w_q8_bytes = quantize_q8_0_np(w_q8_f32)
    w_q8_deq = dequantize_q8_0_np(w_q8_bytes, (6, 64))
    x_q8 = rng.uniform(-1.0, 1.0, size=(64,)).astype(np.float32)
    y_q8_ref = w_q8_deq @ x_q8

    v_a = rng.uniform(-2.0, 2.0, size=(16,)).astype(np.float32)
    v_b = rng.uniform(-2.0, 2.0, size=(16,)).astype(np.float32)
    v_w = rng.uniform(0.5, 1.5, size=(16,)).astype(np.float32)
    # 5-pass DAG: (a + b) -> SiLU -> RMSNorm -> Softmax -> GELU
    dag_t1 = v_a + v_b
    dag_t2 = np_silu(dag_t1)
    dag_t3 = np_rms_norm(dag_t2, v_w, 1e-5)
    dag_t4 = np_softmax(dag_t3)
    dag_t5 = np_gelu_tanh(dag_t4)

    (work / "mat_a.bin").write_bytes(mat_a.tobytes())
    (work / "mat_b.bin").write_bytes(mat_b.tobytes())
    (work / "w_q8.bin").write_bytes(w_q8_bytes)
    (work / "x_q8.bin").write_bytes(x_q8.tobytes())
    (work / "v_a.bin").write_bytes(v_a.tobytes())
    (work / "v_b.bin").write_bytes(v_b.tobytes())
    (work / "v_w.bin").write_bytes(v_w.tobytes())

    (pkg / "src" / "main.swt").write_text(
        r'''module gpu_verify.main

@forbid(unsafe)

use std.env (args)
use std.fs (atomic_write_bytes, read_bounded)
use std.io (println)
use std.rt (f32_bits, heap_live_count, zeroed_bytes)
use sweat_gpu (
  ACCESS_SHADER_READ, ACCESS_SHADER_WRITE,
  BufferAccess, BufferBinding, ComputeContext, ComputeGraph, PushFieldSpec,
  SpirvBuilder, SpvType, VkBarrierSpec, VkGpu, VkPassSpec,
  execute_spirv_compute_cpu, f32_list_to_bytes, pack_push_u32s, push_f32_le,
  push_u32_le, reflect_spirv, spv_kernel_gelu, spv_kernel_gemm_tiled,
  spv_kernel_q8_0_matvec, spv_kernel_relu, spv_kernel_rmsnorm,
  spv_kernel_silu, spv_kernel_softmax, spv_kernel_vec_add,
  spv_kernel_vec_fma, spv_kernel_vec_mul, spv_words_to_bytes,
  validate_shader_module, vk_execute_compute_graph, vk_probe_host
)

fn read_bin(path: String) io -> Bytes {
  let s = read_bounded(path, 67108864usize) else panic("read_bounded failed")
  var b = Bytes.with_capacity(s.len())
  b.extend(s)
  b
}

fn build_custom_clamp_sqrt_kernel() fails String -> Bytes {
  var b = SpirvBuilder.new("main", 16u32, 1u32, 1u32)
  let bx = b.add_storage_buffer("x", 0u32, 0u32, SpvType.t_f32, true)
  let bo = b.add_storage_buffer("out", 0u32, 1u32, SpvType.t_f32, false)
  let pc = b.add_push_constants("ClampParams", "pc", List.from([
    PushFieldSpec(name: "n", ty: SpvType.t_u32)
  ]))
  let gid = b.global_id_x()
  let n = b.load_push(pc, 0u32)
  let sc = b.begin_if(b.ult(gid, n))
  let v = b.load_buf(bx, gid)
  let cl = b.fclamp(v, b.const_f32(0.0f32), b.const_f32(16.0f32))
  b.store_buf(bo, gid, b.sqrt(cl))
  b.end_if(sc)
  b.build_bytes()?
}

fn run_suite(inout ctx: ComputeContext, work_dir: String, tag: String) io -> Unit {
  let k_add = spv_kernel_vec_add(64u32) else panic("add")
  let k_mul = spv_kernel_vec_mul(64u32) else panic("mul")
  let k_fma = spv_kernel_vec_fma(64u32) else panic("fma")
  let k_gemm = spv_kernel_gemm_tiled(4u32) else panic("gemm")
  let k_q8 = spv_kernel_q8_0_matvec(32u32) else panic("q8")
  let k_sm = spv_kernel_softmax(16u32) else panic("sm")
  let k_rms = spv_kernel_rmsnorm(16u32) else panic("rms")
  let k_relu = spv_kernel_relu(64u32) else panic("relu")
  let k_silu = spv_kernel_silu(64u32) else panic("silu")
  let k_gelu = spv_kernel_gelu(64u32) else panic("gelu")
  let k_custom = build_custom_clamp_sqrt_kernel() else panic("custom")

  if tag == "mock" {
    let names = List.from([
      "vec_add", "vec_mul", "vec_fma", "gemm_tiled", "q8_0_matvec",
      "softmax", "rmsnorm", "relu", "silu", "gelu", "custom_clamp_sqrt"
    ])
    let mods = List.from([k_add, k_mul, k_fma, k_gemm, k_q8, k_sm, k_rms, k_relu, k_silu, k_gelu, k_custom])
    var i = 0usize
    while i < mods.len() {
      let info = reflect_spirv(mods[i]) else panic("reflect")
      assert info.version_major == 1u32 && info.version_minor == 3u32
      assert validate_shader_module(info).len() == 0usize
      let _ = atomic_write_bytes("{work_dir}/{names[i]}.spv", mods[i]) else panic("write spv")
      i += 1usize
    }
  }

  let p_add = ctx.register_pipeline(k_add) else panic("reg add")
  let p_add_hit = ctx.register_pipeline(k_add) else panic("reg add hit")
  assert p_add.id == p_add_hit.id && ctx.pipeline_cache_hits >= 1u64
  let p_gemm = ctx.register_pipeline(k_gemm) else panic("reg gemm")
  let p_q8 = ctx.register_pipeline(k_q8) else panic("reg q8")
  let p_sm = ctx.register_pipeline(k_sm) else panic("reg sm")
  let p_rms = ctx.register_pipeline(k_rms) else panic("reg rms")
  let p_silu = ctx.register_pipeline(k_silu) else panic("reg silu")
  let p_relu = ctx.register_pipeline(k_relu) else panic("reg relu")
  let p_gelu = ctx.register_pipeline(k_gelu) else panic("reg gelu")
  let p_custom = ctx.register_pipeline(k_custom) else panic("reg custom")

  // 1. Tiled GEMM 11x13 @ 13x9
  let ma_raw = read_bin("{work_dir}/mat_a.bin")
  let mb_raw = read_bin("{work_dir}/mat_b.bin")
  let ba = ctx.upload_bytes(ma_raw)
  let bb = ctx.upload_bytes(mb_raw)
  let bc = ctx.alloc_f32(99usize) else panic("alloc c")
  let _ = ctx.dispatch_2d(p_gemm, List.from([
    BufferBinding(binding: 0u32, buffer: ba, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: bb, access: BufferAccess.read),
    BufferBinding(binding: 2u32, buffer: bc, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([11u32, 9u32, 13u32])), 9u32, 11u32) else panic("gemm")
  let c_out = ctx.download_bytes(bc) else panic("dl c")
  let _ = atomic_write_bytes("{work_dir}/gemm_{tag}.bin", c_out) else panic("wc")

  // 2. Q8_0 MatVec 6x64
  let wq_raw = read_bin("{work_dir}/w_q8.bin")
  let xq_raw = read_bin("{work_dir}/x_q8.bin")
  let bwq = ctx.upload_bytes(wq_raw)
  let bxq = ctx.upload_bytes(xq_raw)
  let byq = ctx.alloc_f32(6usize) else panic("alloc yq")
  let _ = ctx.dispatch_1d(p_q8, List.from([
    BufferBinding(binding: 0u32, buffer: bwq, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: bxq, access: BufferAccess.read),
    BufferBinding(binding: 2u32, buffer: byq, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([6u32, 64u32])), 6u32) else panic("q8")
  let yq_out = ctx.download_bytes(byq) else panic("dl yq")
  let _ = atomic_write_bytes("{work_dir}/q8_{tag}.bin", yq_out) else panic("wyq")

  // 3. 5-pass ComputeGraph DAG: (v_a + v_b) -> SiLU -> RMSNorm -> Softmax -> GELU
  let va_raw = read_bin("{work_dir}/v_a.bin")
  let vb_raw = read_bin("{work_dir}/v_b.bin")
  let vw_raw = read_bin("{work_dir}/v_w.bin")
  let bva = ctx.upload_bytes(va_raw)
  let bvb = ctx.upload_bytes(vb_raw)
  let bvw = ctx.upload_bytes(vw_raw)
  let t1 = ctx.alloc_f32(16usize) else panic("alloc t1")
  let t2 = ctx.alloc_f32(16usize) else panic("alloc t2")
  let t3 = ctx.alloc_f32(16usize) else panic("alloc t3")
  let t4 = ctx.alloc_f32(16usize) else panic("alloc t4")
  let t5 = ctx.alloc_f32(16usize) else panic("alloc t5")
  var rms_pc = Bytes.empty()
  push_u32_le(inout rms_pc, 1u32)
  push_u32_le(inout rms_pc, 16u32)
  push_f32_le(inout rms_pc, 1.0e-5f32)

  var g = ComputeGraph.new()
  let _ = g.add_pass_1d("add", p_add, List.from([
    BufferBinding(binding: 0u32, buffer: bva, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: bvb, access: BufferAccess.read),
    BufferBinding(binding: 2u32, buffer: t1, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([16u32])), 16u32) else panic("p1")
  let _ = g.add_pass_1d("silu", p_silu, List.from([
    BufferBinding(binding: 0u32, buffer: t1, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: t2, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([16u32])), 16u32) else panic("p2")
  let _ = g.add_pass("rmsnorm", p_rms, List.from([
    BufferBinding(binding: 0u32, buffer: t2, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: bvw, access: BufferAccess.read),
    BufferBinding(binding: 2u32, buffer: t3, access: BufferAccess.write)
  ]), rms_pc, 1u32, 1u32, 1u32) else panic("p3")
  let _ = g.add_pass("softmax", p_sm, List.from([
    BufferBinding(binding: 0u32, buffer: t3, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: t4, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([1u32, 16u32])), 1u32, 1u32, 1u32) else panic("p4")
  let _ = g.add_pass_1d("gelu", p_gelu, List.from([
    BufferBinding(binding: 0u32, buffer: t4, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: t5, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([16u32])), 16u32) else panic("p5")
  let rep = ctx.execute_graph(g) else panic("exec dag")
  assert rep.passes_executed == 5usize && rep.waves == 5usize && rep.barriers_inserted == 4usize && rep.raw_hazards == 4usize
  let dag_out = ctx.download_bytes(t5) else panic("dl t5")
  let _ = atomic_write_bytes("{work_dir}/dag_{tag}.bin", dag_out) else panic("wdag")

  // 4. Custom user SpirvBuilder kernel: sqrt(clamp(x, 0, 16))
  let cin = ctx.upload_f32(List.from([-4.0f32, 0.0f32, 9.0f32, 25.0f32]))
  let cout = ctx.alloc_f32(4usize) else panic("alloc cout")
  let _ = ctx.dispatch_1d(p_custom, List.from([
    BufferBinding(binding: 0u32, buffer: cin, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: cout, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([4u32])), 4u32) else panic("custom")
  let cres = ctx.download_f32(cout) else panic("dl custom")
  let _ = atomic_write_bytes("{work_dir}/custom_{tag}.bin", f32_list_to_bytes(cres)) else panic("wcus")

  // 5. Audit hardening regressions (#12, #13, #15)
  verify_gpu_hardening(inout ctx, p_relu, k_relu, cin, cout)

  let _ = f32_bits(0.0f32)
  println("SUITE_OK tag={tag} backend={ctx.backend()} dev={ctx.device_name()} waves={rep.waves} barriers={rep.barriers_inserted} cache_hits={ctx.pipeline_cache_hits} elapsed_ns={rep.elapsed_ns}")
}

fn verify_gpu_hardening(
  inout ctx: ComputeContext,
  p_relu: sweat_gpu.PipelineHandle,
  ref k_relu: Bytes,
  cin: sweat_gpu.BufferId,
  cout: sweat_gpu.BufferId
) io -> Unit {
  // #12: SPIR-V CPU VM rejects out-of-bound IDs, OOB binding_buffers, mismatched slot/buf lens,
  //      4 GiB workgroup OOM bomb, and excessive total workgroups.
  var vm_bufs: List[Bytes] = List.from([zeroed_bytes(16usize)])
  // (a) ID >= bound (OpIAdd %1 %999 %1 %1 with id_bound = 8)
  let bad_id_spv = spv_words_to_bytes(List.from([
    0x07230203u32, 0x00010300u32, 0u32, 8u32, 0u32,
    (5u32 << 16u32) | 54u32, 1u32, 2u32, 0u32, 1u32,
    (2u32 << 16u32) | 248u32, 3u32,
    (5u32 << 16u32) | 128u32, 1u32, 999u32, 1u32, 1u32,
    (1u32 << 16u32) | 253u32,
    (1u32 << 16u32) | 56u32
  ]))
  assert execute_spirv_compute_cpu(bad_id_spv, inout vm_bufs, List.empty(), List.empty(), Bytes.empty(), 1u32, 1u32, 1u32).is_err()
  // (b) Huge Workgroup array length 0x40000000 (would allocate 4 GiB if uncapped)
  let wg_bomb_spv = spv_words_to_bytes(List.from([
    0x07230203u32, 0x00010300u32, 0u32, 16u32, 0u32,
    (4u32 << 16u32) | 43u32, 1u32, 2u32, 0x40000000u32,
    (4u32 << 16u32) | 28u32, 3u32, 1u32, 2u32,
    (4u32 << 16u32) | 32u32, 4u32, 4u32, 3u32,
    (4u32 << 16u32) | 59u32, 4u32, 5u32, 4u32
  ]))
  assert execute_spirv_compute_cpu(wg_bomb_spv, inout vm_bufs, List.empty(), List.empty(), Bytes.empty(), 1u32, 1u32, 1u32).is_err()
  // (c) Mismatched binding_slots / binding_buffers lengths
  assert execute_spirv_compute_cpu(k_relu, inout vm_bufs, List.from([0u32, 1u32]), List.from([0usize]), Bytes.empty(), 1u32, 1u32, 1u32).is_err()
  // (d) Out-of-bounds buffer index
  assert execute_spirv_compute_cpu(k_relu, inout vm_bufs, List.from([0u32]), List.from([999usize]), Bytes.empty(), 1u32, 1u32, 1u32).is_err()
  // (e) Excessive total workgroups (4,000,000 > MAX_VM_TOTAL_WORKGROUPS)
  assert execute_spirv_compute_cpu(k_relu, inout vm_bufs, List.from([0u32, 1u32]), List.from([0usize, 0usize]), Bytes.empty(), 2000u32, 2000u32, 1u32).is_err()

  // #13: ComputeGraph write -> read_write barrier sets BOTH SHADER_READ & SHADER_WRITE in dst_access
  var grw = ComputeGraph.new()
  let _ = grw.add_pass("w", p_relu, List.from([
    BufferBinding(binding: 0u32, buffer: cin, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: cout, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([4u32])), 1u32, 1u32, 1u32) else panic("grw0")
  let _ = grw.add_pass("rw", p_relu, List.from([
    BufferBinding(binding: 0u32, buffer: cin, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: cout, access: BufferAccess.read_write)
  ]), pack_push_u32s(List.from([4u32])), 1u32, 1u32, 1u32) else panic("grw1")
  let comp = grw.compile() else panic("comp rw")
  assert comp.barriers.len() == 1usize
  assert (comp.barriers[0usize].dst_access & ACCESS_SHADER_READ) != 0u32
  assert (comp.barriers[0usize].dst_access & ACCESS_SHADER_WRITE) != 0u32
  // Duplicate binding slot rejected by add_pass
  var gdup = ComputeGraph.new()
  assert gdup.add_pass("dup", p_relu, List.from([
    BufferBinding(binding: 0u32, buffer: cin, access: BufferAccess.read),
    BufferBinding(binding: 0u32, buffer: cout, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([4u32])), 1u32, 1u32, 1u32).is_err()
  // Oversized push_bytes rejected by execute_graph
  var gpc = ComputeGraph.new()
  let _ = gpc.add_pass("pc_ovf", p_relu, List.from([
    BufferBinding(binding: 0u32, buffer: cin, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: cout, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([4u32, 99u32])), 1u32, 1u32, 1u32) else panic("gpc")
  assert ctx.execute_graph(gpc).is_err()
  // Missing declared shader binding rejected by execute_graph
  var gmiss = ComputeGraph.new()
  let _ = gmiss.add_pass("miss", p_relu, List.from([
    BufferBinding(binding: 0u32, buffer: cin, access: BufferAccess.read)
  ]), pack_push_u32s(List.from([4u32])), 1u32, 1u32, 1u32) else panic("gmiss")
  assert ctx.execute_graph(gmiss).is_err()
  // Extra undeclared binding rejected by execute_graph
  var gext = ComputeGraph.new()
  let _ = gext.add_pass("ext", p_relu, List.from([
    BufferBinding(binding: 0u32, buffer: cin, access: BufferAccess.read),
    BufferBinding(binding: 1u32, buffer: cout, access: BufferAccess.write),
    BufferBinding(binding: 7u32, buffer: cin, access: BufferAccess.read)
  ]), pack_push_u32s(List.from([4u32])), 1u32, 1u32, 1u32) else panic("gext")
  assert ctx.execute_graph(gext).is_err()
  // Write access to readonly shader binding rejected by execute_graph
  var gro = ComputeGraph.new()
  let _ = gro.add_pass("ro_w", p_relu, List.from([
    BufferBinding(binding: 0u32, buffer: cin, access: BufferAccess.write),
    BufferBinding(binding: 1u32, buffer: cout, access: BufferAccess.write)
  ]), pack_push_u32s(List.from([4u32])), 1u32, 1u32, 1u32) else panic("gro")
  assert ctx.execute_graph(gro).is_err()
  // Checked alloc_f32 / alloc_bytes reject overflow & >256 MiB
  assert ctx.alloc_f32((1usize << 62usize) + 1usize).is_err()
  assert ctx.alloc_bytes(300000000usize).is_err()

  // #15: SpirvBuilder rejects unclosed if, unclosed loop, duplicate (set, binding), duplicate/empty push constants
  var b_if = SpirvBuilder.new("main", 1u32, 1u32, 1u32)
  let _ = b_if.begin_if(b_if.const_bool(true))
  assert b_if.build_words().is_err()

  var b_lp = SpirvBuilder.new("main", 1u32, 1u32, 1u32)
  let _ = b_lp.begin_loop()
  assert b_lp.build_words().is_err()

  var b_dup = SpirvBuilder.new("main", 1u32, 1u32, 1u32)
  let _ = b_dup.add_storage_buffer("a", 0u32, 0u32, SpvType.t_f32, true)
  let _ = b_dup.add_storage_buffer("b", 0u32, 0u32, SpvType.t_f32, false)
  assert b_dup.build_words().is_err()

  var b_pc2 = SpirvBuilder.new("main", 1u32, 1u32, 1u32)
  let _ = b_pc2.add_push_constants("P1", "p1", List.from([PushFieldSpec(name: "n", ty: SpvType.t_u32)]))
  let _ = b_pc2.add_push_constants("P2", "p2", List.from([PushFieldSpec(name: "m", ty: SpvType.t_u32)]))
  assert b_pc2.build_words().is_err()

  var b_pce = SpirvBuilder.new("main", 1u32, 1u32, 1u32)
  let _ = b_pce.add_push_constants("PE", "pe", List.empty())
  assert b_pce.build_words().is_err()
}

fn verify_vk_hardening() io -> Unit {
  // #14: Direct live Vulkan vk_execute_compute_graph input validation (no panics!)
  var gpu = VkGpu.init_headless(false) else panic("vk direct init")
  let k_relu = spv_kernel_relu(64u32) else panic("k_relu")
  let bufs = List.from([zeroed_bytes(16usize), zeroed_bytes(16usize)])
  let pc4 = pack_push_u32s(List.from([4u32]))
  // (a) gx == 0
  let p_zero = List.from([VkPassSpec(
    spv_bytes: k_relu, spv_hash: "h", entry_point: "main",
    binding_slots: List.from([0u32, 1u32]), binding_buffers: List.from([0usize, 1usize]),
    push_bytes: pc4, pc_size: 4u32, gx: 0u32, gy: 1u32, gz: 1u32, wave: 0usize
  )])
  assert vk_execute_compute_graph(inout gpu, bufs, p_zero, List.empty(), 1usize).is_err()
  // (b) Mismatched binding_slots / binding_buffers
  let p_mis = List.from([VkPassSpec(
    spv_bytes: k_relu, spv_hash: "h", entry_point: "main",
    binding_slots: List.from([0u32, 1u32]), binding_buffers: List.from([0usize]),
    push_bytes: pc4, pc_size: 4u32, gx: 1u32, gy: 1u32, gz: 1u32, wave: 0usize
  )])
  assert vk_execute_compute_graph(inout gpu, bufs, p_mis, List.empty(), 1usize).is_err()
  // (c) OOB binding_buffers index
  let p_oob = List.from([VkPassSpec(
    spv_bytes: k_relu, spv_hash: "h", entry_point: "main",
    binding_slots: List.from([0u32, 1u32]), binding_buffers: List.from([0usize, 99usize]),
    push_bytes: pc4, pc_size: 4u32, gx: 1u32, gy: 1u32, gz: 1u32, wave: 0usize
  )])
  assert vk_execute_compute_graph(inout gpu, bufs, p_oob, List.empty(), 1usize).is_err()
  // (d) Oversized push_bytes (> pc_size)
  let p_bigpc = List.from([VkPassSpec(
    spv_bytes: k_relu, spv_hash: "h", entry_point: "main",
    binding_slots: List.from([0u32, 1u32]), binding_buffers: List.from([0usize, 1usize]),
    push_bytes: pack_push_u32s(List.from([4u32, 8u32])), pc_size: 4u32, gx: 1u32, gy: 1u32, gz: 1u32, wave: 0usize
  )])
  assert vk_execute_compute_graph(inout gpu, bufs, p_bigpc, List.empty(), 1usize).is_err()
  // (e) OOB barrier buffer_idx
  let p_ok = List.from([VkPassSpec(
    spv_bytes: k_relu, spv_hash: "h", entry_point: "main",
    binding_slots: List.from([0u32, 1u32]), binding_buffers: List.from([0usize, 1usize]),
    push_bytes: pc4, pc_size: 4u32, gx: 1u32, gy: 1u32, gz: 1u32, wave: 0usize
  )])
  let bad_bar = List.from([VkBarrierSpec(
    after_wave: 0usize, buffer_idx: 99usize, src_access: ACCESS_SHADER_WRITE, dst_access: ACCESS_SHADER_READ
  )])
  assert vk_execute_compute_graph(inout gpu, bufs, p_ok, bad_bar, 1usize).is_err()
  // (f) Out-of-range wave >= num_waves
  let p_wave = List.from([VkPassSpec(
    spv_bytes: k_relu, spv_hash: "h", entry_point: "main",
    binding_slots: List.from([0u32, 1u32]), binding_buffers: List.from([0usize, 1usize]),
    push_bytes: pc4, pc_size: 4u32, gx: 1u32, gy: 1u32, gz: 1u32, wave: 5usize
  )])
  assert vk_execute_compute_graph(inout gpu, bufs, p_wave, List.empty(), 1usize).is_err()
  // (g) Overflowing pc_size = 0xffffffffu32 (align_up_4 / max_push_constants_size guard)
  let p_pc_ovf = List.from([VkPassSpec(
    spv_bytes: k_relu, spv_hash: "h", entry_point: "main",
    binding_slots: List.from([0u32, 1u32]), binding_buffers: List.from([0usize, 1usize]),
    push_bytes: pc4, pc_size: 0xffffffffu32, gx: 1u32, gy: 1u32, gz: 1u32, wave: 0usize
  )])
  assert vk_execute_compute_graph(inout gpu, bufs, p_pc_ovf, List.empty(), 1usize).is_err()
  println("VK_HARDENING_OK")
}

fn main() io {
  let av = args()
  let work_dir = av[1usize]
  let mode = av[2usize]
  let live0 = heap_live_count()
  if mode == "mock" {
    var ctx = ComputeContext.init_mock()
    run_suite(inout ctx, work_dir, "mock")
  } else {
    let probe = vk_probe_host()
    if probe.compiled_in && probe.loader_available && !probe.device_name.is_empty() {
      var ctx = ComputeContext.init_vulkan(false) else panic("vk init")
      run_suite(inout ctx, work_dir, "vulkan")
      verify_vk_hardening()
    } else {
      println("VK_SKIPPED reason={probe.error}")
    }
  }
  let _ = live0
}
''',
        encoding="utf-8",
    )

    # 1. Build zero-libc mock runner & verify ELF static PIE invariants!
    bin_mock = work / "gpu_verify_mock"
    run([str(sweatc), "build", str(pkg), "--release", "-o", str(bin_mock)])
    check_zero_libc_pie(bin_mock)
    r_mock = run([str(bin_mock), str(work), "mock"])
    assert "SUITE_OK tag=mock" in r_mock.stdout, r_mock.stdout
    print(" ", r_mock.stdout.strip())

    # 2. Validate ALL 11 generated SPIR-V 1.3 modules with Khronos spirv-val!
    spv_files = sorted(work.glob("*.spv"))
    assert len(spv_files) == 11, f"expected 11 emitted .spv modules, got {len(spv_files)}"
    if spirv_val:
        for spv in spv_files:
            run([spirv_val, "--target-env", "vulkan1.3", str(spv)])
        print(f"  [PASS] spirv-val --target-env vulkan1.3 passed on all {len(spv_files)}/11 pure-Sweat SPIR-V 1.3 modules!")

    # 3. Verify mock SPIR-V VM outputs vs NumPy
    def check_outputs(tag: str) -> None:
        got_c = np.frombuffer((work / f"gemm_{tag}.bin").read_bytes(), dtype=np.float32).reshape(11, 9)
        err_c = float(np.max(np.abs(got_c - mat_c_ref)))
        assert err_c < 1e-4, f"{tag} GEMM max_err={err_c}"

        got_q8 = np.frombuffer((work / f"q8_{tag}.bin").read_bytes(), dtype=np.float32)
        err_q8 = float(np.max(np.abs(got_q8 - y_q8_ref)))
        assert err_q8 < 1e-4, f"{tag} Q8_0 max_err={err_q8}"

        got_dag = np.frombuffer((work / f"dag_{tag}.bin").read_bytes(), dtype=np.float32)
        err_dag = float(np.max(np.abs(got_dag - dag_t5)))
        assert err_dag < 1e-4, f"{tag} 5-pass DAG max_err={err_dag}"

        got_cus = np.frombuffer((work / f"custom_{tag}.bin").read_bytes(), dtype=np.float32)
        ref_cus = np.array([0.0, 0.0, 3.0, 4.0], dtype=np.float32)
        err_cus = float(np.max(np.abs(got_cus - ref_cus)))
        assert err_cus < 1e-5, f"{tag} custom kernel max_err={err_cus}"
        print(f"  [PASS] {tag} NumPy parity: GEMM err={err_c:.2e}, Q8_0 err={err_q8:.2e}, 5-pass DAG err={err_dag:.2e}, custom err={err_cus:.2e}")

    check_outputs("mock")

    # 4. Build & run live Vulkan 1.3 runner (when Linux Vulkan ICD is available)
    vk_ran = False
    bin_vk = work / "gpu_verify_vk"
    run([str(sweatc), "build", str(pkg), "--features", "vulkan", "--link-c", "--release", "-o", str(bin_vk)])
    r_vk = run([str(bin_vk), str(work), "vulkan"])
    if "SUITE_OK tag=vulkan" in r_vk.stdout:
        vk_ran = True
        assert "VK_HARDENING_OK" in r_vk.stdout, r_vk.stdout
        print(" ", r_vk.stdout.strip())
        check_outputs("vulkan")
        # Cross-check mock VM == live Vulkan GPU
        for prefix in ("gemm", "q8", "dag", "custom"):
            a = np.frombuffer((work / f"{prefix}_mock.bin").read_bytes(), dtype=np.float32)
            b = np.frombuffer((work / f"{prefix}_vulkan.bin").read_bytes(), dtype=np.float32)
            diff = float(np.max(np.abs(a - b)))
            assert diff < 1e-4, f"mock vs vulkan mismatch on {prefix}: {diff}"
        print("  [PASS] Deterministic SPIR-V 1.3 VM == Live Hardware Vulkan 1.3 GPU (< 1e-4 across all kernels!)")
    else:
        print("  [INFO] Vulkan hardware unavailable on host:", r_vk.stdout.strip())

    return {"spv_modules_validated": len(spv_files), "spirv_val": bool(spirv_val), "vulkan_live": vk_ran}


def phase_formats_gemm_and_transformer(sweatc: Path, work: Path) -> dict[str, object]:
    print("\n=== Phase 3: Safetensors, GGUF v2/v3, Fuzz Rejections, GEMM Speedup & 2-Layer Transformer Parity ===")
    rng = np.random.default_rng(42)

    # ---- A. Python-generated Safetensors + 11 malformed fuzz files ----
    st_f32 = rng.uniform(-3.0, 3.0, size=(3, 4)).astype(np.float32)
    st_f16 = rng.uniform(-2.0, 2.0, size=(2, 5)).astype(np.float16)
    st_i8 = np.array([-128, -1, 0, 42, 127], dtype=np.int8)
    st_u8 = np.array([0, 1, 128, 255], dtype=np.uint8)
    st_valid = build_safetensors_bytes(
        {
            "w_f32": ("F32", (3, 4), st_f32.tobytes()),
            "w_f16": ("F16", (2, 5), st_f16.tobytes()),
            "w_i8": ("I8", (5,), st_i8.tobytes()),
            "w_u8": ("U8", (4,), st_u8.tobytes()),
        },
        meta={"author": "sweat-test", "format": "pt"},
    )
    (work / "valid.safetensors").write_bytes(st_valid)

    bad_st_cases: dict[str, bytes] = {
        "short": b"\x01\x02\x03",
        "zero_hdr": struct.pack("<Q", 0),
        "ovf_hdr": struct.pack("<Q", (1 << 64) - 1),
        "huge_hdr": struct.pack("<Q", 200_000_000) + b"{}",
        "bad_utf8": struct.pack("<Q", 4) + b"\xff\xfe\xfd\xfc",
        "dup_key": (
            lambda h: struct.pack("<Q", len(h)) + h + b"\x01"
        )(b'{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]},"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}'),
        "neg_dim": (
            lambda h: struct.pack("<Q", len(h)) + h
        )(b'{"a":{"dtype":"U8","shape":[-1],"data_offsets":[0,0]}}'),
        "shape_ovf": (
            lambda h: struct.pack("<Q", len(h)) + h
        )(b'{"a":{"dtype":"F32","shape":[10000000000,10000000000],"data_offsets":[0,4]}}'),
        "inv_off": (
            lambda h: struct.pack("<Q", len(h)) + h + b"\x00" * 16
        )(b'{"a":{"dtype":"U8","shape":[4],"data_offsets":[8,4]}}'),
        "eof_off": (
            lambda h: struct.pack("<Q", len(h)) + h + b"\x00" * 2
        )(b'{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,4]}}'),
        "span_mismatch": (
            lambda h: struct.pack("<Q", len(h)) + h + b"\x00" * 8
        )(b'{"a":{"dtype":"F32","shape":[1],"data_offsets":[0,8]}}'),
        "shape_not_arr": (
            lambda h: struct.pack("<Q", len(h)) + h + b"\x00" * 4
        )(b'{"a":{"dtype":"F32","shape":"bad","data_offsets":[0,4]}}'),
        "entry_not_obj": (
            lambda h: struct.pack("<Q", len(h)) + h
        )(b'{"a":123}'),
        "overlap_off": (
            lambda h: struct.pack("<Q", len(h)) + h + b"\x00" * 12
        )(b'{"a":{"dtype":"U8","shape":[8],"data_offsets":[0,8]},"b":{"dtype":"U8","shape":[8],"data_offsets":[4,12]}}'),
        "nul_key": (
            lambda h: struct.pack("<Q", len(h)) + h + b"\x00"
        )(b'{"a\\u0000b":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}'),
        "nul_meta": (
            lambda h: struct.pack("<Q", len(h)) + h + b"\x00"
        )(b'{"__metadata__":{"k\\u0000v":"x"},"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}'),
        "zero_huge_shape": (
            lambda h: struct.pack("<Q", len(h)) + h
        )(b'{"a":{"dtype":"F32","shape":[0,100000000000,100000000000],"data_offsets":[0,0]}}'),
    }
    bad_st_dir = work / "bad_st"
    bad_st_dir.mkdir()
    for name, raw in bad_st_cases.items():
        (bad_st_dir / f"{name}.st").write_bytes(raw)

    # ---- B. Python-generated GGUF v2 & v3 with ALL 13 metadata types + Q8_0/Q4_0/F16/F32 ----
    g_f32 = rng.uniform(-1.0, 1.0, size=(2, 32)).astype(np.float32)
    g_f16 = rng.uniform(-1.0, 1.0, size=(2, 32)).astype(np.float16)
    g_q8_src = rng.uniform(-1.0, 1.0, size=(2, 32)).astype(np.float32)
    g_q8_raw = quantize_q8_0_np(g_q8_src)
    g_q8_ref = dequantize_q8_0_np(g_q8_raw, (2, 32))
    g_q4_src = rng.uniform(-1.0, 1.0, size=(2, 32)).astype(np.float32)
    g_q4_raw = quantize_q4_0_np(g_q4_src)
    g_q4_ref = dequantize_q4_0_np(g_q4_raw, (2, 32))

    all_kvs: list[tuple[str, int, object]] = [
        ("general.alignment", 4, 64),
        ("t.u8", 0, 200),
        ("t.i8", 1, -42),
        ("t.u16", 2, 50000),
        ("t.i16", 3, -1234),
        ("t.u32", 4, 123456),
        ("t.i32", 5, -98765),
        ("t.f32", 6, 3.25),
        ("t.bool", 7, True),
        ("t.str", 8, "sweat-gguf"),
        ("t.arr_str", 9, (8, ["alpha", "beta", "gamma"])),
        ("t.arr_i32", 9, (5, [-5, 0, 7])),
        ("t.arr_f32", 9, (6, [0.5, 1.5])),
        ("t.u64", 10, 9876543210),
        ("t.i64", 11, -9876543210),
        ("t.f64", 12, 2.718281828),
    ]
    g_tensors = [
        ("t_f32", (2, 32), 0, g_f32.tobytes()),
        ("t_f16", (2, 32), 1, g_f16.tobytes()),
        ("t_q4", (2, 32), 2, g_q4_raw),
        ("t_q8", (2, 32), 8, g_q8_raw),
    ]
    (work / "valid_v2.gguf").write_bytes(build_gguf_bytes(2, all_kvs, g_tensors, alignment=64))
    (work / "valid_v3.gguf").write_bytes(build_gguf_bytes(3, all_kvs, g_tensors, alignment=64))

    bad_gguf_cases: dict[str, bytes] = {
        "short": b"GGUF\x03\x00",
        "bad_magic": b"NOPE" + struct.pack("<IQQ", 3, 0, 0),
        "bad_ver1": b"GGUF" + struct.pack("<IQQ", 1, 0, 0),
        "bad_ver4": b"GGUF" + struct.pack("<IQQ", 4, 0, 0),
        "huge_tc": b"GGUF" + struct.pack("<IQQ", 3, 1 << 50, 0),
        "huge_kc": b"GGUF" + struct.pack("<IQQ", 3, 0, 1 << 50),
        "dup_kv": b"GGUF" + struct.pack("<IQQ", 3, 0, 2) + gguf_pack_kv("k", 4, 1) + gguf_pack_kv("k", 4, 2),
        "bad_bool": b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + gguf_pack_str("b") + struct.pack("<IB", 7, 2),
        "bad_vtype": b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + gguf_pack_str("x") + struct.pack("<I", 99),
        "dos_arr": b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + gguf_pack_str("a") + struct.pack("<IIQ", 9, 0, 1_000_000),
        "bad_align": b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + gguf_pack_kv("general.alignment", 4, 48),
        "bad_utf8": b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + struct.pack("<Q", 2) + b"\xff\xfe",
        "zero_ndims": b"GGUF" + struct.pack("<IQQ", 3, 1, 0) + gguf_pack_str("t") + struct.pack("<I", 0),
        "kv_oom_bomb": b"GGUF" + struct.pack("<IQQ", 3, 0, 500_000),
        "tc_oom_bomb": b"GGUF" + struct.pack("<IQQ", 3, 500_000, 0),
        "trunc_payload": (work / "valid_v3.gguf").read_bytes()[:-16],
        "overlap_off": (
            b"GGUF"
            + struct.pack("<IQQ", 3, 2, 0)
            + gguf_pack_str("a") + struct.pack("<IQIQ", 1, 2, 0, 0)
            + gguf_pack_str("b") + struct.pack("<IQIQ", 1, 2, 0, 0)
            + b"\x00" * 64
        ),
        "misaligned_off": (
            b"GGUF"
            + struct.pack("<IQQ", 3, 1, 0)
            + gguf_pack_str("a") + struct.pack("<IQIQ", 1, 2, 0, 1)
            + b"\x00" * 64
        ),
        "q8_bad_inner": build_gguf_bytes(3, [], [("bad_q8", (2, 16), 8, b"\x00" * 34)], alignment=32),
        "q4_bad_inner": build_gguf_bytes(3, [], [("bad_q4", (2, 16), 2, b"\x00" * 18)], alignment=32),
        "empty_arr_bad_type": (
            b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + gguf_pack_str("ea") + struct.pack("<IIIQ", 9, 9999, 0, 0)
        ),
        "nul_kv_key": b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + gguf_pack_kv("bad\x00key", 4, 1),
        "nul_tensor_name": build_gguf_bytes(3, [], [("bad\x00name", (4,), 0, b"\x00" * 16)], alignment=32),
    }
    bad_gguf_dir = work / "bad_gguf"
    bad_gguf_dir.mkdir()
    for name, raw in bad_gguf_cases.items():
        (bad_gguf_dir / f"{name}.gguf").write_bytes(raw)

    # Synthetic valid GGUF with hostile llama.block_count = 50_000_000 (tests TransformerModel.from_gguf OOM guard #5)
    bad_model_kvs: list[tuple[str, int, object]] = [
        ("general.architecture", 8, "llama"),
        ("llama.vocab_size", 4, 32),
        ("llama.embedding_length", 4, 64),
        ("llama.block_count", 4, 50_000_000),
        ("llama.attention.head_count", 4, 4),
        ("llama.attention.head_count_kv", 4, 2),
        ("llama.feed_forward_length", 4, 96),
        ("llama.context_length", 4, 32),
    ]
    (work / "bad_model_oom.gguf").write_bytes(build_gguf_bytes(3, bad_model_kvs, [], alignment=32))

    # ---- C. Real 2-Layer Llama-style Transformer in GGUF v3 (F32 exact + Q8_0/Q4_0 mixed) ----
    cfg = {
        "vocab_size": 32,
        "dim": 64,
        "hidden_dim": 96,
        "n_layers": 2,
        "n_heads": 4,
        "n_kv_heads": 2,
        "head_dim": 16,
        "max_seq": 32,
        "rms_eps": 1e-5,
        "rope_theta": 10000.0,
    }
    dim = int(cfg["dim"])
    kv_dim = int(cfg["n_kv_heads"]) * int(cfg["head_dim"])
    hidden = int(cfg["hidden_dim"])
    vocab = int(cfg["vocab_size"])

    w_f32: dict[str, np.ndarray] = {
        "token_embd.weight": (rng.standard_normal((vocab, dim)) * 0.2).astype(np.float32),
        "output_norm.weight": rng.uniform(0.8, 1.2, size=(dim,)).astype(np.float32),
        "output.weight": (rng.standard_normal((vocab, dim)) * 0.2).astype(np.float32),
    }
    for l in range(int(cfg["n_layers"])):
        w_f32[f"blk.{l}.attn_norm.weight"] = rng.uniform(0.8, 1.2, size=(dim,)).astype(np.float32)
        w_f32[f"blk.{l}.attn_q.weight"] = (rng.standard_normal((dim, dim)) * 0.15).astype(np.float32)
        w_f32[f"blk.{l}.attn_k.weight"] = (rng.standard_normal((kv_dim, dim)) * 0.15).astype(np.float32)
        w_f32[f"blk.{l}.attn_v.weight"] = (rng.standard_normal((kv_dim, dim)) * 0.15).astype(np.float32)
        w_f32[f"blk.{l}.attn_output.weight"] = (rng.standard_normal((dim, dim)) * 0.15).astype(np.float32)
        w_f32[f"blk.{l}.ffn_norm.weight"] = rng.uniform(0.8, 1.2, size=(dim,)).astype(np.float32)
        w_f32[f"blk.{l}.ffn_gate.weight"] = (rng.standard_normal((hidden, dim)) * 0.15).astype(np.float32)
        w_f32[f"blk.{l}.ffn_up.weight"] = (rng.standard_normal((hidden, dim)) * 0.15).astype(np.float32)
        w_f32[f"blk.{l}.ffn_down.weight"] = (rng.standard_normal((dim, hidden)) * 0.15).astype(np.float32)

    model_kvs: list[tuple[str, int, object]] = [
        ("general.architecture", 8, "llama"),
        ("llama.vocab_size", 4, vocab),
        ("llama.embedding_length", 4, dim),
        ("llama.block_count", 4, int(cfg["n_layers"])),
        ("llama.attention.head_count", 4, int(cfg["n_heads"])),
        ("llama.attention.head_count_kv", 4, int(cfg["n_kv_heads"])),
        ("llama.feed_forward_length", 4, hidden),
        ("llama.context_length", 4, int(cfg["max_seq"])),
        ("llama.attention.layer_norm_rms_epsilon", 6, float(cfg["rms_eps"])),
        ("llama.rope.freq_base", 6, float(cfg["rope_theta"])),
    ]
    model_f32_tensors = [(k, v.shape, 0, v.tobytes()) for k, v in w_f32.items()]
    (work / "tiny_llama_f32.gguf").write_bytes(build_gguf_bytes(3, model_kvs, model_f32_tensors, alignment=32))

    # Also build a quantized GGUF v3 model (Q8_0 attention + Q4_0 FFN + F16 output) & exact dequant reference!
    w_quant_deq: dict[str, np.ndarray] = {}
    model_q_tensors: list[tuple[str, tuple[int, ...], int, bytes]] = []
    for k, v in w_f32.items():
        if "attn_q" in k or "attn_output" in k:
            raw = quantize_q8_0_np(v)
            w_quant_deq[k] = dequantize_q8_0_np(raw, v.shape)
            model_q_tensors.append((k, v.shape, 8, raw))
        elif "ffn_gate" in k or "ffn_up" in k or "ffn_down" in k:
            raw = quantize_q4_0_np(v)
            w_quant_deq[k] = dequantize_q4_0_np(raw, v.shape)
            model_q_tensors.append((k, v.shape, 2, raw))
        elif k == "output.weight":
            f16 = v.astype(np.float16)
            w_quant_deq[k] = f16.astype(np.float32)
            model_q_tensors.append((k, v.shape, 1, f16.tobytes()))
        else:
            w_quant_deq[k] = v
            model_q_tensors.append((k, v.shape, 0, v.tobytes()))
    (work / "tiny_llama_quant.gguf").write_bytes(build_gguf_bytes(3, model_kvs, model_q_tensors, alignment=32))

    prompt_tokens = [3, 17, 5, 29]
    ref_logits_f32 = np_transformer_forward(w_f32, cfg, prompt_tokens)
    ref_logits_quant = np_transformer_forward(w_quant_deq, cfg, prompt_tokens)

    # ---- D. Sweat E2E binary verifying Safetensors, GGUF, Fuzz, GEMM Benchmark, and Transformer ----
    pkg = work / "tensor_verify_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(
        json.dumps({
            "name": "tensor_verify",
            "version": "0.1.0",
            "src": "src",
            "dependencies": {
                "tensor": {"path": str(ROOT / "packages" / "tensor")},
            },
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
        }),
        encoding="utf-8",
    )
    (pkg / "src" / "main.swt").write_text(
        r'''module tensor_verify.main

@forbid(unsafe)

use std.env (args)
use std.fs (atomic_write_bytes, read_bounded)
use std.io (println)
use std.math (abs_f32, is_finite_f32, is_nan_f32)
use std.rt (f32_from_bits, heap_live_count, to_f32, to_f64, to_int, zeroed_bytes)
use std.thread (TaskPool, cpu_count)
use std.time (monotonic_ns)
use tensor (
  DType, GgufFile, KvCache, SafetensorsFile, Tensor, TransformerModel, argmax,
  attention_kv_step, checked_numel, dequantize_q4_0, dequantize_q8_0,
  dot_q4_0_f32, dot_q8_0_f32, layer_norm,
  matmul, matmul_f32x8, matmul_naive, matmul_q4_0, matmul_q8_0,
  matmul_with_pool, matvec_q4_0_with_pool, matvec_q8_0_with_pool,
  push_f32_le, quantize_q4_0, quantize_q8_0, quantize_tensor_q4_0,
  quantize_tensor_q8_0, relu, rms_norm, scaled_dot_product_attention, softmax,
  top_k_sample, top_p_sample
)

fn read_bin(path: String) io -> Bytes {
  let s = read_bounded(path, 67108864usize) else panic("read_bounded failed")
  var b = Bytes.with_capacity(s.len())
  b.extend(s)
  b
}

fn dump_f32s(path: String, ref vals: List[F32]) io -> Unit {
  var b = Bytes.with_capacity(vals.len() * 4usize)
  var i = 0usize
  while i < vals.len() {
    push_f32_le(inout b, vals[i])
    i += 1usize
  }
  let _ = atomic_write_bytes(path, b) else panic("write f32s failed")
}

fn verify_formats(work_dir: String) io -> Unit {
  // 1. Valid Safetensors
  let st_raw = read_bin("{work_dir}/valid.safetensors")
  let sf = SafetensorsFile.parse(st_raw) else panic("parse st")
  assert sf.tensor_count() == 4usize
  assert sf.metadata_get("author").unwrap_or("") == "sweat-test"
  let t_f32 = sf.load_tensor("w_f32") else panic("st f32")
  let t_f16 = sf.load_tensor("w_f16") else panic("st f16")
  let t_i8 = sf.load_tensor("w_i8") else panic("st i8")
  let t_u8 = sf.load_tensor("w_u8") else panic("st u8")
  dump_f32s("{work_dir}/st_f32_out.bin", t_f32.flat_f32() else panic("fl1"))
  dump_f32s("{work_dir}/st_f16_out.bin", t_f16.flat_f32() else panic("fl2"))
  dump_f32s("{work_dir}/st_i8_out.bin", t_i8.flat_f32() else panic("fl3"))
  dump_f32s("{work_dir}/st_u8_out.bin", t_u8.flat_f32() else panic("fl4"))

  // 2. Reject all 17 malformed Safetensors fuzz inputs
  let bad_st = List.from([
    "short", "zero_hdr", "ovf_hdr", "huge_hdr", "bad_utf8",
    "dup_key", "neg_dim", "shape_ovf", "inv_off", "eof_off", "span_mismatch",
    "shape_not_arr", "entry_not_obj", "overlap_off", "nul_key", "nul_meta",
    "zero_huge_shape"
  ])
  for name in bad_st {
    let raw = read_bin("{work_dir}/bad_st/{name}.st")
    assert SafetensorsFile.parse(raw).is_err()
  }

  // 3. Valid GGUF v2 & v3 with all 13 metadata types and F32/F16/Q8_0/Q4_0
  for ver_name in List.from(["valid_v2", "valid_v3"]) {
    let g_raw = read_bin("{work_dir}/{ver_name}.gguf")
    let gf = GgufFile.parse(g_raw) else panic("parse gguf")
    assert gf.alignment == 64usize
    assert (gf.get_meta_u32("t.u8") else panic("u8")) == 200u32
    assert (gf.get_meta_u32("t.u16") else panic("u16")) == 50000u32
    assert (gf.get_meta_u32("t.u32") else panic("u32")) == 123456u32
    assert (gf.get_meta_bool("t.bool") else panic("bool")) == true
    assert (gf.get_meta_str("t.str") else panic("str")) == "sweat-gguf"
    assert abs_f32((gf.get_meta_f32("t.f32") else panic("f32")) - 3.25f32) < 1.0e-6f32
    let gf_f32 = gf.load_tensor("t_f32") else panic("gf32")
    let gf_f16 = gf.load_tensor("t_f16") else panic("gf16")
    let gf_q8 = gf.load_tensor("t_q8") else panic("gq8")
    let gf_q4 = gf.load_tensor("t_q4") else panic("gq4")
    if ver_name == "valid_v3" {
      dump_f32s("{work_dir}/gguf_f32_out.bin", gf_f32.flat_f32() else panic("fl"))
      dump_f32s("{work_dir}/gguf_f16_out.bin", gf_f16.flat_f32() else panic("fl"))
      dump_f32s("{work_dir}/gguf_q8_out.bin", gf_q8.flat_f32() else panic("fl"))
      dump_f32s("{work_dir}/gguf_q4_out.bin", gf_q4.flat_f32() else panic("fl"))
    }
  }

  // 4. Reject all 23 malformed GGUF fuzz inputs
  let bad_g = List.from([
    "short", "bad_magic", "bad_ver1", "bad_ver4", "huge_tc", "huge_kc",
    "dup_kv", "bad_bool", "bad_vtype", "dos_arr", "bad_align", "bad_utf8",
    "zero_ndims", "kv_oom_bomb", "tc_oom_bomb", "trunc_payload",
    "overlap_off", "misaligned_off", "q8_bad_inner", "q4_bad_inner",
    "empty_arr_bad_type", "nul_kv_key", "nul_tensor_name"
  ])
  for name in bad_g {
    let raw = read_bin("{work_dir}/bad_gguf/{name}.gguf")
    assert GgufFile.parse(raw).is_err()
  }
  println("FORMATS_OK bad_st={bad_st.len()} bad_gguf={bad_g.len()}")
}

fn verify_transformer(work_dir: String, model_file: String, out_prefix: String) io -> Unit {
  let raw = read_bin("{work_dir}/{model_file}")
  let gguf = GgufFile.parse(raw) else panic("parse model")
  let model = TransformerModel.from_gguf(gguf) else panic("load model")
  var cache = model.new_kv_cache() else panic("cache")
  let tokens = List.from([3usize, 17usize, 5usize, 29usize])
  var all_logits: List[F32] = List.empty()
  var rng = 777u64
  var pos = 0usize
  while pos < tokens.len() {
    let lg = model.forward_token(tokens[pos], pos, inout cache) else panic("fwd")
    let _ = argmax(lg) else panic("am")
    let _ = top_k_sample(lg, 4usize, 0.8f32, inout rng) else panic("tk")
    let _ = top_p_sample(lg, 0.9f32, 0.8f32, inout rng) else panic("tp")
    all_logits.extend(lg.f32_data)
    pos += 1usize
  }
  dump_f32s("{work_dir}/{out_prefix}_logits.bin", all_logits)
  println("TRANSFORMER_OK model={model_file} seq={cache.seq_len} logits={all_logits.len()}")
}

fn verify_gemm_and_bench() io -> Unit {
  // Quantized matmul + parallel matvec parity
  let qm = 64usize
  let qk = 128usize
  var wv: List[F32] = List.with_capacity(qm * qk)
  for i in 0usize..(qm * qk) { wv.push(to_f32(to_int((i * 19usize + 5usize) % 29usize) - 14) * 0.04f32) }
  var xv: List[F32] = List.with_capacity(qk)
  for i in 0usize..qk { xv.push(to_f32(to_int((i * 7usize + 3usize) % 17usize) - 8) * 0.1f32) }
  let wf = Tensor.from_f32(List.from([qm, qk]), wv) else panic("wf")
  let xt = Tensor.from_f32(List.from([qk]), xv) else panic("xt")
  let x2 = Tensor.from_f32(List.from([1usize, qk]), xv) else panic("x2")
  let wq8 = quantize_tensor_q8_0(wf) else panic("wq8")
  let wq4 = quantize_tensor_q4_0(wf) else panic("wq4")

  let cpus = cpu_count()
  let workers = if cpus >= 16usize { 16usize } else if cpus >= 8usize { 8usize } else if cpus >= 4usize { 4usize } else { 2usize }
  let pool = TaskPool.new(workers)

  let yq8_p = matvec_q8_0_with_pool(wq8, xt, pool, workers) else panic("q8p")
  let yq8_m = matmul_q8_0(x2, wq8) else panic("q8m")
  let yq4_p = matvec_q4_0_with_pool(wq4, xt, pool, workers) else panic("q4p")
  let yq4_m = matmul_q4_0(x2, wq4) else panic("q4m")
  for i in 0usize..qm {
    assert abs_f32(yq8_p.f32_data[i] - yq8_m.f32_data[i]) < 1.0e-5f32
    assert abs_f32(yq4_p.f32_data[i] - yq4_m.f32_data[i]) < 1.0e-5f32
  }

  // 512x512 GEMM Benchmark: naive vs SIMD 1T vs TaskPool multi-core
  let n = 512usize
  var av: List[F32] = List.with_capacity(n * n)
  var bv: List[F32] = List.with_capacity(n * n)
  for i in 0usize..(n * n) {
    av.push(to_f32(to_int((i * 17usize + 3usize) % 29usize) - 14) * 0.05f32)
    bv.push(to_f32(to_int((i * 13usize + 7usize) % 23usize) - 11) * 0.05f32)
  }
  let a = Tensor.from_f32(List.from([n, n]), av) else panic("a")
  let b = Tensor.from_f32(List.from([n, n]), bv) else panic("b")
  let flops = 2.0 * to_f64(to_int(n)) * to_f64(to_int(n)) * to_f64(to_int(n))

  // Also check matmul_f32x8 on 64x64
  let a64 = a.slice_dim(0usize, 0usize, 64usize) else panic("s1")
  let a64b = a64.slice_dim(1usize, 0usize, 64usize) else panic("s2")
  let b64 = b.slice_dim(0usize, 0usize, 64usize) else panic("s3")
  let b64b = b64.slice_dim(1usize, 0usize, 64usize) else panic("s4")
  let c64_n = matmul_naive(a64b, b64b) else panic("c64n")
  let c64_8 = matmul_f32x8(a64b, b64b) else panic("c648")
  for i in 0usize..4096usize {
    assert abs_f32(c64_n.f32_data[i] - c64_8.f32_data[i]) < 1.0e-3f32
  }

  let t0 = monotonic_ns()
  let c_naive = matmul_naive(a, b) else panic("naive")
  let dt_naive = monotonic_ns() - t0
  let gf_naive = flops / to_f64(to_int(dt_naive))

  let _ = matmul(a, b) else panic("w1t")
  var best_1t = 0xffffffffffffffffu64
  var c_1t = c_naive
  for _ in 0usize..3usize {
    let t1 = monotonic_ns()
    c_1t = matmul(a, b) else panic("1t")
    let dt1 = monotonic_ns() - t1
    if dt1 < best_1t { best_1t = dt1 }
  }
  let gf_1t = flops / to_f64(to_int(best_1t))

  let _ = matmul_with_pool(a, b, pool, workers) else panic("wpar")
  var best_par = 0xffffffffffffffffu64
  var c_par = c_1t
  for _ in 0usize..5usize {
    let t2 = monotonic_ns()
    c_par = matmul_with_pool(a, b, pool, workers) else panic("par")
    let dt2 = monotonic_ns() - t2
    if dt2 < best_par { best_par = dt2 }
  }
  pool.shutdown()
  let gf_par = flops / to_f64(to_int(best_par))

  var max_err = 0.0f32
  for i in 0usize..(n * n) {
    let e1 = abs_f32(c_1t.f32_data[i] - c_naive.f32_data[i])
    let e2 = abs_f32(c_par.f32_data[i] - c_naive.f32_data[i])
    if e1 > max_err { max_err = e1 }
    if e2 > max_err { max_err = e2 }
  }
  assert max_err < 1.0e-3f32
  let sp_vs_naive = gf_par / gf_naive
  let sp_mc = gf_par / gf_1t
  println("GEMM_BENCH n={n} workers={workers} naive_gflops={gf_naive} simd1t_gflops={gf_1t} par_gflops={gf_par} vs_naive={sp_vs_naive} mc_speedup={sp_mc} max_err={max_err}")
}

fn verify_tensor_hardening(work_dir: String) io -> Unit {
  // #3: Quantized Q8_0 / Q4_0 innermost dim % 32 == 0 enforced across construction, view, reshape
  assert Tensor.from_raw_bytes(DType.q8_0, List.from([2usize, 16usize]), zeroed_bytes(34usize)).is_err()
  assert Tensor.from_raw_bytes(DType.q4_0, List.from([2usize, 16usize]), zeroed_bytes(18usize)).is_err()
  let q8_ok = Tensor.from_raw_bytes(DType.q8_0, List.from([1usize, 32usize]), zeroed_bytes(34usize)) else panic("q8_ok")
  assert q8_ok.view(List.from([2usize, 16usize])).is_err()
  assert q8_ok.reshape(List.from([2usize, 16usize])).is_err()

  // #5: TransformerModel.from_gguf rejects huge llama.block_count before allocating layers
  let bad_mod_raw = read_bin("{work_dir}/bad_model_oom.gguf")
  let bad_mod_g = GgufFile.parse(bad_mod_raw) else panic("parse bad_model_oom")
  assert TransformerModel.from_gguf(bad_mod_g).is_err()

  // #6: rms_norm / layer_norm reject cols == 0 cleanly (no div-by-zero panic)
  let x0 = Tensor.zeros(List.from([2usize, 0usize])) else panic("x0")
  let w0 = Tensor.zeros(List.from([0usize])) else panic("w0")
  assert rms_norm(x0, w0, 1.0e-5f32).is_err()
  assert layer_norm(x0, w0, w0, 1.0e-5f32).is_err()

  // #7: attention_kv_step rejects mismatched n_kv_heads/head_dim & skipped pos > cache.seq_len
  var kvc = KvCache.new(1usize, 4usize, 2usize, 4usize) else panic("kvc")
  let q8 = Tensor.zeros(List.from([8usize])) else panic("q8")
  let kv8 = Tensor.zeros(List.from([8usize])) else panic("kv8")
  // wrong n_kv_heads (1 vs cache 2)
  assert attention_kv_step(q8, kv8, kv8, inout kvc, 0usize, 0usize, 2usize, 1usize, 4usize).is_err()
  // wrong head_dim (2 vs cache 4)
  assert attention_kv_step(q8, kv8, kv8, inout kvc, 0usize, 0usize, 4usize, 2usize, 2usize).is_err()
  // skipped pos (2 > seq_len 0)
  assert attention_kv_step(q8, kv8, kv8, inout kvc, 0usize, 2usize, 2usize, 2usize, 4usize).is_err()

  // #8: dequantize_q8_0/q4_0 overflow + public dot_q8_0_f32/dot_q4_0_f32 bounds
  let small_raw = zeroed_bytes(64usize)
  assert dequantize_q8_0(small_raw, 0xfffffffffffffff0usize, 32usize).is_err()
  assert dequantize_q4_0(small_raw, 0xfffffffffffffff0usize, 32usize).is_err()
  let empty_b = Bytes.empty()
  let empty_f: List[F32] = List.empty()
  assert dot_q8_0_f32(empty_b, 0usize, empty_f, 0usize, 32usize).is_err()
  assert dot_q4_0_f32(empty_b, 0usize, empty_f, 0usize, 32usize).is_err()
  assert dot_q8_0_f32(small_raw, 0usize, List.filled(32usize, 1.0f32), 0usize, 16usize).is_err()

  // #9: matmul* rejects huge m * n on k == 0 without OOM, and handles valid k == 0 cleanly
  let a_k0 = Tensor.zeros(List.from([100000usize, 0usize])) else panic("ak0")
  let b_k0 = Tensor.zeros(List.from([0usize, 100000usize])) else panic("bk0")
  assert matmul(a_k0, b_k0).is_err()
  assert matmul_naive(a_k0, b_k0).is_err()
  assert matmul_f32x8(a_k0, b_k0).is_err()
  let a_ok0 = Tensor.zeros(List.from([2usize, 0usize])) else panic("aok0")
  let b_ok0 = Tensor.zeros(List.from([0usize, 3usize])) else panic("bok0")
  let c_ok0 = matmul(a_ok0, b_ok0) else panic("cok0")
  assert c_ok0.shape[0usize] == 2usize && c_ok0.shape[1usize] == 3usize && c_ok0.numel == 6usize

  // #10: NaN / Inf / extreme-value soundness
  let nan_v = f32_from_bits(0x7fc00000u32)
  let pinf_v = f32_from_bits(0x7f800000u32)
  let ninf_v = f32_from_bits(0xff800000u32)
  let t_nan = Tensor.from_f32(List.from([3usize]), List.from([nan_v, 1.0f32, 5.0f32])) else panic("tnan")
  assert argmax(t_nan).is_err()
  var rng = 123u64
  assert top_k_sample(t_nan, 1usize, 1.0f32, inout rng).is_err()
  assert top_p_sample(t_nan, 0.9f32, 0.0f32, inout rng).is_err()
  let t_ok = Tensor.from_f32(List.from([2usize]), List.from([1.0f32, 2.0f32])) else panic("tok")
  assert top_k_sample(t_ok, 0usize, 1.0f32, inout rng).is_err()
  let t_pinf = Tensor.from_f32(List.from([2usize]), List.from([pinf_v, 1.0f32])) else panic("tpinf")
  let t_ninf = Tensor.from_f32(List.from([2usize]), List.from([ninf_v, ninf_v])) else panic("tninf")
  assert softmax(t_pinf).is_err()
  assert softmax(t_ninf).is_err()
  // rms_norm on 1e20 (1e20^2 overflows F32, must succeed via F64 accumulator!)
  let t_big = Tensor.from_f32(List.from([2usize]), List.from([1.0e20f32, 1.0e20f32])) else panic("tbig")
  let w_one = Tensor.from_f32(List.from([2usize]), List.from([1.0f32, 1.0f32])) else panic("wone")
  let rn_big = rms_norm(t_big, w_one, 1.0e-5f32) else panic("rnbig")
  assert is_finite_f32(rn_big.f32_data[0usize]) && abs_f32(rn_big.f32_data[0usize] - 1.0f32) < 1.0e-4f32
  // scaled_dot_product_attention rejects d == 0 and seq_k == 0
  let q_d0 = Tensor.zeros(List.from([1usize, 0usize])) else panic("qd0")
  assert scaled_dot_product_attention(q_d0, q_d0, q_d0, false).is_err()
  let q_sk = Tensor.zeros(List.from([1usize, 4usize])) else panic("qsk")
  let kv_sk0 = Tensor.zeros(List.from([0usize, 4usize])) else panic("kvsk0")
  assert scaled_dot_product_attention(q_sk, kv_sk0, kv_sk0, false).is_err()
  // relu propagates NaN
  let r_nan = relu(Tensor.from_f32(List.from([3usize]), List.from([nan_v, -1.0f32, 2.0f32])) else panic("rnan_in")) else panic("rnan")
  assert is_nan_f32(r_nan.f32_data[0usize]) && r_nan.f32_data[1usize] == 0.0f32 && r_nan.f32_data[2usize] == 2.0f32
  // quantize_q8_0 / quantize_q4_0 reject F16 scale overflow on 1e38
  let huge32 = List.filled(32usize, 1.0e38f32)
  assert quantize_q8_0(huge32).is_err()
  assert quantize_q4_0(huge32).is_err()

  // #11: checked_numel symmetry on 0-dim + slice_dim empty-slice offset preservation
  assert checked_numel(List.from([0usize, 1000000000usize])).is_err()
  let s1 = Tensor.from_f32_strided(List.from([1usize]), List.from([0xffffffffffffffffusize]), 0usize, List.from([42.0f32])) else panic("s1")
  let s1_emp = s1.slice_dim(0usize, 1usize, 1usize) else panic("s1_emp")
  assert s1_emp.offset == 0usize && s1_emp.shape[0usize] == 0usize && s1_emp.numel == 0usize

  println("TENSOR_HARDENING_OK")
}

fn main() io {
  let av = args()
  let work_dir = av[1usize]
  let live_before = heap_live_count()
  verify_formats(work_dir)
  verify_tensor_hardening(work_dir)
  verify_transformer(work_dir, "tiny_llama_f32.gguf", "f32")
  verify_transformer(work_dir, "tiny_llama_quant.gguf", "quant")
  verify_gemm_and_bench()
  let live_after = heap_live_count()
  println("LEAK_CHECK before={live_before} after={live_after}")
  assert live_after == live_before
}
''',
        encoding="utf-8",
    )

    bin_path = work / "tensor_verify_bin"
    run([str(sweatc), "build", str(pkg), "--release", "-o", str(bin_path)])
    check_zero_libc_pie(bin_path)
    res = run([str(bin_path), str(work)])
    for ln in res.stdout.splitlines():
        print(" ", ln)
    assert "FORMATS_OK" in res.stdout
    assert "TENSOR_HARDENING_OK" in res.stdout
    assert "TRANSFORMER_OK model=tiny_llama_f32.gguf" in res.stdout
    assert "TRANSFORMER_OK model=tiny_llama_quant.gguf" in res.stdout
    assert "LEAK_CHECK" in res.stdout

    # Verify Safetensors exact NumPy parity
    assert np.max(np.abs(np.frombuffer((work / "st_f32_out.bin").read_bytes(), dtype=np.float32).reshape(3, 4) - st_f32)) == 0.0
    assert np.max(np.abs(np.frombuffer((work / "st_f16_out.bin").read_bytes(), dtype=np.float32).reshape(2, 5) - st_f16.astype(np.float32))) == 0.0
    assert np.array_equal(np.frombuffer((work / "st_i8_out.bin").read_bytes(), dtype=np.float32), st_i8.astype(np.float32))
    assert np.array_equal(np.frombuffer((work / "st_u8_out.bin").read_bytes(), dtype=np.float32), st_u8.astype(np.float32))

    # Verify GGUF v3 exact NumPy parity for F32/F16/Q8_0/Q4_0
    assert np.max(np.abs(np.frombuffer((work / "gguf_f32_out.bin").read_bytes(), dtype=np.float32).reshape(2, 32) - g_f32)) == 0.0
    assert np.max(np.abs(np.frombuffer((work / "gguf_f16_out.bin").read_bytes(), dtype=np.float32).reshape(2, 32) - g_f16.astype(np.float32))) == 0.0
    assert np.max(np.abs(np.frombuffer((work / "gguf_q8_out.bin").read_bytes(), dtype=np.float32).reshape(2, 32) - g_q8_ref)) < 1e-6
    assert np.max(np.abs(np.frombuffer((work / "gguf_q4_out.bin").read_bytes(), dtype=np.float32).reshape(2, 32) - g_q4_ref)) < 1e-6

    # Verify 2-layer Transformer exact NumPy parity (< 1e-4 across all 4 steps x 32 logits!)
    got_f32_logits = np.frombuffer((work / "f32_logits.bin").read_bytes(), dtype=np.float32).reshape(4, vocab)
    ref_f32_mat = np.stack(ref_logits_f32, axis=0)
    err_tf_f32 = float(np.max(np.abs(got_f32_logits - ref_f32_mat)))
    assert err_tf_f32 < 1e-4, f"F32 Transformer logits max_err={err_tf_f32}"
    assert np.array_equal(np.argmax(got_f32_logits, axis=-1), np.argmax(ref_f32_mat, axis=-1))

    got_q_logits = np.frombuffer((work / "quant_logits.bin").read_bytes(), dtype=np.float32).reshape(4, vocab)
    ref_q_mat = np.stack(ref_logits_quant, axis=0)
    err_tf_q = float(np.max(np.abs(got_q_logits - ref_q_mat)))
    assert err_tf_q < 1e-4, f"Quantized (Q8_0+Q4_0+F16) Transformer logits max_err={err_tf_q}"
    assert np.array_equal(np.argmax(got_q_logits, axis=-1), np.argmax(ref_q_mat, axis=-1))
    print(f"  [PASS] 2-layer GGUF v3 Transformer NumPy parity: F32 max_err={err_tf_f32:.2e}, Quant(Q8_0/Q4_0/F16) max_err={err_tf_q:.2e} (< 1e-4!), 0 leaks, 0 PT_INTERP!")

    # Parse GEMM benchmark metrics
    bench_line = [ln for ln in res.stdout.splitlines() if ln.startswith("GEMM_BENCH")][0]
    metrics: dict[str, str] = {}
    for tok in bench_line.split()[1:]:
        k, v = tok.split("=", 1)
        metrics[k] = v
    par_gf = float(metrics["par_gflops"])
    simd1t_gf = float(metrics["simd1t_gflops"])
    vs_naive = float(metrics["vs_naive"])
    mc_sp = float(metrics["mc_speedup"])
    assert vs_naive > 5.0, f"expected SIMD+multi-core speedup > 5x over naive, got {vs_naive:.2f}x"
    assert mc_sp > 1.3 or os.cpu_count() == 1, f"expected multi-core speedup > 1.3x, got {mc_sp:.2f}x"

    return {
        "st_fuzz_cases": len(bad_st_cases),
        "gguf_fuzz_cases": len(bad_gguf_cases),
        "transformer_f32_max_err": err_tf_f32,
        "transformer_quant_max_err": err_tf_q,
        "gemm_naive_gflops": float(metrics["naive_gflops"]),
        "gemm_simd1t_gflops": simd1t_gf,
        "gemm_par_gflops": par_gf,
        "gemm_vs_naive": vs_naive,
        "gemm_mc_speedup": mc_sp,
        "gemm_workers": int(metrics["workers"]),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="End-to-end GPU Compute & Local AI Tensor test suite")
    ap.add_argument("--compiler", default=None, help="Path to sweat-stage2 compiler binary")
    args = ap.parse_args()

    sweatc = resolve_compiler(args.compiler)
    print(f"Using compiler: {sweatc}")

    p1 = phase_static_and_unit_tests(sweatc)
    with tempfile.TemporaryDirectory(prefix="sweat_gpu_tensor_e2e_") as td:
        work = Path(td)
        p2 = phase_spirv_builder_and_compute_graph(sweatc, work)
        p3 = phase_formats_gemm_and_transformer(sweatc, work)

    print("\n=== ALL GPU COMPUTE & TENSOR E2E CHECKS PASSED ===")
    print(
        f"Summary: sweat-gpu unit={p1['sweat_gpu_unit']}, tensor unit={p1['tensor_unit']}, "
        f"SPIR-V 1.3 modules={p2['spv_modules_validated']} (spirv-val={p2['spirv_val']}, vulkan_live={p2['vulkan_live']}), "
        f"fuzz rejected={p3['st_fuzz_cases']}+{p3['gguf_fuzz_cases']}, "
        f"Transformer err={p3['transformer_f32_max_err']:.2e}/{p3['transformer_quant_max_err']:.2e}, "
        f"512x512 GEMM={p3['gemm_par_gflops']:.2f} GFLOP/s "
        f"({p3['gemm_vs_naive']:.1f}x vs naive, {p3['gemm_mc_speedup']:.2f}x multi-core on {p3['gemm_workers']}T)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
