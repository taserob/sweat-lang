# `tensor` (`packages/tensor`)

Zero-libc, 100% `@forbid(unsafe)` local AI tensor, quantized matmul, binary model reader (Safetensors & GGUF v2/v3), and Transformer inference engine for Sweat.

## Modules

- `tensor.dtype`: `DType` (`f32`, `f16`, `i8`, `u8`, `q8_0`, `q4_0`), exact IEEE-754 binary16 `f16_to_f32`/`f32_to_f16` (round-to-nearest-even, normals, subnormals, Inf/NaN), and bounds/overflow-checked little-endian binary helpers.
- `tensor.core`: Strided N-D `Tensor` with CoW zero-copy `view`, `reshape`, `transpose`, `slice_dim`, `narrow`, `squeeze`, `unsqueeze`, and strict overflow-checked shape/stride validation.
- `tensor.kernels`: High-performance CPU kernels built with `std.simd` (`F32x8`/`F32x4`), `std.math.dot_f32` hardware SIMD blocks, and `std.thread.TaskPool` multi-core row-tiling:
  - Cache-blocked SIMD GEMM (`matmul`, `matmul_with_pool`, `matmul_par`, `matmul_naive` reference)
  - GGML/GGUF quantized **`Q8_0`** (32-elem block: `F16` scale + 32×`I8`) and **`Q4_0`** (32-elem block: `F16` scale + 16 packed nibbles) quantization, dequantization, and SIMD dequant-dot matvec/matmul
- `tensor.nn`: Transformer ops — `softmax`, `rms_norm`, `layer_norm`, `relu`, `silu`, `gelu`, `gelu_tanh`, `rope` (rotary positional embedding), `scaled_dot_product_attention` (causal mask), `KvCache` + `attention_kv_step` (GQA-ready), `embedding_lookup`, and deterministic `argmax` / `top_k_sample` / `top_p_sample`.
- `tensor.safetensors`: Zero-libc Safetensors binary reader & writer with strict header-size cap, integer-overflow checks, duplicate-key rejection (`std.json.parse_unique_bounded`), and zero-copy tensor slice extraction.
- `tensor.gguf`: Zero-libc GGUF v2/v3 binary reader & writer supporting all 13 metadata KV value types (with strict DoS bounds), tensor info table, alignment padding, and `F32`/`F16`/`Q8_0`/`Q4_0` tensor extraction.
- `tensor.transformer`: Complete Llama-style Transformer loader from GGUF v3 files (`embed -> rms_norm -> RoPE attention with KV-cache -> SwiGLU FFN -> output_norm -> logits`).

## Verification

```sh
./build/sweat-stage2 check packages/tensor --human
./build/sweat-stage2 lint packages/tensor --strict-security --deny-warnings
./build/sweat-stage2 safety-audit packages/tensor --strict
./build/sweat-stage2 test packages/tensor --check-leaks --report-allocs --human
```
