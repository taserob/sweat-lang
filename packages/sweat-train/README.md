# `sweat-train` — Pure-Sweat LLM Pretraining, Fine-Tuning & Alignment Framework

Zero-libc, `@forbid(unsafe)`, `@deny(unused_must_use)` native LLM training stack written entirely in Sweat. Supports full-parameter pretraining, LoRA / DoRA / QLoRA supervised fine-tuning, DPO / IPO / ORPO / GRPO post-training alignment, CPU SIMD + multi-threaded `ParPool`, TCP Ring-AllReduce, and live Vulkan 1.3 / SPIR-V 1.3 compute shaders.

## Layered Architecture (17 Modules)

| Layer | Module | Role |
|---|---|---|
| **Facade** | `sweat_train` ([lib.swt](src/lib.swt)) | Unified public re-exports of all 16 submodules + full-pipeline E2E test |
| **0 · Core** | `sweat_train.types` ([types.swt](src/types.swt)) | `ParamStore`, deterministic SplitMix64 `Rng`, `LlamaConfig`, `LoraConfig`, `OptimConfig`, `LrScheduleConfig`, batch & telemetry contracts |
| **1 · Kernels** | `sweat_train.ops` ([ops.swt](src/ops.swt)) | SIMD & `ParPool` matmul/linear, RMSNorm, LayerNorm, RoPE (`none`/`ntk`/`yarn`), SwiGLU/GELU/SiLU, fused cross-entropy + z-loss, sparse top-k MoE |
| **1 · Attention** | `sweat_train.flash_attn` ([flash_attn.swt](src/flash_attn.swt)) | Tiled causal/non-causal FlashAttention-2 with GQA and packed block-diagonal `doc_ids` |
| **1 · Precision** | `sweat_train.mixed_precision` ([mixed_precision.swt](src/mixed_precision.swt)) | `MasterWeightStore` (F32 master + BF16/F16 shadow views) and dynamic `GradScaler` |
| **1 · Autograd** | `sweat_train.autograd` ([autograd.swt](src/autograd.swt)) | Reverse-mode `Tape`, `Tape.checkpoint` activation checkpointing, central finite-diff `gradcheck_tensor` |
| **1 · GPU** | `sweat_train.gpu_ops` ([gpu_ops.swt](src/gpu_ops.swt)) | 9 Khronos-valid pure-Sweat SPIR-V 1.3 compute kernels + `GpuTrainEngine` (`ComputeGraph` DAG fusion for Vulkan 1.3 & SPIR-V VM) |
| **2 · Optim** | `sweat_train.optim` ([optim.swt](src/optim.swt)) | `AdamW`, `Muon` (Newton-Schulz 2D orthogonalization + AdamW 1D fallback), `SgdMomentum`, LR schedules (`constant`, `warmup_cosine`, `wsd`), global L2 grad clipping |
| **2 · Distributed** | `sweat_train.distributed` ([distributed.swt](src/distributed.swt)) | `CpuDataParallel` deterministic micro-batch reduction and TCP `RingAllReduce` |
| **2 · Tokenizer** | `sweat_train.tokenizer` ([tokenizer.swt](src/tokenizer.swt)) | Pure-Sweat byte-level `train_bpe`, HuggingFace `tokenizer.json` (BPE & Unigram Viterbi), and GGUF tokenizer loader |
| **2 · Pretrain Data** | `sweat_train.data` ([data.swt](src/data.swt)) | BLAKE3-checksummed paged `TokenShard` (`pread_at`, U16/U32) and deterministic resumable `PretrainDataLoader` |
| **2 · SFT Data** | `sweat_train.sft` ([sft.swt](src/sft.swt)) | ChatML, Llama-3, Alpaca, and custom templates with assistant-only `IGNORE_INDEX` masking, sequence packing (`doc_ids` + reset `position_ids`), and JSONL loaders |
| **2 · PEFT** | `sweat_train.lora` ([lora.swt](src/lora.swt)) | `LoraLinear` and `LoraAdapterSet` for LoRA, DoRA (exact norm Jacobian), and QLoRA (`Q4_0`/`Q8_0`/`BF16`/`F16`), lossless merge, PEFT SafeTensors I/O |
| **2 · Checkpoints** | `sweat_train.checkpoint` ([checkpoint.swt](src/checkpoint.swt)) | Single & sharded SafeTensors, GGUF v3 export/import (`F32`/`F16`/`BF16`/`Q8_0`/`Q4_0`), atomic bit-exact `save_training_checkpoint` / `load_training_checkpoint` |
| **2 · Alignment** | `sweat_train.align` ([align.swt](src/align.swt)) | `dpo_loss_and_grad` (DPO/cDPO/IPO), `orpo_loss_and_grad`, `grpo_loss_and_grad` (PPO clip + Schulman k3 KL), and RLVR reward verifiers |
| **3 · Model** | `sweat_train.model` ([model.swt](src/model.swt)) | `CausalLM` (Llama/Qwen/GPT/MoE), activation checkpointing, LoRA/DoRA/QLoRA injection & merge, SafeTensors/GGUF I/O, deterministic `generate` |
| **4 · Trainer** | `sweat_train.trainer` ([trainer.swt](src/trainer.swt)) | Unified `Trainer` (pretrain, SFT, LoRA/QLoRA, DPO/IPO/ORPO/GRPO), `GpuTrainingSession`, `eval_perplexity`, atomic JSONL metrics, bit-exact checkpoint resume |

## Quickstart Snippets

### 1. LoRA / DoRA / QLoRA Supervised Fine-Tuning

```sweat
use sweat_train (
  CausalLM, ChatTemplateKind, CustomChatTemplate, LlamaConfig, LoraConfig,
  SftDataLoader, SftExample, Tokenizer, TrainSummary, Trainer, TrainerConfig
)
use tensor.dtype (DType)

fn run_lora_sft(
  ref tok: Tokenizer,
  ref examples: List[SftExample]
) io fails String -> TrainSummary {
  // Load or initialize a Llama/Qwen/GPT CausalLM and attach LoRA / DoRA / QLoRA adapters
  var model = CausalLM.init_random(LlamaConfig.tiny(tok.vocab_size()), 42u64)?
  let lcfg = LoraConfig(
    ..LoraConfig.default_attention(8usize, 16.0f32),
    use_dora: true,          // set false for standard LoRA
    base_dtype: DType.q4_0   // Q4_0 / Q8_0 / BF16 / F16 / F32 frozen base weights
  )
  let _ = model.apply_lora(lcfg, 99u64)?

  // Pack ChatML dialogues with assistant-only IGNORE_INDEX masking & block-diagonal doc_ids
  var loader = SftDataLoader.new(
    examples, tok, ChatTemplateKind.chatml, CustomChatTemplate.chatml(),
    4usize, 128usize, true, 7u64, true
  )?
  var trainer = Trainer.new(TrainerConfig.sft(3.0e-4f32, 100usize, 7u64), model)?
  let summary = trainer.train_sft(inout model, inout loader, 4usize)?

  // Save PEFT adapter-only SafeTensors, merge losslessly, and export GGUF v3
  let _ = model.save_adapter_safetensors("adapter_model.safetensors")?
  let _ = model.merge_and_unload()?
  let no_vocab: Option[List[String]] = Option.none
  let _ = model.save_gguf("finetuned.gguf", no_vocab)?
  summary
}
```

### 2. Pretraining with Mixed Precision, Gradient Accumulation & Bit-Exact Resume

```sweat
use sweat_train (
  CausalLM, LlamaConfig, PrecisionMode, PretrainDataLoader,
  TOKEN_SHARD_DTYPE_U16, TokenShardReader, Trainer, TrainerConfig, write_token_shard
)

fn run_pretrain(ref token_ids: List[USize], vocab_size: USize) io fails String -> Unit {
  write_token_shard("corpus.swtk", token_ids, TOKEN_SHARD_DTYPE_U16)?
  var reader = TokenShardReader.open("corpus.swtk")?
  reader.verify_checksum()?
  var readers: List[TokenShardReader] = List.with_capacity(1usize)
  readers.push(reader)
  var loader = PretrainDataLoader.new(readers, 4usize, 64usize, 42u64, true)?

  let tcfg = TrainerConfig(
    ..TrainerConfig.pretrain(3.0e-4f32, 500usize, 42u64),
    precision: PrecisionMode.bf16,
    grad_accum_steps: 4usize,
    activation_checkpointing: true,
    checkpoint_dir: "checkpoints",
    save_every: 100usize,
    metrics_jsonl_path: "metrics.jsonl"
  )
  var model = CausalLM.init_random(LlamaConfig.small(vocab_size), 42u64)?
  var trainer = Trainer.new(tcfg, model)?
  let _ = trainer.train_pretrain(inout model, inout loader, 8usize)?

  // Bit-exact resume from any saved checkpoint directory
  let saved_loader_state = trainer.resume_from_checkpoint("checkpoints/step-100", inout model)?
  loader.restore_state(saved_loader_state)?
}
```

### 3. Post-Training Alignment (DPO / IPO / ORPO / GRPO)

```sweat
use sweat_train (
  CausalLM, DpoConfig, GrpoConfig, GrpoDataLoader, OrpoConfig,
  PreferenceDataLoader, Tokenizer, Trainer, TrainerConfig, reward_boxed_answer
)

fn run_alignment(
  inout model: CausalLM,
  inout pref_loader: PreferenceDataLoader,
  inout grpo_loader: GrpoDataLoader,
  ref tok: Tokenizer
) io fails String -> Unit {
  let no_ref: Option[CausalLM] = Option.none

  // DPO (or DpoConfig.ipo(0.1f32) for IPO) with automatic frozen reference snapshot
  var dpo_tr = Trainer.new(TrainerConfig.dpo(DpoConfig.new(0.1f32), 1.0e-4f32, 20usize, 1u64), model)?
  let _ = dpo_tr.train_dpo(inout model, no_ref, inout pref_loader)?

  // Reference-free ORPO
  var orpo_tr = Trainer.new(TrainerConfig.orpo(OrpoConfig.default(), 1.0e-4f32, 20usize, 2u64), model)?
  let _ = orpo_tr.train_orpo(inout model, inout pref_loader)?

  // GRPO with verifiable RLVR reward scorer
  var grpo_tr = Trainer.new(TrainerConfig.grpo(GrpoConfig.default(), 5.0e-5f32, 20usize, 3u64), model)?
  let _ = grpo_tr.train_grpo(
    inout model, no_ref, inout grpo_loader, tok,
    fn(completion: String, expected: String) -> F32 { reward_boxed_answer(completion, expected) }
  )?
}
```

### 4. CPU SIMD / Multi-Threading & Live Vulkan 1.3 GPU Acceleration

```sweat
use sweat_train (
  CausalLM, ComputeBackend, FusedLossAdamWResult, GpuTrainingSession,
  Trainer, TrainerConfig
)

fn run_gpu_step(
  ref model: CausalLM,
  ref hidden: List[F32],
  ref lm_w: List[F32],
  ref m_state: List[F32],
  ref v_state: List[F32],
  ref targets: List[I64],
  rows: USize,
  dim: USize,
  vocab: USize
) io fails String -> (FusedLossAdamWResult, Trainer) {
  // Select ComputeBackend.gpu_auto (live Vulkan 1.3 with --features vulkan --link-c, else SPIR-V VM)
  var gpu = GpuTrainingSession.init(ComputeBackend.gpu_auto, false)?
  let res = gpu.fused_lm_head_step(
    hidden, lm_w, m_state, v_state, targets, rows, dim, vocab,
    1.0f32, 1.0e-2f32, 0.9f32, 0.999f32, 1.0e-8f32, 0.01f32, 1u64
  )?

  // Or run Trainer directly on GPU AdamW updates
  let tcfg = TrainerConfig(..TrainerConfig.pretrain(1.0e-3f32, 50usize, 42u64), backend: ComputeBackend.gpu_auto)
  let trainer = Trainer.new(tcfg, model)?
  (res, trainer)
}
```

## Testing & Demo Commands

```sh
# Full unit + gradcheck + E2E test suite with zero-leak verification
./build/sweat-stage2 test packages/sweat-train --check-leaks --human
./build/sweat-stage2 test packages/sweat-train --release --shuffle --human

# Strict security lint, safety audit, and formatting checks (CPU + Vulkan feature)
./build/sweat-stage2 lint packages/sweat-train --strict-security --deny-warnings
./build/sweat-stage2 lint packages/sweat-train --features vulkan --strict-security --deny-warnings
./build/sweat-stage2 safety-audit packages/sweat-train --strict
./build/sweat-stage2 fmt --check packages/sweat-train

# Run the standalone demo (zero-libc CPU + SPIR-V VM)
./build/sweat-stage2 build examples/sweat-train-demo --release --strip -o build/sweat-train-demo
./build/sweat-train-demo all

# Run the demo on live Vulkan 1.3 GPU hardware
./build/sweat-stage2 build examples/sweat-train-demo --release --strip --features vulkan --link-c -o build/sweat-train-demo-vk
./build/sweat-train-demo-vk all

# Automated E2E verification script (CPU/SPIR-V VM + live Vulkan 1.3 when available)
python3 tests/test_sweat_train.py --compiler ./build/sweat-stage2
```
