# Sweat Bit-Complete Systems Architecture (1.1.5)

> Audience: an AI agent (or human) that must build the fastest, most secure,
> and most resource-efficient Sweat native app **down to the bit**, in safe
> code (`@forbid(unsafe)`), with machine-verified evidence at every step.
> This document is the `sweat://architecture/bits` MCP resource and the
> `sweat_guide(topic="architecture")` guide topic. Every number below is
> either (a) emitted by the compiler itself (`sweat inspect --json`,
> `sweat bloat --json`, ELF/Mach-O/PE headers you can re-parse), or
> (b) a stated invariant with a checker (`tests/elf_checks.py`,
> `sweat_bit_audit`). Where behavior is shape-dependent, the exact source
> shape that triggers it is given — copy the shape, then verify.

Companion tools, in the order an agent should use them:

1. `sweat_bit_audit` — one-call bit scorecard (layouts + padding waste,
   ELF security/pages, optimizer proof hit/miss counts, stack depth,
   bloat top-10, safety trust boundaries, recommendations).
2. `sweat_gate` — check + lint + safety-audit + leak-checked tests +
   stripped release build with optional `max_bytes` / `max_stack_bytes`.
3. `sweat_verify` — stripped release builds for up to 8 targets.

Read this file first, then let `sweat_bit_audit` prove it on your code.

---

## 0. Non-negotiable invariants (the floors)

| Invariant | x86-64 Linux | AArch64 Linux | How verified |
|---|---:|---:|---|
| `examples/hello --release --strip` file size | **840 B** | **792 B** | `sweat bloat`, `tests/elf_checks.py` |
| ELF type | `ET_DYN` (3), static PIE, base vaddr `0` | same | header byte 16–17 |
| `PT_INTERP` segments | **0** (no dynamic loader) | 0 | program headers |
| `PT_DYNAMIC` segments | **0** (no libc, no PLT) | 0 | program headers |
| Writable+executable (`RWX`) segments | **0** | 0 | `PF_W\|PF_X` flags |
| `.rodata` protection | `PF_R` only, never `PF_W`, never `PF_X` | same | segment flags |
| Stack | one `PT_GNU_STACK`, `PF_R\|PF_W` (NX), align 16 | same | segment flags |
| External tools | no LLVM, no libc, no external linker by default | same | build alone |

If any of these regress, the build is wrong — fix the compiler flags
(`--release --strip`), never paper over it in application code.

**Hot-Page Zero-Fault ELF Layout (Page-0 BFS packing + cold tail).**
A small binary is a single `PT_LOAD` (`PF_R|PF_X`, vaddr 0) whose first
page contains, in order: ELF header (64 B) ∥ program headers ∥ hot
`.text` laid out breadth-first from the entry ∥ `.rodata`. Startup
therefore faults in exactly one 4 KiB page and touches no cold code.
The BFS order is observable with `sweat bloat`/`nm`: in the profiled
1.1.5 V6 integration binary (the 28,760 B, 96-kernel language suite;
exec `PT_LOAD` `FileSiz = 0x4ffc` — 5 `R E` pages, vaddr
`0x0`–`0x4fff` — plus a separate `R`-only `.rodata` load at `0x5000`
of `0x718` B; `.text` at `0xf0` size `0x4f0c`) Page 0 (`< 0x1000`)
holds `_start` (`0xf0+0x60`), `_SW_write_fd` (`0x150+0x28`), `main`
(`0x178+0x3f4`, ends `0x56c`), `StackBufWriter.new` (`0x56c+0x54`),
`StackBufWriter.write_int_line` (`0x5c0+0x171`, ends `0x731`),
`StackBufWriter.flush` (`0x731+0xec`), `cstr_len` (`0x81d+0x47`),
`decimal_int` (`0x864+0x146`), `io_write_all_fd` (`0x9aa+0xb9`),
`decimal_digits` (`0xa63+0x19c`, ends `0xbff`), the `run_num`
dispatch (`0xbff+0x18a`, ends `0xd89`), and kernels `q0`–`q5`
(`0xd89`, `0xdd9`, `0xe36`, `0xeaa`, `0xf1a`, `0xf66`, ending at
`q6` `0xfd7`) — the complete entry-to-first-output path plus the
first numeric kernels, in one fault. The stripped exec carries
**0 relocations** (`readelf -r`: none): every call is already
RIP-relative at emit time. Trap/panic
stubs and `@cold` functions (`write_decimal_fallback`, `try_decimal`,
`_SW_panic_bt`) are emitted **after** all hot user code (the cold
tail), so the hot path is straight-line and the instruction cache only
ever holds page 0 until a trap actually fires. The stripped hello
floor is exactly **840 B on x86-64 / 792 B on AArch64**, wholly inside
page 0. Larger images stay within the kernel's fault-around window
(a handful of pages populated per fault; the suite above is 5 pages,
`0x0`–`0x4fff`, with its hot set still in page 0), so keeping the
entry-to-output path BFS-packed front-to-back is what makes the first
fault sufficient in practice — never put entry-path work behind a
cold call. When writable BSS exists (`bss_size != 0`) or read-only
data must not share a page with RX code, `.rodata` is split into its
own `PF_R` `PT_LOAD` on a fresh page (see §1.1) — still never
writable, never shared with writable pages. Thread/fiber stacks get a
`mprotect(PROT_NONE)` 4 KiB guard page below them.

---

## 1. Binary & memory layout, bit by bit

All multi-byte fields are little-endian on every Sweat target.

### 1.1 Linux ELF64 (`x86_64-linux`, `aarch64-linux`)

**ELF header — 64 bytes** (`e_ident` 16 B, then 48 B):

| Offset | Size | Field | Sweat value |
|---:|---:|---|---|
| 0 | 4 | magic | `7F 45 4C 46` (`\x7fELF`) |
| 4 | 1 | class | 2 = ELFCLASS64 |
| 5 | 1 | data | 1 = little-endian |
| 6 | 1 | version | 1 |
| 7 | 1 | OS/ABI | 0 = System V |
| 8–15 | 8 | padding | 0 |
| 16 | 2 | `e_type` | **3 = ET_DYN** (static PIE) |
| 18 | 2 | `e_machine` | 62 = x86-64, 183 = AArch64 |
| 20 | 4 | `e_version` | 1 |
| 24 | 8 | `e_entry` | vaddr of `_start` (= `.text` start, `0xB0` in hello) |
| 32 | 8 | `e_phoff` | 64 |
| 40 | 8 | `e_shoff` | first section header (file offset, e.g. 456 in hello) |
| 48 | 4 | `e_flags` | 0 |
| 52 | 2 | `e_ehsize` | 64 |
| 54 | 2 | `e_phentsize` | 56 |
| 56 | 2 | `e_phnum` | 2 (small hello), +1 per split RO/RW load (§below) |
| 58 | 2 | `e_shentsize` | 64 |
| 60 | 2 | `e_shnum` | section count (6 in hello, incl. NULL) |
| 62 | 2 | `e_shstrndx` | index of `.shstrtab` (3 in hello) |

**Program headers — 56 bytes each** (`p_type:u32, p_flags:u32,
p_offset:u64, p_vaddr:u64, p_paddr:u64, p_filesz:u64, p_memsz:u64,
p_align:u64`). Emitted set, in order:

1. `PT_LOAD` (1), `PF_R|PF_X` (**5**), offset 0, vaddr 0,
   filesz = memsz = headers+`.text`+(packed `.rodata`), align `0x1000`.
   This is page 0. `p_align` 4096 is the mapping granularity the kernel
   uses; the file itself stays sub-page (840 B total).
2. Optional `PT_LOAD` `PF_R` (**4**) for a separate `.rodata` when
   `bss_size != 0 || keep_ro`: vaddr is page-aligned so RO never shares
   a virtual page with RX, even though the file may stay packed.
3. Optional `PT_LOAD` `PF_R|PF_W` (**6**), filesz 0, memsz = BSS size,
   for mutable globals/heap arena state.
4. `PT_GNU_STACK` (`0x6474E551`), `PF_R|PF_W` (**6**): an explicitly
   **non-executable** stack. `p_align` 16, all other fields 0.

There is deliberately **no** `PT_INTERP` (3) and **no** `PT_DYNAMIC` (2):
the kernel maps the image and jumps to `_start`; there is no loader, no
libc init, no PLT/GOT. Semantically the binary is `ET_EXEC` made
position-independent by emitting only RIP/PC-relative references from a
0-based image (`ET_DYN` + ASLR by the kernel).

**Section headers — 64 bytes each** (`sh_name:u32, sh_type:u32,
sh_flags:u64, sh_addr:u64, sh_offset:u64, sh_size:u64, sh_link:u32,
sh_info:u32, sh_addralign:u64, sh_entsize:u64`). Hello's six sections
(`SHF_WRITE=1, SHF_ALLOC=2, SHF_EXECINSTR=4`):

| # | Name | Type | Flags | Addr | Size (hello x64) |
|---:|---|---|---|---|---|
| 0 | *(null)* | 0 | 0 | 0 | 0 |
| 1 | `.text` | 1 PROGBITS | 6 ALLOC\|EXEC | `0xB0` | 76 |
| 2 | `.rodata` | 1 PROGBITS | 2 ALLOC | `0xFC` | 14 |
| 3 | `.shstrtab` | 3 STRTAB | 0 | 0 | 41 |
| 4 | `.symtab` | 2 SYMTAB | 0 | 0 | 96 |
| 5 | `.strtab` | 3 STRTAB | 0 | 0 | 47 |

Larger programs add `.data`/`.bss` (ALLOC\|WRITE), an optional
`.sweat_line` panic-backtrace table (absent entirely in panic-free
programs), and DWARF sections only with `-g`. `--strip` omits debug
information; the section/symbol tables above remain because the emitter
is a hand-written ELF writer, not a linker stripping pass. Text starts
at file offset 176 (`(64 + 56*phnum + 15) & ~15`, forced to `16 mod 32`
on x86-64 when loop alignment requires it): `64` header + `2*56`
phdrs = 176 exactly for hello. Entry `_start` is the first `.text`
byte; user functions follow in hot-first order, cold trap stubs last.

**Concrete page accounting (hello, x86-64):** file 840 B = 1 mapped
4 KiB page (266 B loaded: 176 hdr/phdr + 76 text + 14 rodata) + section
tables at file offset 266…840 that are never loaded. `.text` = 76 B →
1 page (ceil(76/4096)); `.rodata` = 14 B → shares page 0 when packed,
else 1 own page. `sweat_bit_audit` reports exactly these three numbers
(`pages.text_4k`, `pages.rodata_4k`, `pages.total_mapped_4k` — distinct
virtual pages touched by all `PT_LOAD`s, intervals merged).

### 1.2 macOS Mach-O 64 (`macos-aarch64`, `--desktop-runtime` for executables)

Mach-O 64 header (32 B): `magic 0xFEEDFACF` (bytes `CF FA ED FE`),
`cputype = CPU_TYPE_ARM64 (0x0100000C)`, `cpusubtype = 0 (ALL)`,
`filetype = 2 (MH_EXECUTE)` (1 = MH_OBJECT for iOS `--emit-obj`),
`ncmds`, `sizeofcmds`, `flags`, `reserved`. Load commands
(`LC_SEGMENT_64` = 72 B each: cmd, cmdsize, segname[16], vmaddr, vmsize,
fileoff, filesize, maxprot, initprot, nsects, flags):

| Command | vmaddr | prots (max/init) | Contents |
|---|---|---|---|
| `__PAGEZERO` | 0, vmsize `0x1_0000_0000` (4 GiB) | NONE/NONE (0/0) | unmapped guard |
| `__TEXT` | `0x1_0000_0000` | RX/RX (5/5) | `__text` (+`__const` if rodata) sections |
| `__DATA` | after `__TEXT` | RW/RW (3/3) | data/bss sections |
| `__LINKEDIT` | after `__DATA` | R/R (1/1) | symtab/stringtab |

Followed by `LC_MAIN` (entry offset; dyld calls `_main`, which calls
Sweat `main` and exits via syscall), `LC_LOAD_DYLIB`
`/usr/lib/libSystem.B.dylib`, `LC_BUILD_VERSION`, `LC_DYLD_INFO_ONLY`,
`LC_UUID`, `LC_SYMTAB`/`LC_DYSYMTAB`. `__TEXT` is padded to a 16 KiB
page boundary (Apple silicon page size), so Mach-O files are larger
than ELF equivalents — the *loaded code* is the same compiler output.
Section headers (80 B) carry `S_ATTR_PURE_INSTRUCTIONS` on `__text`;
`__const` is a plain regular section, RX segment, never writable.

### 1.3 Windows / UEFI PE32+ (`windows-x64`, `uefi-x64`)

DOS stub `MZ` + `e_lfanew` → `PE\0\0` → COFF header (20 B: machine
`0x8664`, section count, `SizeOfOptionalHeader = 240`, characteristics
`0x0022` EXECUTABLE_IMAGE\|LARGE_ADDRESS_AWARE) → PE32+ optional header
(`Magic 0x20B`, `ImageBase 0x1_4000_0000`, `SectionAlignment 0x1000`,
`FileAlignment 0x200`, stack reserve `0x100000`/commit `0x1000`, heap
reserve `0x100000`/commit `0x1000`, 16 data directories, a real PE
checksum patched in at offset `0xD8`).

| Aspect | Windows (`windows-x64`) | UEFI (`uefi-x64`) |
|---|---|---|
| Subsystem | 3 (Windows CUI) | 10 (EFI application) |
| DllCharacteristics | `0x8160` | `0x0160` |
| Imports | `.idata` → `kernel32.dll` IAT (dir 1) + IAT (dir 12) | none, 0 imports |
| Relocations | `.reloc` as needed | `.reloc` `IMAGE_REL_BASED_DIR64` (dir 5) |

Sections are page-aligned RVAs with 512-byte file alignment; no section
is ever both writable and executable. UEFI entry is `efi_main` or a
standard `main` shim (UTF-16LE `ConOut->OutputString`, `AllocatePool`).

`wasm32` (Wasm 1.0 MVP + WASI imports only where reachable) and bare-metal
`ET_REL`/`ET_EXEC` kernel images follow the same rule: the emitter owns
every byte; nothing is delegated to a host linker by default. Opt-in
`--link-c` is the **only** path that shells to `cc`, and
`std.vulkan`/`std.ffi.DynLib` are the only non-zero-libc stdlib surfaces.

### 1.4 Process memory map (Linux, the audited target)

```
vaddr 0x0            ┌ PT_LOAD RX: ELF hdr + phdrs + _start + .text (+ .rodata if packed)
                     │   ← page 0: the ONLY page touched by hello startup
  RX/RO boundary ────┤ PT_LOAD R (only if BSS/keep_ro): .rodata on its own page(s)
                     │ PT_LOAD RW (only if BSS): globals + heap arena state (filesz 0)
                     │ heap: brk/mmap arena growth, guard-mapped stacks (PROT_NONE 4 KiB)
                     │ thread stacks … main stack (NX via PT_GNU_STACK)
                     └ ASLR: kernel slides the whole ET_DYN image; all refs are RIP-relative
```

There is no `.data.rel.ro`, no GOT, no lazy binding: every symbol is
resolved at emit time. That is why the floor is 840 B and why
`sweat_bit_audit` can account for **every loaded byte** by parsing
headers alone.

---

## 2. Core type memory/bit layout (verified with `sweat inspect`)

Sizes/alignments below are the compiler's concrete layouts on 64-bit
targets (probing structs of the form `struct S { a: T, b: U8 }` returns
`T`'s exact size). Struct rule, with no exceptions in safe code:
fields in **declaration order**; each field offset is the current end
aligned up to the field's alignment; inserted gap is `padding_before`;
final size is aligned up to the struct's alignment (max field
alignment); the tail gap is `trailing_padding`. **The compiler never
reorders your fields** — declaration order *is* layout order, which is
why padding waste is yours to eliminate (and why `sweat_bit_audit`
flags it). `@repr(C)` uses this same natural layout explicitly;
`@repr(C, packed)` forces alignment 1 with zero padding (and rejects
aligned `ref`/`inout` borrows of packed fields, `E1703`); `@align(N)`
raises a field/struct alignment (power of two, `E1702` otherwise).

### 2.1 Scalars

| Type | Bits | Size/Align | Encoding |
|---|---:|---|---|
| `Bool` | 8 | 1/1 | `0` = false, `1` = true (only values) |
| `U8`/`I8` | 8 | 1/1 | two's complement for `I8` |
| `U16`/`I16` | 16 | 2/2 | little-endian |
| `Char` | 32 | 4/4 | Unicode scalar value (U+0000…U+10FFFF) |
| `U32`/`I32`/`F32` | 32 | 4/4 | IEEE-754 binary32 for `F32` |
| `Int`/`I64` | 64 | 8/8 | signed 64-bit (default integer type) |
| `U64`/`USize`/`ISize` | 64 | 8/8 | unsigned / pointer-sized |
| `F64` | 64 | 8/8 | IEEE-754 binary64 |
| `Unit` | 0 | 0/1 | no bytes |

Example waste: `struct H { tag: U8, size: U32 }` → `tag@0`, **3 pad
bytes**, `size@4`, size 8 — 37.5% padding. Reorder to
`{ size: U32, tag: U8 }` and it is also 8 (trailing pad 3); pack two
`U8`/`Bool` fields together and the waste disappears entirely.
`{ U64, U32, U8 }` = 16 (3 trailing pad) vs `{ U8, U32, U64 }` = 16
(3+4 pad before fields) — same size, different *where* the waste sits;
only descending-alignment order with small fields grouped minimises it
in general. `sweat_bit_audit` computes the exact optimum by sorting
your fields by descending alignment and reports `saved_bytes`.

### 2.2 Handle types (fat pointers — the value on the stack)

| Type | Size/Align | Bit layout (offsets in bytes) |
|---|---:|---|
| `String` | 16/8 | `ptr@0` (heap buffer or literal), `len@8` (byte count) |
| `Bytes` | 24/8 | `ptr@0`, `len@8`, `capacity@16` |
| `List[T]` | 24/8 | `ptr@0`, `len@8` (elements), `capacity@16` (elements) |
| `Box[T]` | 8/8 | single heap pointer to `T` |
| `StringView` | 32/8 | `text:String@0` (16 B), `start:USize@16`, `count:USize@24` |
| `ArgView` | 16/8 | `base:RawPtr@0` (into argv memory), `count:USize@8` |

`String`/`Bytes`/`List` are copy-on-write reference-counted handles:
each allocation is preceded by a 16-byte prefix (refcount + capacity
bookkeeping) that preserves 16-byte alignment of the payload, and
copying a handle is three word copies with a refcount bump, never a
data copy. `len`/`capacity` are element counts for `List[T]`, byte
counts for `String`/`Bytes`; slots at/after `len` are never readable.
`StringView` *owns* its `text` (keeps it alive) and adds a byte
`start`+`count` window — subslicing is O(1), zero-copy.
`ArgView` is the zero-allocation dual: a raw pointer into the process
argv block plus a byte count, constructing no `String` at all
(`std.env.arg_view(i)`); it borrows, so it must not outlive the argv
memory it points into. Prefer `ArgView`/`StringView` in hot parsers;
materialise with `.to_string()` only at the boundary that needs
ownership.

### 2.3 Enums, `Option`, `Result` — tag-first, no niche optimization

Every enum (including `Option`/`Result`) is a 4-byte tag plus an
overlaid payload area:

```
offset 0: tag: U32 (variant index, declaration order)
offset align_up(4, payload_align): payload bytes (largest variant wins)
size = align_up(max_variant_end, max(4, max_payload_align))
```

Verified instances: `Option[U8]` = 8/4 (tag@0, payload@4, 3 trailing
pad); `Option[U64]` = 16/8 (payload@8); `Option[String]` = 24/8;
`Option[List[U8]]` = 32/8; `Result[U8,U8]` = 8/4;
`Result[U64,String]` = 24/8; `Option[Option[U8]]` = 12/4;
unit-only enum = 4/4 (tag only). **There is no niche optimization**:
`Option[Box[U64]]` is still 16/8 (tag slot + pointer slot), because
`Box`'s null is not reserved as `none`. Budget accordingly: wrapping a
pointer costs a full extra word — if `none` is rare and layout matters,
use a sentinel (`Box` + a separate `Bool` you pack into a `U8` field
group) deliberately, and let `sweat_bit_audit` confirm the saving.
Variant payload offsets are per-variant `align_up(4, align)`, so a
`U8` variant may sit at offset 4 inside a 16-byte enum whose `U64`
variant sits at 8.

### 2.4 Arrays, tuples, structs, frames

- `[T; N]`: `N * sizeof(T)` bytes, alignment = `align(T)`, elements
  contiguous with no extra stride (`[U32; 3]` = 12/4). `[0u8; 32]` is
  exactly 32 zero bytes, inline, zero heap.
- `(A, B, ...)`: same field algorithm as structs, in order
  (`(U8, U64)` = 16/8: 7 bytes padding after the `U8`).
- Structs: declaration order (above). A struct field's `size` in
  `inspect` is its type's size; `padding_before`/`trailing_padding`
  are exact — `sweat_bit_audit`'s padding accounting is a pure sum of
  those integers, cross-checked against an independent reorder optimum.
- Stack frames: locals reserve at least 8-byte slots at ≥8-byte
  alignment (`reserve_frame_slot`), frame size aligned to 16 (x86-64
  SysV `rsp % 16 == 8` after a call), AArch64 `sp` 16-byte aligned.
  `sweat stack-depth` reports worst-case static bytes per root and the
  deepest chain — the same numbers `sweat_bit_audit` embeds.

---

## 3. Compiler proofs & zero-cost optimizations (and how to trigger them)

Everything here happens in ordinary safe code under `@forbid(unsafe)`
and `"lints": {"unsafe": "forbid", "unused_must_use": "deny"}`.
"Proof" means the compiler *discharges* a check (bounds, overflow,
aliasing) and legally deletes the trap/branch; the emitted assembly
and `--opt-notes` JSONL lines (`{"kind":"opt_note","pass":…,"fn":…,
"status":"applied|declined","reason":…}` on stderr with
`build --opt-notes --json`) are the evidence. `sweat_bit_audit` counts
hits/misses per pass for you.

| # | Optimization / proof | Trigger shape in safe code | Evidence |
|---|---|---|---|
| 1 | **Register allocation** (Poletto–Sarkar linear scan, `--verify-codegen` checks intervals/SROA) | Nothing special; keep live ranges short, avoid holding many values across calls | `regalloc` notes; `asm` register use |
| 2 | **SROA** — non-escaping 1–4-field scalar structs live in per-field registers, zero stack slots | Small value structs passed/returned by value, fields read directly | `regalloc … SROA fields` counts |
| 3 | **LICM / magic-constant hoisting** — loop-invariant lengths, fields, pure float exprs, and div/mod-by-constant magic (multiply-high sequences) hoisted to preheaders | `s.len()`/field reads/division by a constant *inside* a loop over an unmodified receiver; don't recompute per iteration in source | `licm` / `loop-reduce` notes |
| 4 | **`StringScan` bounds elision** | Counted scan: `for i in 0usize..s.len() { … s.byte_at(i) … }` (or the equivalent guarded `while i < s.len()` with `i += 1usize`): receiver unmodified in body, index starts 0, single scalar consumer. The compiler saves `len` once, emits a direct unchecked byte load in the hot loop after the dominating guard, and keeps the checked `byte_at` panic edge *cold* | `asm`: `movzx` in loop, checked call only on trap edge |
| 5 | **`while`-guard domination** (general form of #4 for `Bytes`/`List`/arrays) | Guard every raw index with the same `i < xs.len()` test that dominates the access; don't mutate `xs` in the body | `asm`: one compare per iteration, no per-access call |
| 6 | **`TableCheck` bounded affine proofs** | Index a fixed table/array with an affine form the compiler can bound, e.g. `table[i]`, `table[2*i]`, `table[i+k]` inside a counted loop whose trip count bounds `i` | `asm`: no panic edge in loop body |
| 7 | **`Residues` & `RangeScan` overflow elision** | Arithmetic on values with compiler-known ranges/residues (loop counters, masked values `x & 255u32`, `% n` results, length-derived indexes): checked `+`/`*` whose overflow is *proven* impossible emits no trap stub; unproven arithmetic keeps its trap (never silently wraps — use `std.rt.wrapping_add` etc. explicitly when wrap is the intent) | `asm`: plain `add`/`imul`, trap stub only when unproven |
| 8 | **Branchless select (`cmov`/`csel`)** | Value-position select: `let m = if a < b { a } else { b }` or the ternary spelling `c ? a : b` (min/max/clamp as a *value*, both arms trap-free scalars). Early-`return` guards stay branches — that is correct and often faster; choose per site | `asm`: `cmovl` (x86-64) / `csel … lt` (AArch64) |
| 9 | **SSE2 byte search / reduction, CPUID-dispatched string equality** | Whole-string/byte loops in the counted-scan shape (#4) over longer inputs; `String` `==` dispatches AVX-512F (256 B/iter) / AVX2 / SSE2 by runtime CPUID, page-boundary safe | `simd` notes (`opt_note_simd*`) |
| 10 | **Strided modular DP & paired loops** | Regular strided accesses / modular index recurrences over arrays (`a[i]`, `a[(i+step) % n]` patterns the loop recogniser accepts); SAXPY-style `y[i] = y[i] + a*x[i]` vectorises (AVX2+FMA 4×-unrolled 128 B, AVX-512 256 B) | `simd`/`loop-reduce` notes |
| 11 | **QWORD array zeroing** | `[0; N]` / zero-filled arrays and buffers: zeroed with 8-byte stores, no byte loop | `asm`: `mov QWORD PTR` stores |
| 12 | **Leaf-loop unrolling (2×) & leaf allocation** | Small leaf functions (no calls/io) called in loops; conflict-free `R8`/`R9` leaf allocation across all parameter counts; counted loops unroll 2× in leaves | `asm` in leaf symbols |
| 13 | **Stack-promoted `Box`** | `Box.new(v)` that does not escape (whitelist escape analysis): promoted to a stack slot, 0 `_SW_alloc`/`_SW_free`, deterministic `Drop`. Escaping uses (stored in structs/lists, captured by closures, `addr_of`/`asm!`) fall back to heap transparently | `asm`: no alloc calls in fn |
| 14 | **Zero-alloc views & stack writer** | Parse with `ArgView`/`StringView` (no `String` construction); emit with `StackBufWriter` (1024-byte inline `[U8; 1024]` buffer, `std.io`; pass by `ref`/`inout`, flush once) instead of heap `BufWriter`/string concatenation in hot paths | `inspect`: `[U8; 1024]` field; alloc-light `asm` |
| 15 | **`@realtime` zero-alloc contracts** | Annotate audio/frame callbacks `@realtime`: the compiler proves the *entire call graph* allocation/lock/IO-free (`E1901` otherwise) using fixed arrays, `ref` params, `std.ring` try-push/pop, atomics | `check` passes = proof; test with `--max-allocs 0` |
| 16 | **`requires`/`ensures` verification** | `requires`/`ensures` clauses + `sweat check --verify-contracts`: clauses are `proved` / `refuted` (E1910 + counterexample, caller-blame) / `residual` (runtime-checked, reported — never silently dropped) | `contracts` counts in `sweat_check`/`sweat_gate` |
| 17 | **`@derive(ZeroizeOnDrop)` + constant-time crypto** | Secret structs derive `ZeroizeOnDrop` (non-elidable wipe on drop, works under `forbid(unsafe)`); comparisons via `std.pqc.ct_eq`/`ct_eq_mask`/`ct_select` (branchless full-buffer OR-accumulation); `secure_zero` wipes through readback + `mfence`, verified un-eliminated under `--release` | `safety-audit` clean; `asm` shows wipe sequence |
| 18 | **Inlining, DCE, rodata dedup, cold partitioning** | Small hot helpers (`@inline(always)` when sure, `@cold` on trap/error paths, `likely()`/`unlikely()` hints); unreachable code and duplicate literals are removed whole-program, so dead branches cost 0 B | `inline` notes (applied/declined + reason) |
| 19 | **Self-tail-call optimization** | Tail-recursive loops (`return f(x-1)` shape): O(1) stack at 1M+ depth, custom `Drop` LIFO order preserved | `stack-depth` shows no growth |
| 20 | **Hot-page BFS packing + cold tail** (§0) | Entry-to-first-output path in ordinary code; `@cold` on trap bounds/fallbacks so they leave page 0 | `bloat` symbol order/offsets: hot fns `< 0x1000`, `@cold` in the tail |
| 21 | **Aligned SSE2 `cstr_len`** | C-string length on the write path (`io_write_all_fd`): 16-byte-aligned `movdqa` pairs after `and $-16, %rax`, page-safe (never crosses into an unmapped page); under `--valgrind` the same function compiles the scalar path (`movdqa` ×0) | `asm`: `movdqa` in `cstr_len`; valgrind build 0 errors |
| 22 | **QWORD `rep stosq` zeroing + leaf single-push frames** | `var table[N]` zero arrays, zeroed structs, `StackBufWriter.new` (`rep stosq`, 0 calls); provably call-free leaf bodies keep one callee-saved push and skip frame padding | `asm`: `rep stosq`; doubled consecutive pushes = 0 across the suite |
| 23 | **Branchless `min=`/`max=` + guarded DP updates** | `v min= x` / `v max= x` write-back (integer x86-64: exactly `cmp` + `cmov`, 2 instructions, in loop and register forms); DP `if cand < best { best = cand }` guards lower to `cmovge`/`cmovl` pairs with no inner-loop branch or stack spill | `asm`: adjacent `cmp`/`cmovge` pairs, 0 branches in the inner loop |
| 24 | **SSE2 two-offset byte-prefix scan + 16 B match-skip (`opt_prefix_scan_skip`)** | Prefix/period scans comparing two offsets of the same `ArgView`/`String` (`s[i+k]` vs `s[j+k]`), and single-byte searches: length guard first (≥16 B remain, needle ≤ `0xff`), the invariant byte broadcast once before the loop (`imul $0x1010101` + `movd`/`pshufd $0` into `%xmm7` — `%xmm1` in the `q85` search, `%xmm3` in `q32`), then per iteration `movdqu` 16 B / `pcmpeqb` / `pmovmskb` / `test` with a 16-byte `add $0x10` skip on a full-match mask and `bsf` first-match indexing on a hit; scalar tail below 16 B | `asm`: broadcast + `pcmpeqb` chain in the scan loop (e.g. `q39`, `q85`), calls only on the panic edge; `opt_prefix_scan_skip` notes in `--opt-notes` |
| 25 | **2-way unsigned-magic paired modular products + 2× unrolling** | `v = v * a % M` / `v = v * b % M` recurrences and counted/strided loops: two modular multiplications batch per iteration (paired unsigned multiply-high magic, `mul`/`shr` ×4), counted and strided loops unroll 2× | `asm`: paired `mul`/`shr` sequences; two `sub`/`cmovb` copies per unrolled body |
| 26 | **Bitmask `OR`-match + RIP-relative direct-call dispatch** | `match` on a small integer set: one `movabs` bitmask constant + `bt` tests replace a compare chain; same-line/short-function dispatch tables (`run_num`/`run_txt` over 96 kernels) materialize each handler address RIP-relative and take a single `call *%r10` edge per arm — 0 relocations in the whole stripped exec | `asm`: `movabs`/`bt` + `call *%r10` in `main`/`run_num`/`run_txt`; no PLT, `readelf -r` empty |
| 27 | **Direct/indexed iteration + `#` length (0 bounds checks)** | `for x = s { ... }`, `for i, x = s { ... }`, and `#s` guards on `ArgView`: snapshot length once, `cmp`+`jge` dominating guard, unchecked byte load in the body. Live `ArgView` leaves receive ptr/len in `%rdi`/`%rsi`, save them to two adjacent slots, and hoist them once into callee-saved registers (`%r11`/`%r12` in `q12`): the scan loop is register-indexed (`cmpb $0x20,(%r11,%r9,1)`) with no stack reloads and no calls — stub-free leaf bodies whose only exits are the cold trap edges | `asm`: `cmp`/`jge`/`movzbl` register-indexed loads, no call in the loop |
| 28 | **Zero-push fast-path line I/O** | `StackBufWriter.write_int_line` for `0..999`: inline hundreds via `imul $0xa3d8`/`shr`, single-digit fast path, exactly one call total (the guard-fail tail to `@cold` slow path) — 0 calls on the fast path | `asm`: `cmp $1000` guard, one call in the function |
| 29 | **Contextual reductions & quantifiers** | `sum`/`count`/`max(seed)`/`all`/`any` clause chains desugar in the parser to a hygienic accumulator plus ordinary counted `for` loops (`+=` / `+= 1` under the tail / branchless `max=` / early-exit + `break`), so every proof above fires unchanged: counted scans keep `StringScan` elision, fixed-table updates keep `TableCheck`, and a single-clause `all`/`any` over an exclusive range or count with a pure test folds the test into the counted `while` condition (`pat < hi && test`, then `pat++`), inheriting the SSE2 match-skip of row 24 (the `q85` `all`/`any` byte search and the `q39`/`q40` nested prefix quantifiers emit exactly these loops) | `asm`/`opt-notes`: identical pass hits to the spelled-out loops; no iterator calls in reduction bodies |
| 30 | **Ternary select** | `c ? a : b` lowers to the `if` node: trap-free scalar arms emit one `cmovl` (x86-64) / `csel` (AArch64) with no branch; arms that can trap keep a real branch so only the selected arm evaluates | `asm`: `cmovl` sequences in ternary kernels; short-circuit traps preserved |
| 31 | **Containment** | `x in lo..=hi` / `x in lo..hi` / `x in [e0, …]` evaluate `x` exactly once into a hygienic slot, then a short-circuit `&&` pair of compares or an `||` chain of `==` tests (`sete` materialization); `x in []` still evaluates `x` once and yields `false`. No iterator, no allocation, no call | `asm`: compare/`sete` chains in the containing block |
| 32 | **Checked `Int.abs()`** | `@inline(always)` stdlib method `{ if self < 0 { 0 - self } else { self } }`: one checked negation + select, with the `Int.min` overflow edge diverted to the cold trap stub; `comptime` folds the method and rejects `Int.min` at compile time (`E1301`) | `asm`: `neg` + `cmov*`, trap stub only in the cold tail |
| 33 | **Loop-carried `prev` (STLF elimination) + leaf register hoist** | DP inner loops that read `arr[j-1]` as the previous iteration's value (the `q47` edit-distance diagonal): the previous value is carried in a callee-saved register (`%r14` diag: `v` starts from `%r14`, ends with `mov %r15,%r14` = old `table[j]`) so no store-forward reload of `table[j-1]` ever executes; the loop-invariant byte `s[i-1]` is loaded once per outer iteration into `%rsi` (`push %rsi`/`pop %rsi` around the inner loop) and the `0x101` table bound is compared once outside both loops | `asm` in `q47`: register-carried diag, `%rsi` byte hoist, 0 inner-loop bounds calls |

Rules of thumb that keep proofs firing: (a) one responsibility per
loop — counted, monotone, receiver unmodified; (b) never re-derive a
length inside the body; (c) selects as values, guards as early returns;
(d) mask or bound values before arithmetic you need trap-free;
(e) borrows (`ref`) over moves/copies for handles (`String`/`List` are
24/16-byte values — pass `ref` in hot signatures); (f) if in doubt,
read the `asm`/`opt-notes` for that exact function — proof behaviour is
per-shape, and `sweat fix` will repair effect/`inout`/`let _=` shapes
that currently block optimisation.

**What never happens silently:** overflow traps, bounds traps and
div-by-zero traps are preserved unless *proven* unreachable (rows
4–7) or explicitly opted out (`wrapping_*`/`unchecked_*` from
`std.rt`, themselves safe functions). A proof miss costs a cold trap
edge at the tail — never correctness.

### 3.1 Expressive 1.1.5 idioms (bit-optimal spellings for agents)

These spellings are not sugar over slower forms — each one selects the
proof/lowering in the right-hand column directly:

- `for x = s { ... }` — direct `ArgView` byte iteration: snapshot
  length, dominating guard, **0 bounds checks** in the body (row 27).
  `for i, x = s { ... }` binds the `Int` index with the byte.
- `for i = n by k { ... }` / `for i in lo..hi by k { ... }` — contextual
  step (evaluated once, must be positive, span-advance so `Int.max`
  stepping cannot overflow); paired with the 2× unroll of row 25.
- `#s` — length as `ArgView.size` / `.len()`: counted-scan and
  `TableCheck` proofs see the desugared form unchanged, so `#s` in a
  guard is exactly as provable as the spelled-out call.
- `-> v` named results and `-> v=init:` initialized short forms —
  the zero/`init` binding plus implicit tail are synthesized by the
  checker (bare `return` returns the name; explicit `return expr`
  still wins), deleting a manual `var v = 0` + tail pair at the call
  shapes that monomorphize identically.
- `:` tail-of-scope blocks in short functions (`while c: ...`,
  `for ...: ...`, `if c: ... else: ...`, `loop: ...`, including nested
  `:` inside `{ ... }`) — the same block node as `{ ... }` with no
  braces and no extra jumps; the tail position is what the parser
  greedily consumes, so put the colon block last in its scope.
- `var table[N]` / `var table[N]: ElemTy` and mixed `var a, b` /
  `var table[257], best` — zero-fill lowers to QWORD `rep stosq`
  stores (row 22) and each name is an ordinary zero `var` for proofs.
- `v min= x` / `v max= x` — branchless in-place update (row 23);
  prefer it over `if x < v { v = x }` in DP/inner loops.
- Semicolon-free bare statements in short functions (`x++ x`,
  `if c return -1 x`) — no separator instructions exist to emit; the
  boundary rule (next token must not continue the expression) is the
  compiler's, and `;` is still required before `-`, `(`, `[`.
- Non-`pub` unannotated short parameters — inferred per call site and
  monomorphized (no boxing, no `dyn`); keep such kernels private and
  let `pub` wrappers pin `Int`.
- `sum i = lo..hi: expr`, `count i = xs: cond`, `max(seed) i = ...`,
  `all`/`any` quantifiers (rows 24, 29) — write the accumulator loop as
  one expression; chained `for` clauses nest, `if guard` filters, and
  the `:`/`{}` body statements before the tail run per iteration. The
  names stay ordinary identifiers everywhere else, so shadowing them
  costs nothing.
- `c ? a : b` ternary (row 30) and `x in lo..=hi` / `x in [...]`
  containment (row 31) pitch value selects and membership tests at
  expression level: single-evaluation, short-circuit, and the same
  branchless/compare-chain lowering as the spelled-out forms.
- `d.abs()` checked `Int.abs()` (row 32) — inlines to `neg`+select with
  the `Int.min` trap on the cold edge; use it inside reductions over
  differences instead of hand-rolled sign branches.

The agent engineering loop for every change: **`sweat_bit_audit`**
(pages/layouts/proofs/stack/bloat in one scorecard) → fix the named
shape → **`sweat_gate`** (check + lint + safety + leak-checked tests +
stripped release build, pin `max_bytes` at 840/792-floor-relative
size) → **`sweat_verify`** across targets before release (§4).

---

## 4. The agent build/verify/pentest loop

```
            ┌────────────────────────────────────────────────────────┐
            │ 1. write safe code (@forbid(unsafe), deny must_use)    │
            │ 2. sweat_bit_audit(path)  → padding? pages? proofs?   │
            │    fix reorderable padding / proof-miss shapes        │
            │ 3. sweat_gate(path, max_bytes?, max_stack_bytes?)     │
            │    check→lint→safety→tests(--check-leaks)→strip build │
            │ 4. sweat_verify(path, targets=[…8])  sizes per target │
            │ 5. pentest: traversal/READ_ONLY cases below            │
            └────────────────────────────────────────────────────────┘
```

Step 2 in detail — `sweat_bit_audit` accepts `path` plus optional
`features`, `no_default_features`, `forbid_unsafe` (default `true`),
`max_bytes`, `max_stack_bytes`, and returns one JSON scorecard:
`ok`, `binary` (file bytes, format, machine, entry, PT_LOAD count),
`elf` (`pie`, `zero_interp`, `zero_rwx`, `nx_stack`), `pages`
(text/rodata/total mapped 4 KiB pages), `layouts` (every user struct
and enum with exact size/align/padding bytes and waste %), 
`padding_opportunities` (structs sortable to a smaller size, with
`saved_bytes`), `optimizer_proofs` (total/applied/declined + per-pass
counts from `--opt-notes --json`), `stack_depth` (worst-case bytes +
deepest chain), `bloat` (top-10 symbols + section bytes), `safety`
(files scanned, findings, trust boundaries), `recommendations`.

**Why it is safe to run even under `SWEAT_MCP_READ_ONLY=1`:** it never
takes an `output` path, builds into a private `TempDir` that is deleted
on scope exit, uses `--no-cache` (no `.sweat/cache` writes into your
tree), never executes the artifact it builds, and routes `path`
through the same `checked_path` containment as `sweat_gate`
(absolute canonicalisation, symlink/`..` resolution, `SWEAT_MCP_ROOT`
confinement, `sweat.json` src-escape rejection). The temp binary is
read back as bytes (`BufReader.read_all_bytes_bounded`, 64 MiB cap)
and parsed in pure safe Sweat — no external `readelf`/`objdump`.

Pentest checklist (all must hold; the private test suite asserts them):

1. `sweat_bit_audit(path="/etc/hosts")` → error (outside root).
2. `sweat_bit_audit(path="examples/../../etc")` → error (traversal).
3. Symlinked `sweat.json`/src escaping the package → error.
4. `forbid_unsafe=true` on a fixture containing `unsafe` → `ok:false`
   with safety findings (fail-closed), still valid JSON.
5. `max_bytes=1` / `max_stack_bytes=1` ceilings → `ok:false` +
   `recommendations` naming the violated budget.
6. Under `SWEAT_MCP_READ_ONLY=1`: tool still listed and callable;
   user tree byte-identical afterwards (temp dir gone, no cache).
7. Padded fixture (`{U8,U32,Bool,U64}`-style): `padding_opportunities`
   non-empty with exact `saved_bytes`; reordered fixture: empty.
8. Loop fixture: `optimizer_proofs.total > 0`; ELF checks all true;
   `.text`/`.rodata` page counts match an independent `readelf` parse.

Fix order that converges fastest: **padding first** (pure declaration
reorder, zero risk), **proof shapes second** (restructure the one loop
the notes decline), **bloat third** (split cold code behind `@cold` /
separate fns so DCE + tail partitioning can shed it), **stack last**
(break deep chains / convert tail recursion). Re-run `sweat_bit_audit`
after each fix; finish with `sweat_gate` (+ `sweat_verify` before
release). Budgets are the contract: pin `max_bytes` at your current
stripped size and `max_stack_bytes` at your current worst frame chain
in CI so any future padding/proof regression turns `ok:false`.

---

## 5. Target notes & honest limits

- ELF numbers above are Linux x86-64/AArch64. Mach-O pads `__TEXT` to
  16 KiB and PE32+ aligns sections to 4 KiB/512 B, so cross-target
  files are bigger by construction; `sweat_verify` reports each size —
  compare like with like, never ELF floor vs PE file size.
- `sweat_bit_audit`'s ELF stage is fail-closed: a non-ELF artifact
  (Mach-O/PE from a non-Linux host build) is reported as such with
  `ok:false` and a recommendation to audit the Linux target; it never
  guesses ELF fields from foreign headers.
- Enum *payload* offsets (§2.3) are derived from the same layout
  algorithm `inspect` uses for structs and are cross-validated against
  wrapping structs (`struct S { a: Big, b: U8 }`); `inspect` itself
  reports enum variants, not enum sizes.
- Optimizer rows in §3 describe the pinned 1.1.5 V6 integration
  compiler (`sweatc-v115-v6`; hello 840 B x86-64 / 792 B AArch64,
  96-kernel language-suite exec `PT_LOAD` `FileSiz 0x4ffc` — 5 R E
  pages plus one R `.rodata` page — with the Page-0 hot set running
  through `q5`). Pass names in `--opt-notes` JSONL
  (`regalloc`, `inline`, `licm`, `simd`, `loop-reduce`, `affine-sweep`,
  `columns`, …) are the ground truth per build; if a note you expect
  is absent, the shape ( §3) — not the flag — is the first thing to fix.
- Library-only packages have no executable to parse: the binary/ELF
  stages report `skipped: "library package"` (same rule as
  `sweat_gate`) while layout/proof/stack/safety stages still run.
