# Gap Audit — Intel GPU SLEIGH Coverage

Audit of `ghidra-intelgpu` against its README "gold standard" claims
and against what production-grade Intel GPU EU ISA coverage actually requires.

Scope: SLEIGH constructors, opcode table, variants, ELF loader / analyzer,
test corpus, decode-coverage pipeline.

---

## 1. Current state (factual snapshot)

### 1.1 SLEIGH constructor inventory

| File | Top-level instruction constructors (`^:Mnemonic`) | Subtable rows | Lines |
|---|---:|---:|---:|
| `intelgpu_base.sinc`     | 0   | 48  (Pred, CondMod, Sat, BrTarget, Imm32Val, *Type) | 447 |
| `intelgpu_alu.sinc`      | 98  | 0   | 883 |
| `intelgpu_flow.sinc`     | 50  | 2   | 502 |
| `intelgpu_memory.sinc`   | 21  | 0   | 247 |
| `intelgpu_misc.sinc`     | 41  | 5   | 467 |
| **Total**                | **210 instruction constructors** | **55 subtable rows** | **2,546** |

Combined (instruction + subtable) constructor headers: **316** — still well
below the **503** quoted in `README.md` lines 5, 19, and 274.

Unique mnemonic stems across all `.sinc` files: **112** (counting `IF` and
`IF.z`/`IF.nz`/... as separate variants of the same opcode).

### 1.2 Architecture variants (`intelgpu.ldefs`)

5 variants, matching README: `Gen9`, `Gen12`, `XeHPG`, `XeHPC`, `Xe2`.

All five `.slaspec` files have **identical bodies** — each one is just
`@include` of the same five `.sinc` files. No per-variant gating, no version
tokens, no variant-conditional constructors. Functionally this is **one
SLEIGH spec exposed under five `LanguageID`s.**

### 1.3 Opcode table (`docs/opcodes.csv`)

- Rows (excluding header): **70** distinct opcodes
- README claims **"67 instructions"** at line 192 — README is **stale by 3
  rows**, not the other way around (under-claim, low risk).
- Header / categories: `opcode_hex, opcode_dec, mnemonic, category, operands,
  description`.

### 1.4 Test corpus (`test/kernels/`, `test/sycl/`)

- `test/kernels/*.bin`: **118 files** (README says "100+" — accurate).
- `test/sycl/*.cpp|.cl`: **20 source kernels** + 2 compile drivers.
- Target tags observed across binaries: `gen9`, `tgllp`, `dg2`, `mtl`, `pvc`,
  `bmg` (Battlemage / Xe2). All five variants represented.

### 1.5 Decode coverage (live run of `scripts/decode_coverage.py`)

Ran the script — non-destructive, prints only.

```
Opcodes table: 70 known opcodes from docs/opcodes.csv
OVERALL                                   26190  26190     0  100.0%
```

**100% decode coverage against the project's own opcode table** across all
118 binaries (26,190 instructions). This is the headline-positive result of
the audit — but see Section 4 for the caveat.

### 1.6 Java analyzer / loader inventory

| File | Lines | Role |
|---|---:|---|
| `IntelGpuAnalyzer.java` | 688 | Post-disasm: `.ze_info` parse, send-msg decode, predication & barrier annotation, XMX/DPAS tile grouping, memory pattern classification |
| `IntelGpuLoader.java`   | 399 | ZE Binary ELF loader (`EM_INTELGT = 205`) |
| `IntelGpu_ElfExtension.java`        | 37  | Ghidra ELF extension hook |
| `IntelGpu_ElfRelocationHandler.java`| 32  | Reloc dispatcher (stub-grade) |

Plus 12 Ghidra Java analysis scripts under `scripts/` (Annotate*, Analyze*,
Disassemble*, Decomp*, etc.) and 8 Python tools.

---

## 2. Gaps vs production-grade Intel GPU coverage

### 2.1 Aspirational-vs-actual constructor count (CRITICAL)

README repeatedly states **503 constructors**. Actual count is **210
top-level / 316 including subtable rows / 112 unique mnemonics**.

The 503 figure may be the *expected* total once each instruction is
specialized across the full type-cross — e.g. `ADD` × {f, hf, df, bf, d, ud,
w, uw, b, ub, q, uq} × {sat, no-sat} × {cond_mod variants}. Today, those
specializations live in **subtables** (`DstType`, `Src0Type`, `Src1Type`,
`CondMod`, `Sat`) and are *not* enumerated as separate constructors. That is
arguably more elegant, but it breaks the headline number.

**Fix path:** either correct the README to "210 instruction constructors +
55 subtable rows covering all type-cross variants," or explode the typed
variants into constructors to literally hit ~500. Recommend option A —
factoring through subtables is the right SLEIGH idiom.

### 2.2 No per-variant gating

All five `.slaspec` files are byte-for-byte identical apart from comment
banners (verified: each just `@include`s the same five `.sinc` files).
Consequences:

- **Xe2 (Battlemage) deltas vs Xe-HPG are not modeled.** Xe2 changes EU
  threading (8-wide -> 16-wide native), removes legacy compaction patterns,
  introduces new send sub-functions (BTD2, TGM updates), and reorganizes the
  sampler message descriptor. The current spec decodes Xe2 binaries by
  pretending they are Xe-HPG. Round-trip is lossy.
- **Gen9 vs Xe-HPC same SLA file** — Gen9 lacks DPAS entirely, has 8-bit
  opcodes (`bits[6:0]`) but different DepCtrl semantics, and supports Align16
  which Xe deprecated. The current Gen9 spec accepts DPAS, which is wrong.
- **XeHPC (Ponte Vecchio)** introduces DPASW (already present in
  `intelgpu_misc.sinc` lines 427-445) but the constructor is **not gated** to
  XeHPC+; Gen9 will accept a DPASW that it cannot execute.

### 2.3 XMX / DPAS coverage incomplete

- DPAS untyped form: present in `intelgpu_alu.sinc` (opcode 0x57).
- DPAS typed variants (hf, bf, ub, b, u4, s4): **intentionally removed** per
  comments in `intelgpu_misc.sinc:287-288` ("Typed variants removed --
  untyped DPAS in alu.sinc covers all dst_type"). This is decodable but
  loses the type-specific p-code semantics needed for accurate decompilation
  of BF16/INT8/INT4 matrix kernels.
- **No INT4 (u4/s4) p-code modeling.** Xe-HPG+ supports INT4 systolic; the
  current spec treats them as opaque.
- **Repeat-count / systolic depth fields** (DPAS rcount, sdepth in bits
  [11:8]/[15:12] of the descriptor) are not surfaced as separate display
  operands.

### 2.4 Send / sampler message descriptors

- Generic `SEND` / `SENDC` / `SENDS` / `SENDSC` (0x31-0x34) decode bytes but
  the **31-bit ExDesc + 32-bit MsgDesc are passed through as opaque immediates.**
  No sub-decoding of:
  - SFID (UGM/UGML/TGM/SLM/URB/BTD/Sampler/RTW/Gateway)
  - Message length / response length
  - Address model (A32 / A64 / BSS / SS)
  - LSC opcode field (load / store / atomic / prefetch / fence variants)
  - Cache control (L1/L3 hints)
  - Sampler simd mode and message type
- Java `IntelGpuAnalyzer.annotateInstructions` does some post-hoc descriptor
  decoding at comment level — useful but **not in p-code**, so decompiler
  cannot reason about memory effects.

### 2.5 Compaction (64-bit form) coverage

- `cmpt_ctrl=1` constructors exist for NOP, SYNC, a few flow ops, but the
  general 64-bit-compacted form (which Intel uses for ~30-40% of real-world
  EU instructions) is not systematically modeled. The compaction control
  table (CMPT0..CMPT4 indices into the compaction tables stored in kernel
  metadata) is not decoded.

### 2.6 Memory regions / address spaces

- `intelgpu.pspec` likely defines a single default space; SLM (shared local),
  scratch, URB, surface-bound memory should be **distinct Ghidra address
  spaces** for the decompiler to track aliasing correctly. (Not verified per
  read-only constraint — flagged for review.)

### 2.7 Decode-coverage methodology caveat

The 100% rate is measured **against the project's own 70-row opcodes.csv**,
not against ground-truth `iga64` disassembly. A binary containing an opcode
*not in the table* would be filtered out before counting. The number proves
**internal consistency**, not **external correctness**. To claim
production-grade coverage, the pipeline needs an `iga64` golden-output diff.

### 2.8 Relocation handler is a stub

`IntelGpu_ElfRelocationHandler.java` is 32 lines. Real ZE binaries use
relocation types `R_ZE_*` (per-symbol address fixups for kernel arg buffers,
SLM offsets, scratch base, sampler indices). Stub handler will silently
no-op these.

---

## 3. Recommended next milestones

1. **Honest constructor accounting (low effort, high integrity).**
   Update README to reflect the 210 / 316 / 112 split, or generate the typed
   cross-product explicitly via macros if the 503 number must be preserved.

2. **Per-variant gating (high effort, high value).**
   Split `.sinc` files into a common core + `_gen9.sinc`, `_xe_hpg.sinc`,
   `_xe2.sinc` overlays. Gate DPAS/DPASW/XMX on XeHPG+, gate Xe2 LSC sub-ops
   on Xe2.

3. **iga64 golden-output diff harness.**
   For each test binary, run `iga64 -d`, parse the canonical mnemonics, and
   diff against Ghidra disassembly. Replace the self-consistent
   `decode_coverage.py` rate with this externally-validated rate.

4. **Send descriptor sub-decoding in SLEIGH p-code.**
   Express SFID-routed semantics (loads vs stores vs atomics vs fences) so
   the decompiler can recover memory effects. This is the single biggest
   reverse-engineering win.

5. **DPAS typed variants + INT4 systolic p-code.**
   Restore the typed DPAS constructors (or template-generate them) so BF16
   GEMM kernels decompile with correct accumulator widths.

6. **Compaction table runtime support.**
   Parse the CMPT tables from kernel metadata and feed them to a SLEIGH
   context register so 64-bit compacted forms expand correctly.

7. **Real ZE relocation handler.**
   Implement at least `R_ZE_SYM_ADDR`, `R_ZE_SYM_ADDR_32`, `R_ZE_PER_THREAD_PAYLOAD_OFFSET`.

8. **Address-space split in `intelgpu.pspec`.**
   Separate spaces for SLM, scratch, URB, surface-bound memory.

---

## 4. Risk flags

| # | Flag | Severity | Notes |
|---|---|---|---|
| R1 | README claims **503 constructors**; actual top-level **210** | **HIGH** | Contradicts the most prominent metric on the project landing page; appears 3+ times (line 5, 19, 274). |
| R2 | README claims **67 opcodes**; actual **70** | LOW | Under-claim, but stale. |
| R3 | "5 architecture variants" advertised as differentiating — actually 5 identical `LanguageID`s pointing at the same `.sinc` set | **HIGH** | Misleading; competitors (ghidra-cuda 1 variant, ghidra-amdgpu 6 variants) are compared on a metric this project does not actually meet in spirit. |
| R4 | Decode coverage 100% is **against own opcode table**, not external ground truth | MEDIUM | Self-fulfilling metric; needs `iga64` cross-check before being quoted as production-grade. |
| R5 | DPAS/DPASW available on Gen9 in current spec (no gating) | MEDIUM | Decoder accepts impossible binaries silently. |
| R6 | Xe2 (Battlemage) decoded as XeHPG; no Xe2-specific deltas | MEDIUM | Xe2 corpus binaries decode "successfully" but mnemonics may be wrong for new sub-functions. |
| R7 | Send/sampler MsgDesc not sub-decoded in p-code | MEDIUM | Decompiler cannot model memory effects of `send`; limits real-world RE value. |
| R8 | Relocation handler is a 32-line stub | MEDIUM | Multi-kernel ZE binaries with cross-references won't link correctly in Ghidra. |
| R9 | Compaction (64-bit form) only spot-modeled | LOW-MED | ~30-40% of real-world instructions use compaction; partial coverage may explain undetected mis-decodes. |

**Bottom line:** the project is a strong **decoder-skeleton + corpus + ELF
loader**, but the README markets it as feature-complete production-grade
when it is closer to "100% coverage of the **subset of opcodes we listed**,
with all five variants sharing one spec." R1, R3, and R4 should be resolved
before this is presented externally as a gold-standard reference.
