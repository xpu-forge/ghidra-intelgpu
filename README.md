<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# ghidra-intelgpu

A Ghidra processor module for disassembling and decompiling Intel GPU machine code from ELF compute kernels produced by the Intel oneAPI / Level Zero / OpenCL toolchain.

Supports **5 GPU architecture families** spanning Gen9 through Xe2, with **210 top-level instruction constructors (316 including subtable rows / 112 unique mnemonics)**, an ELF loader, and a test corpus of real `ocloc`-compiled GPU binaries.

> **Status / known gaps:** the five variants share a common `.sinc` base but now have **per-variant gating** via `intelgpu_<variant>_ext.sinc` — DPAS / ADD3 / BFN are gated Xe-HPG+, DPASW is Xe-HPC-only, and SRND is Xe-HPC/Xe2-only (pinned by `tests/test_dpas_gating.py`). Remaining ungated suspects — LSC sub-ops and Gen9 8-bit-immediate forms — are tracked in [`TODO_GATING.md`](TODO_GATING.md) item 4. Decode-coverage figures below are measured against this project's own 70-row opcode table, **not** against external `iga64` ground truth. DPAS typed variants (hf/bf/ub/b/u4/s4) have been intentionally collapsed into a single untyped form, and send/sampler `MsgDesc` is currently passed through as an opaque immediate in p-code (decoded only as comments by the Java analyzer). See [`docs/GAP_AUDIT.md`](docs/GAP_AUDIT.md) for the full audit.

| Generation | Sleigh Variant | GPUs | Architecture | Year |
|------------|---------------|------|--------------|------|
| Gen9 | Gen9 | HD 530, Iris 540/550, UHD 620/630 | Skylake / Kaby Lake / Coffee Lake | 2015–2018 |
| Gen12 / Xe-LP | Gen12 | Iris Xe (Tiger Lake), DG1 | Tiger Lake / DG1 | 2020–2021 |
| Xe-HPG | XeHPG | Arc A770/A750/A580 | DG2 / Alchemist | 2022 |
| Xe-HPC | XeHPC | Data Center GPU Max 1100/1550 | Ponte Vecchio | 2023 |
| Xe-LPG | XeHPG | Meteor Lake iGPU | Meteor Lake | 2023 |
| Xe2 | Xe2 | Arc B580/B570, Lunar Lake iGPU | Battlemage / Lunar Lake | 2024 |

## Features

- **ZE Binary ELF loading** — drag-and-drop Intel GPU ELF files (EM_INTELGT / e_machine 0xCD / 205) into Ghidra with automatic architecture detection from ELF flags
- **210 top-level instruction constructors** (plus 55 subtable rows; 316 constructor headers total, covering 112 unique mnemonics) across 5 Sleigh include files — ALU, float (f/hf/df/bf), integer (d/ud/w/uw/b/ub/q/uq), control flow, memory (send/sync), and miscellaneous (DPAS, PLN, BFI, type conversions). Typed cross-products are factored through `DstType`/`Src0Type`/`Src1Type`/`CondMod`/`Sat` subtables rather than enumerated per-constructor.
- **Dual-width instruction decoding** — 128-bit uncompacted and 64-bit compacted encodings, distinguished by bit 29 of DWORD 0
- **Full register file** — 128 GRFs (r0–r127, 32 bytes each), 64-bit pairs (r0_64–r63_64), flag registers (f0.0/f0.1/f1.0/f1.1), accumulators (acc0/acc1), address register (a0), and architectural registers (cr0, sr0, ip)
- **Per-instruction predication** — flag register guards modeled with opaque P-code to prevent decompiler branch elimination
- **Type-suffixed instructions** — `ADD.f`, `MUL.ud`, `MOV.hf`, `DPAS.bf` etc. showing the data type from the instruction encoding
- **Send message annotation** — SEND/SENDC/SENDS/SENDSC bytes decode, and the `IntelGpuAnalyzer` Java pass annotates SFID (UGM, SLM, URB, Sampler, Render Target), address type (Stateless A64, BTI, SLM), and message type (Load/Store/Atomic/Fence) as Ghidra comments. **The 31-bit ExDesc + 32-bit MsgDesc are still passed through as opaque immediates in SLEIGH p-code**, so the decompiler cannot yet reason about memory effects of `send` (see [`docs/GAP_AUDIT.md`](docs/GAP_AUDIT.md) §2.4)
- **XMX matrix operations** — DPAS (Dot Product Accumulate Systolic) decoded in a single untyped form. Typed variants (hf/bf/ub/b/u4/s4) and INT4 systolic p-code are *not* currently modeled; they are intentionally collapsed for now (see [`docs/GAP_AUDIT.md`](docs/GAP_AUDIT.md) §2.3)
- **Structured control flow** — IF/ELSE/ENDIF, WHILE/BREAK/CONT with conditional variants (.z/.nz/.g/.ge/.l/.le), plus unstructured GOTO/JOIN
- **12 analysis scripts** — divergence, cross-lane ops, memory patterns, tensor/matrix ops, parameter inference, and utility scripts
- **Production test corpus** — 100+ real `ocloc`-compiled ZE Binary ELFs across 5 GPU targets (Gen12, Xe-HPG, Xe-HPC, Xe-LPG, Xe2) plus synthetic validation binaries
- **Python analysis tools** — opcode frequency analysis, decode coverage tracking, ZE Binary section extraction, and CI test runner

## Installation

### From ZIP

1. Download the latest release ZIP from [Releases](https://github.com/xpu-forge/ghidra-intelgpu/releases)
2. Open Ghidra
3. **File → Install Extensions**
4. Click the **+** button and select the ZIP file
5. Restart Ghidra

### Build from source

Requires Java 21+ and Gradle 8.5+.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.4_PUBLIC
gradle buildExtension
```

This produces `dist/ghidra_<version>_ghidra-intelgpu.zip`. Install via **File → Install Extensions**.

### Verify Sleigh compilation

```bash
$GHIDRA_INSTALL_DIR/support/sleigh -a data/languages
```

## Usage

### Loading a ZE Binary in the GUI

1. **File → Import File** and select an Intel GPU ELF binary (`.bin` from `ocloc` or Level Zero)
2. Ghidra auto-detects EM_INTELGT (205) and selects the correct architecture variant
3. Click **Analyze** — the `IntelGpuAnalyzer` runs automatically:
   - Force-disassembles all executable blocks at 8-byte boundaries
   - Parses `.ze_info` sections for kernel metadata (SIMD size, GRF count, SLM size, arguments)
   - Annotates SEND messages with decoded descriptors
   - Marks barriers, control flow, and matrix operations
4. Open the **Decompiler** window to see C-like pseudocode

### Headless analysis

```bash
$GHIDRA_INSTALL_DIR/support/analyzeHeadless /tmp/project Test \
    -import test/kernels/saxpy_dg2_saxpy.bin \
    -processor "IntelGPU:LE:64:XeHPG" -cspec zebin \
    -scriptPath scripts \
    -postScript AnalyzeGPU.java \
    -postScript DecompToFile.java
```

### Compiling test kernels

**With ocloc (recommended — produces real GPU machine code):**

```bash
# Install ocloc from Intel compute-runtime package
# Ubuntu/Debian: apt install intel-ocloc
# Or use Docker:

docker run --rm --platform linux/amd64 \
    -v $(pwd)/test:/workspace \
    intel/oneapi-basekit:latest \
    bash -c 'apt-get update -qq && apt-get install -y -qq intel-ocloc && \
    ocloc compile -file /workspace/sycl/saxpy.cl -device dg2 \
    -out_dir /workspace/kernels'
```

**Multi-target compilation:**

```bash
# Compile for all supported targets
for target in tgllp dg2 pvc mtl bmg; do
    ocloc compile -file kernel.cl -device $target -out_dir kernels/
done
```

**With icpx (SYCL/DPC++ compiler):**

```bash
icpx -fsycl -fsycl-targets=spir64_gen -Xs "-device dg2" kernel.cpp -o kernel.bin
```

### Validating against iga64

Use Intel's GPU assembler/disassembler as ground truth:

```bash
# Install iga64 from Intel Graphics Compiler (IGC)
iga64 -d -p xe-hpg kernel.bin          # Disassemble Xe-HPG binary
iga64 -d -p gen12 kernel_tgllp.bin     # Disassemble Gen12 binary
```

## Architecture Details

### Instruction Encoding

Intel GPU instructions are either **128-bit (16 bytes)** or **64-bit compacted (8 bytes)**. Bit 29 of DWORD 0 (`cmpt_ctrl`) distinguishes the two:

```
128-bit (uncompacted):
┌─────────────┬─────────────┬─────────────┬─────────────┐
│   DWORD 0   │   DWORD 1   │   DWORD 2   │   DWORD 3   │
│ Opcode+Ctrl │  Dst+Src0   │ Src0+Src1   │ Src1/Imm32  │
└─────────────┴─────────────┴─────────────┴─────────────┘
  [6:0] opcode    [7:0] dst_reg  [0:0] src0_rf   [0:31] imm32
  [11:8] exec_sz  [15:19] type   [5:6] src0_mod  [2:3] src1_mod
  [15:13] pred    [24:31] src0   [21:28] src1     [13:17] src1_type
  [19:16] cmod
  [24] saturate
  [29] compact=0

64-bit (compacted):
┌─────────────┬─────────────┐
│   DWORD 0   │   DWORD 1   │
│ Opcode+Ctrl │  Dst+Src0+1 │
└─────────────┴─────────────┘
  [29] compact=1
```

### Register File

| Register Set | Range | Size | Description |
|---|---|---|---|
| GRF | r0–r127 | 32 bytes each | General register file (4KB per thread) |
| GRF pairs | r0_64–r63_64 | 64 bits | For DF/Q operations |
| Flag | f0.0, f0.1, f1.0, f1.1 | 16 bits each | Predication |
| Accumulator | acc0, acc1 | 32 bits | MAC/MACH results |
| Address | a0 | 32 bits | Indirect addressing |
| Control | cr0 | 32 bits | Rounding mode, denorm control |
| State | sr0 | 32 bits | Thread info (ID, etc.) |
| IP | ip | 64 bits | Instruction pointer |

### Data Types

| Code | Type | Size | Description |
|---|---|---|---|
| :ub | unsigned byte | 1B | 8-bit unsigned integer |
| :b | signed byte | 1B | 8-bit signed integer |
| :uw | unsigned word | 2B | 16-bit unsigned integer |
| :w | signed word | 2B | 16-bit signed integer |
| :ud | unsigned dword | 4B | 32-bit unsigned integer |
| :d | signed dword | 4B | 32-bit signed integer |
| :uq | unsigned qword | 8B | 64-bit unsigned integer |
| :q | signed qword | 8B | 64-bit signed integer |
| :hf | half float | 2B | IEEE 754 FP16 |
| :f | float | 4B | IEEE 754 FP32 |
| :df | double float | 8B | IEEE 754 FP64 |
| :bf | bfloat16 | 2B | Brain floating point |

### Memory Model

| Space | SFID | Address | Description | CUDA Equivalent |
|---|---|---|---|---|
| Stateless (A64) | UGM (0) | 64-bit VA | Global memory | Global memory |
| SLM | SLM (3) | 32-bit local | Per-workgroup scratchpad | `__shared__` |
| BTI | UGM (0) | Surface index | Binding table surfaces | Texture memory |
| Scratch | UGM (0) | Per-thread | Register spill area | Local memory |
| URB | URB (4) | Fixed-function | Pipeline interface | N/A |
| Sampler | Sampler (7) | Coordinates | Texture sampling | `tex2D()` |

### Opcode Map (70 instructions)

See [docs/opcodes.csv](docs/opcodes.csv) for the complete reference. Note: decode-coverage figures reported by `scripts/decode_coverage.py` measure 100% against this 70-opcode table (i.e. self-consistency across the project's own corpus), **not** against external `iga64` ground-truth disassembly — see [`docs/GAP_AUDIT.md`](docs/GAP_AUDIT.md) §2.7. Key categories:

| Range | Category | Examples |
|---|---|---|
| 0x00 | Control | NOP |
| 0x01 | ALU | MOV |
| 0x03–0x0A | Special | MOVI, SMOV |
| 0x20–0x2F | Flow | JMPI, IF, ELSE, ENDIF, WHILE, BREAK, CALL, RET, HALT |
| 0x30 | Sync | SYNC.BAR, SYNC.ALLRD, SYNC.ALLWR, SYNC.FENCE |
| 0x31–0x34 | Memory | SEND, SENDC, SENDS, SENDSC |
| 0x38 | Math | INV, LOG, EXP, SQRT, RSQ, SIN, COS, POW, FDIV |
| 0x40–0x50 | Integer ALU | ADD, MUL, AVG, FRC, RND*, MAC, MACH, ADDC, SUBB, LZD, CBIT |
| 0x51–0x5C | Advanced | BFI, BFE, BFREV, DP4A, ADD3, DPAS, MAD, LRP, CMP, MADM |
| 0x60–0x6C | Logic/Shift | AND, OR, XOR, NOT, SHR, SHL, ASR, ROR, ROL, DIM, PLN, LINE, SEL |
| 0x7F | Debug | ILLEGAL |

## Analysis Scripts

Run via **Script Manager** in the Ghidra GUI or with `-postScript` in headless mode:

| Script | Description |
|---|---|
| **AnalyzeGPU.java** | Master runner — invokes all analysis scripts in sequence |
| **AnnotateDivergence.java** | Marks IF/ELSE/ENDIF/WHILE/BREAK/GOTO/JOIN and flag predication |
| **AnnotateShuffles.java** | Identifies cross-lane operations via region descriptors and SLM patterns |
| **AnalyzeMemoryPatterns.java** | Classifies SEND by SFID: UGM (global), SLM (shared), URB, Sampler |
| **AnnotateTensorOps.java** | Finds and groups DPAS (XMX matrix) instruction sequences into tiles |
| **InferParamTypes.java** | Infers kernel parameter types from .ze_info metadata and usage patterns |
| **DumpUnknown.java** | Lists all undecoded instructions with hex bytes for coverage analysis |
| **DisassembleAll.java** | Force-disassembles all executable blocks at 8-byte boundaries |
| **DisassembleEntry.java** | Creates functions from symbol table entries |
| **DecompToFile.java** | Exports decompiler output to `/tmp/ghidra_decompile_intelgpu.txt` |
| **DecompileTest.java** | Prints instruction frequency, function list, and decompiler output |
| **PrintDisassembly.java** | Prints full disassembly listing with annotations |

## Python Tools

| Script | Description |
|---|---|
| `scripts/decode_coverage.py` | Measure % of instructions decoded vs unknown across test binaries |
| `scripts/opcode_frequency.py` | Analyze opcode frequency distribution per target |
| `scripts/extract_ze_kernels.py` | Extract kernel sections from ZE Binary ELFs |
| `scripts/dump_ze_sections.py` | Dump all sections from a ZE Binary for debugging |
| `scripts/analyze_encodings.py` | Parse iga64 disassembly to build encoding database |
| `scripts/generate_test_corpus.py` | Generate synthetic ZE Binary test ELFs |
| `scripts/generate_sbom.py` | CycloneDX SBOM generation |
| `scripts/ci_test.sh` | CI test runner (Sleigh validation + Python tests + coverage) |

## Test Corpus

The test corpus includes **100+ binary files** compiled with `ocloc` from real OpenCL kernels:

| Kernel | Description | Category |
|---|---|---|
| saxpy | y = a*x + y | Basic ALU |
| matmul | Matrix multiplication (naive) | Compute-bound |
| reduce | Tree reduction with SLM | Shared memory |
| conv2d | 3x3 convolution | Stencil |
| transpose | SLM-tiled matrix transpose | Memory pattern |
| bitwise | AND/OR/XOR/SHL/SHR/popcount | Bit manipulation |
| math_funcs | sin/cos/exp/log/sqrt/rsqrt | Math pipe |
| atomic_hist | Atomic histogram | Atomics |
| gemm_naive | GEMM (alpha*A*B + beta*C) | Production compute |
| gemm_tiled | Tiled GEMM with SLM | Production compute |
| softmax | Softmax with reduction | DNN |
| layernorm | Layer normalization | DNN |
| batch_norm | Batch normalization | DNN |
| relu_forward | ReLU/GELU/Sigmoid activations | DNN |
| fft_radix2 | Radix-2 FFT butterfly | Signal processing |
| im2col | Image to column (convolution prep) | DNN |
| adam_update | Adam optimizer step | DNN training |
| embedding_lookup | Embedding table lookup | NLP |

Each kernel is compiled for **5 GPU targets**: tgllp (Gen12), dg2 (Xe-HPG), pvc (Xe-HPC), mtl (Xe-LPG), bmg (Xe2).

## Comparison with Related Projects

| Feature | ghidra-intelgpu | [ghidra-cuda](https://github.com/xpu-forge/ghidra-cuda) | [ghidra-amdgpu](https://github.com/xpu-forge/ghidra-amdgpu) |
|---|---|---|---|
| ISA | Intel Gen9–Xe2 | NVIDIA SASS (Ampere+) | AMD RDNA/CDNA |
| Sleigh constructors | **210 top-level / 316 incl. subtables / 112 unique mnemonics** | 288 | ~350 |
| Architecture variants | **5 `LanguageID`s** (per-variant gating via `_ext.sinc`: DPAS/ADD3/BFN Xe-HPG+, DPASW Xe-HPC, SRND Xe-HPC/Xe2) | 1 (sm_80) | 6 |
| ELF machine type | EM_INTELGT (205) | EM_CUDA (190) | EM_AMDGPU (224) |
| Custom loader | Yes (IntelGpuLoader) | No (scripts only) | Yes (AmdgpuLoader) |
| Test binaries | 100+ (real ocloc) | 68 (cubins) | 82 (code objects) |
| Matrix ops | DPAS (XMX) | Tensor Core (HMMA) | MFMA (CDNA) |

## Building the Test Corpus

### Docker (recommended)

```bash
docker run --rm --platform linux/amd64 \
    -v $(pwd)/test:/workspace \
    intel/oneapi-basekit:latest \
    bash -c 'apt-get update -qq && apt-get install -y -qq intel-ocloc && \
    bash /workspace/sycl/compile_all.sh /workspace/kernels'
```

### Capturing kernels from real applications

Set these environment variables to dump ZE Binary ELFs from any Level Zero / OpenCL application:

```bash
# Intel compute-runtime debug dump
export NEOReadDebugKeys=1
export DumpZEBin=1                    # Full ZE Binary ELF files
export DumpKernels=1                  # Kernel source + binary

# IGC shader dumps
export IGC_ShaderDumpEnable=1         # All compilation artifacts
export IGC_DumpToCustomDir=/tmp/igc   # Output directory
```

Then run any Intel GPU workload (oneMKL, oneDNN, SYCL application, OpenCL benchmark). The dumped `.elf` files can be loaded directly into Ghidra.

## References

### Intel Documentation
- [Intel GPU ISA Reference (Xe)](https://www.intel.com/content/www/us/en/docs/oneapi/optimization-guide-gpu/)
- [Programmer's Reference Manual — Execution Units](https://01.org/linuxgraphics)
- [ZE Binary Format Specification](https://github.com/intel/intel-graphics-compiler/tree/master/IGC/ZEBinWriter/zebin/spec)
- [Level Zero Specification](https://github.com/oneapi-src/level-zero-spec)

### Intel Open Source
- [Intel Graphics Compiler (IGC)](https://github.com/intel/intel-graphics-compiler) — compiler source, ZE Binary writer, vISA
- [Intel Compute Runtime (NEO)](https://github.com/intel/compute-runtime) — OpenCL/L0 runtime, `ocloc`, built-in kernels
- [Intel GPU Tools (iga64)](https://github.com/intel/intel-graphics-compiler) — GPU assembler/disassembler
- [OpenCL Intercept Layer](https://github.com/intel/opencl-intercept-layer) — runtime ISA extraction

### Related Projects
- [ghidra-cuda](https://github.com/xpu-forge/ghidra-cuda) — NVIDIA SASS disassembler for Ghidra
- [ghidra-amdgpu](https://github.com/xpu-forge/ghidra-amdgpu) — AMD GPU (RDNA/CDNA) disassembler for Ghidra

## Licence

AGPL-3.0-or-later. Copyright (c) 2026 Christopher Wright.

Free for academic, personal, and open-source use: use it, modify it, and
redistribute it, provided you release your changes under the same licence.
This includes running it as a network service — the AGPL's section 13 applies.

If you cannot or do not wish to comply with the AGPL — for example, to use
this module inside a proprietary product — a separate commercial licence is
available. Contact the copyright holder at cwright7101@gmail.com or via
https://github.com/cwright7101.

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Note that
contributors are asked to grant an additional licensing right so that the
commercial option above can continue to be offered.
