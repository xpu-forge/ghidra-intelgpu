<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# ghidra-intelgpu

A Ghidra processor module for disassembling and decompiling Intel GPU machine code from ELF compute kernels produced by the Intel oneAPI / Level Zero / OpenCL toolchain.

Supports four Xe-generation architecture variants (Gen12/Xe-LP, Xe-HPG, Xe-HPC, Xe2), an ELF loader, and a test corpus of real `ocloc`-compiled GPU binaries. The disassembly syntax deliberately matches `iga64`'s, so it can be diffed against Intel's own disassembler rather than eyeballed.

> **Accuracy.** On 26,085 instructions from 104 `ocloc`-produced kernels spanning
> Gen12/Xe-LP, Xe-HPG, Xe-LPG, Xe-HPC and Xe2, this module renders **100%** of
> instructions **exactly** as Intel's own disassembler (`iga64`) does — operand
> for operand, including register, sub-register, region, type, immediate,
> source modifier, saturation, predicate, execution size and offset, and
> conditional modifier. Not one instruction in the corpus is left undecoded, and
> not one disagrees. Gen9 is not decoded at all — its encoding is a third family
> that has not been derived and there is no Gen9 corpus here to check it
> against. The software-scoreboard annotation `iga64` prints in `{...}` is not
> rendered and is excluded from that figure. Method, per-platform and per-family
> breakdown, and the reproduction recipe: [`docs/ACCURACY.md`](docs/ACCURACY.md)
> and [`scripts/accuracy/README.md`](scripts/accuracy/README.md).
>
> **And what that figure does not cover.** A corpus is a sample of what one
> compiler emits, so it can say nothing about a word that compiler never emits,
> and nothing about a word that is not a valid instruction at all. Measured over
> **560,000 pseudo-random words** — the opcode field driven over its whole range,
> the compaction bit set both ways, and branch targets made to land inside the
> blob — this module agrees with `iga64` on **81.87%**: where `iga64` decodes the
> word it renders the same text 69.67% of the time, and where `iga64` refuses
> the word it correctly declines to name an instruction 83.11% of the time. That
> sweep is what found `~` on the boolean operations, the eleven opcodes that
> read the source-modifier field as something else, and `movi` being a
> two-source form; all three are fixed, and none of them is reachable from the
> corpus. The two figures measure different things and both are real. The 81.87%
> is the one to quote about the encoding.
>
> This replaces an earlier "100% decode coverage" figure. That number counted
> opcodes against the module's own opcode table, and that table was wrong: `mov`
> decoded as `or`, `and` as `shl`, `nop` as `and`. Measured the same way as
> above, the module agreed with `iga64` on **0.00%** of the corpus while
> reporting full coverage, because nothing failed to decode. Opcode counts
> cannot detect that; only a diff against a vendor disassembler can. The two
> figures are not comparable, and only the second one means anything.

| Generation | Sleigh Variant | GPUs | Architecture | Year | Measured accuracy |
|------------|---------------|------|--------------|------|-------------------|
| Gen9 | Gen9 | HD 530, Iris 540/550, UHD 620/630 | Skylake / Kaby Lake / Coffee Lake | 2015–2018 | **not decoded** |
| Gen12 / Xe-LP | Gen12 | Iris Xe (Tiger Lake), DG1 | Tiger Lake / DG1 | 2020–2021 | 100% (5,491) |
| Xe-HPG | XeHPG | Arc A770/A750/A580 | DG2 / Alchemist | 2022 | 100% (6,152) |
| Xe-LPG | XeHPG | Meteor Lake iGPU | Meteor Lake | 2023 | 100% (6,133) |
| Xe-HPC | XeHPC | Data Center GPU Max 1100/1550 | Ponte Vecchio | 2023 | 100% (4,391) |
| Xe2 | Xe2 | Arc B580/B570, Lunar Lake iGPU | Battlemage / Lunar Lake | 2024 | 100% (3,918) |

## Features

- **ZE Binary ELF loading** — drag-and-drop Intel GPU ELF files (EM_INTELGT / e_machine 0xCD / 205) into Ghidra with automatic architecture detection from ELF flags
- **Generated from measured encodings.** `scripts/gen_sleigh.py` builds the per-variant `.sinc` files from the tables in `data/encoding/`, whose entries were read back from `iga64` — see [`docs/ENCODING.md`](docs/ENCODING.md). The two Xe encoding families (Gen12/Xe-HPG, and Xe-HPC/Xe2, which move four control fields to make room for a wider software scoreboard) are generated from the same source.
- **Dual-width instruction decoding** — 128-bit uncompacted and 64-bit compacted encodings, distinguished by bit 29 of DWORD 0
- **Full register file** — 128 GRFs (r0–r127, 32 bytes each), 64-bit pairs (r0_64–r63_64), flag registers (f0.0/f0.1/f1.0/f1.1), accumulators (acc0/acc1), address register (a0), and architectural registers (cr0, sr0, ip)
- **Per-instruction predication** — flag register guards modeled with opaque P-code to prevent decompiler branch elimination
- **`iga64`-compatible syntax** — `(W) add (16|M0) r6.0<1>:d r2.0<1;1,0>:d r10.0<0;1,0>:d`: option prefix, execution size and offset, conditional modifier and flag register, and full operands with sub-register, region and type
- **`send` / `sendc` fully decoded** — message type, destination, both sources with the source-1 length, and both descriptors. The two descriptors are assembled from five and four fragments scattered across the word; no token tiling can hold them (the top nibble of the message descriptor needs bytes 8 and 15, and the bit above it byte 6), so they are reassembled in the constructor's disassembly action. The `IntelGpuAnalyzer` Java pass additionally annotates SFID, address type and message type as Ghidra comments
- **Three-source form fully decoded** — `mad`, `add3`, `bfn`, `csel`, in both the 128-bit and the compacted encoding. Its layout is distinct: a two-bit vertical stride split across the word, three-bit types with one float/integer selector bit shared by all four operands, a 16-bit immediate rather than 32, and — on Gen12 only — a destination sub-register that uses two bits in 8-byte units where every other operand uses five in one. `bfn`'s boolean function is one of 256 truth-table renderings, in the bits the other three take their conditional modifier and source modifiers from
- **Structured control flow** — `if`/`else`/`endif`, `while`/`break`, `goto`/`join`/`jmpi`, with relative targets resolved to addresses (100% agreement with `iga64` on the corpus)
- **12 analysis scripts** — divergence, cross-lane ops, memory patterns, tensor/matrix ops, parameter inference, and utility scripts
- **Production test corpus** — 104 real `ocloc`-compiled ZE Binary ELFs across 5 GPU targets (Gen12, Xe-HPG, Xe-HPC, Xe-LPG, Xe2), plus 13 hand-assembled fixtures that `iga64` rejects as invalid machine code and which are therefore excluded from the accuracy measurement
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
python3 scripts/gen_sleigh.py                    # regenerate from data/encoding/
$GHIDRA_INSTALL_DIR/support/sleigh -l -e data/languages/intelgpu_xe_hpg.slaspec
```

`-l` is not optional: without it the compiler accepts constructor patterns that
overlap and picks a winner arbitrarily. Every variant must reach `exit=0` with
no "cannot be distinguished" and no errors.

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

### Opcode map (65 opcodes)

[docs/opcodes.csv](docs/opcodes.csv) is the complete reference, derived by
enumerating the 7-bit opcode field against `iga64` on each platform. It is not
the map this module shipped before: `0x61` is `mov` (it was decoded as `or`),
`0x65` is `and` (`shl`), `0x60` is `nop` (`and`), `0x70` is `cmp`, `0x01` is
`sync`. `scripts/decode_coverage.py` counts opcodes against this table and
reports 100% on the corpus — as it also did against the wrong table, which is
why that number is not an accuracy figure. Key categories:

| Range | Category | Examples |
|---|---|---|
| 0x00 | Control | `illegal` (also what the compiler pads sections with) |
| 0x01 | Sync | `sync` (`.nop`, `.bar`, `.allrd`, `.allwr` — sub-function in the conditional-modifier field) |
| 0x20–0x2F | Flow | `jmpi`, `brd`, `if`, `brc`, `else`, `endif`, `while`, `break`, `cont`, `halt`, `calla`, `call`, `ret`, `goto`, `join` |
| 0x31–0x32 | Memory | `send`, `sendc` |
| 0x38 | Math | `math.inv/log/exp/sqt/rsqt/sin/cos/idiv/iqot/irem/invm/rsqtm` |
| 0x40–0x4F | Arithmetic | `add`, `mul`, `avg`, `frc`, `rnd*`, `mac`, `mach`, `lzd`, `fbh`, `fbl`, `cbit`, `addc`, `subb` |
| 0x52–0x5D | Three-source | `add3`, `macl`, `srnd`, `dp4a`, `dpas`, `dpasw`, `mad`, `madm` |
| 0x60–0x6F | Move / logic / shift | `nop`, `mov`, `sel`, `movi`, `not`, `and`, `or`, `xor`, `shr`, `shl`, `bfn`, `asr`, `ror`, `rol` |
| 0x70–0x7A | Compare / bitfield | `cmp`, `cmpn`, `csel`, `bfrev`, `bfe`, `bfi1`, `bfi2` |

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
| `scripts/gen_sleigh.py` | Generate the per-variant Sleigh files from the derived encoding tables |
| `scripts/accuracy/` | Diff this module's disassembly against `iga64`, operand by operand |
| `scripts/decode_coverage.py` | Count recognised opcodes (**not** an accuracy measure — see `docs/ACCURACY.md`) |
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
| ISA | Intel Gen9–Xe2 | NVIDIA SASS (Pascal–Blackwell) | AMD GCN/RDNA/CDNA |
| Measured against vendor disassembler | **100% exact vs `iga64`** (26,085 / 26,085) | 99.65% vs `nvdisasm` (26,255 / 26,348) | **100% exact vs `llvm-objdump`** (898,084 / 898,084) |
| Measured over pseudo-random words | **81.87% vs `iga64`** (560,000 words) | not measured | not measured |
| Architecture variants | **5 `LanguageID`s**, four of them decoded (Gen9 is lengths only) | 6 (sm_60 – sm_100/120) | 7 (gfx700 – gfx1100) |
| ELF machine type | EM_INTELGT (205) | EM_CUDA (190) | EM_AMDGPU (224) |
| Custom loader | Yes (IntelGpuLoader) | No (scripts only) | Yes (AmdgpuLoader) |
| Test binaries | 100+ (real ocloc) | 171 (cubins) | 126 (code objects) |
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
