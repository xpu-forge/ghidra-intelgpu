# ghidra-intelgpu

A Ghidra processor module for disassembling and decompiling Intel GPU machine code from ELF compute kernels produced by the Intel oneAPI / Level Zero / OpenCL toolchain.

Supports **5 GPU architecture families** spanning Gen9 through Xe2:

| Generation | Variant | GPUs | Architecture |
|------------|---------|------|--------------|
| Gen9 | Skylake GT2 | HD 530, Iris 540/550 | Gen9 |
| Gen12 / Xe-LP | Tiger Lake, DG1 | Iris Xe, DG1 | Gen12 |
| Xe-HPG | Alchemist (DG2) | Arc A770/A750/A580 | Xe-HPG |
| Xe-HPC | Ponte Vecchio | Data Center GPU Max | Xe-HPC |
| Xe2 | Battlemage / Lunar Lake | Arc B580/B570 | Xe2-LPG / Xe2-HPG |

## Features

- **ZE Binary ELF loading** — drag and drop Intel GPU ELF files (EM_INTELGT / e_machine 205) into Ghidra; no preprocessing needed
- **128-bit instruction decoding** — handles both 128-bit uncompacted and 64-bit compacted instruction encodings
- **Full register file** — 128 GRFs (r0–r127, 32 bytes each), flag registers (f0.0, f0.1, f1.0, f1.1), accumulators, and architectural registers
- **Per-instruction predication** — flag register guards (f0/f1) modeled for clean decompiler output
- **Decompiler output** — produces readable C-like pseudocode with GPU register names and memory annotations
- **Send message decoding** — SEND/SENDS instructions decoded to show memory operation type (UGM, SLM, URB, Sampler)
- **GPU analysis scripts** — post-analysis scripts for divergence, memory patterns, matrix operations (DPAS/XMX), and more
- **Auto-architecture detection** — GFXCORE_FAMILY from ELF flags selects the correct Sleigh language variant

## Installation

### From ZIP

1. Download the latest release ZIP from [Releases](https://github.com/cwright7101/ghidra-intelgpu/releases)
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

This produces `dist/ghidra_<version>_ghidra-intelgpu.zip`.

Then install in Ghidra via **File → Install Extensions**.

## Usage

### GUI

1. **File → Import File** and select an Intel GPU ELF binary (`.bin` or ZE Binary)
2. Ghidra auto-detects it as an Intel GPU binary via the EM_INTELGT ELF machine type
3. Click **Analyze** to disassemble
4. Open the **Decompiler** window to see C-like output

### Headless

```bash
analyzeHeadless /path/to/project ProjectName \
    -import kernel.bin \
    -processor "IntelGPU:LE:64:XeHPG" -cspec zebin
```

### Compiling test kernels

With Docker (Intel oneAPI):

```bash
docker run --rm -v $(pwd)/test/sycl:/workspace \
    intel/oneapi-basekit:latest \
    bash -c 'cd /workspace && icpx -fsycl -fsycl-targets=spir64_gen \
    -Xs "-device dg2" kernel.cpp -o kernel.bin'
```

Or with ocloc (offline compiler):

```bash
ocloc compile -file kernel.cl -device dg2 -out_dir .
```

### Validating against iga64

Use Intel's GPU assembler/disassembler as ground truth:

```bash
iga64 -d -p xe-hpg kernel.bin
```

## Supported Architectures

| Sleigh Spec | Generation | GPU Targets | Example GPUs |
|---|---|---|---|
| Gen9 | Gen9 | Skylake, Kaby Lake, Coffee Lake | HD 530, UHD 620/630, Iris 540/550 |
| Gen12 | Gen12 / Xe-LP | Tiger Lake, DG1, Alder Lake | Iris Xe, DG1 |
| XeHPG | Xe-HPG | DG2 / Alchemist, Meteor Lake | Arc A770/A750/A580, Arc iGPU |
| XeHPC | Xe-HPC | Ponte Vecchio | Data Center GPU Max 1100/1550 |
| Xe2 | Xe2-LPG / Xe2-HPG | Lunar Lake, Battlemage | Arc B580/B570 |

## Intel GPU ISA Overview

### Instruction Encoding
- **128-bit (16 bytes)** uncompacted instructions — three-operand with region descriptors
- **64-bit (8 bytes)** compacted instructions — reduced field encoding via compaction tables
- **Compaction bit** at bit 29 of DWORD 0 distinguishes the two formats

### Register File
- **128 GRFs** (r0–r127): 32 bytes each = 4KB per thread
- **Flag registers**: f0.0, f0.1, f1.0, f1.1 (predication)
- **Accumulators**: acc0, acc1 (MAC/MACH results)
- **Architectural**: a0 (address), cr0 (control), sr0 (state), ip (instruction pointer)

### Memory Model
- **Stateless (A64)**: 64-bit virtual address, global memory
- **SLM (Shared Local Memory)**: per-workgroup scratchpad (like CUDA shared memory)
- **BTI (Binding Table Index)**: surface-based memory access
- **Scratch**: per-thread spill area
- **URB (Unified Return Buffer)**: fixed-function pipeline interface

### Key Instructions
| Category | Instructions |
|---|---|
| ALU | mov, add, mul, mad, sel, cmp, and, or, xor, shl, shr, asr |
| Math | math.inv, math.log, math.exp, math.sqrt, math.rsq, math.sin, math.cos |
| Control | if/else/endif, while/break/cont, call/ret, goto/join, halt |
| Memory | send, sends, sendc (load/store/atomic/fence via message descriptors) |
| Sync | sync.bar (barrier), sync.allrd, sync.allwr, sync.fence |
| Matrix | dpas (Dot Product Accumulate Systolic — Xe Matrix eXtension) |

## Analysis Scripts

Run via **Script Manager** in the Ghidra GUI or with `-postScript` in headless mode:

| Script | Description |
|---|---|
| AnalyzeGPU.java | Master runner — invokes all analysis scripts |
| AnnotateDivergence.java | Marks structured control flow (if/while) and flag predication |
| AnnotateShuffles.java | Identifies cross-lane operations via region descriptors |
| AnalyzeMemoryPatterns.java | Classifies send messages by memory space (UGM/SLM/URB) |
| AnnotateTensorOps.java | Finds and groups DPAS (XMX matrix) operations |
| InferParamTypes.java | Infers kernel parameter types from ze_info metadata |
| DumpUnknown.java | Lists all undecoded instructions for coverage analysis |
| DisassembleAll.java | Force-disassembles at 8-byte boundaries |

## References

- [Intel GPU ISA Reference (Xe)](https://www.intel.com/content/www/us/en/docs/oneapi/optimization-guide-gpu/)
- [Programmer's Reference Manual Volume 4: GPU](https://01.org/linuxgraphics)
- [IGC (Intel Graphics Compiler) source](https://github.com/intel/intel-graphics-compiler)
- [ZE Binary format spec](https://github.com/intel/intel-graphics-compiler/blob/master/documentation/visa/ZEBinary.md)
- [Level Zero specification](https://spec.oneapi.io/level-zero/latest/)

## License

MIT — see [LICENSE](LICENSE).
