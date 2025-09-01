# Development Guide

## Project Overview

Ghidra processor module for Intel GPU (Gen9–Xe2) instruction disassembly and decompilation. Loads Intel GPU ZE Binary ELF files (`.bin`, Level Zero binaries) and provides SLEIGH-based instruction decoding with P-code semantics.

## Build & Test

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.4_PUBLIC
export JAVA_HOME=/opt/homebrew/Cellar/openjdk@21/21.0.10/libexec/openjdk.jdk/Contents/Home
export PATH="/opt/homebrew/bin:$JAVA_HOME/bin:$PATH"

# Build extension ZIP
gradle buildExtension

# Compile Sleigh only
$GHIDRA_INSTALL_DIR/support/sleigh -a data/languages

# Compile Java only
javac -proc:none -d build/classes \
    -cp "$(find $GHIDRA_INSTALL_DIR -name '*.jar' | tr '\n' ':')" \
    src/main/java/intelgpu/IntelGpuLoader.java \
    src/main/java/intelgpu/IntelGpuAnalyzer.java

# Run Python tests
python3 -m pytest tests/ -v

# Headless test (after installing extension)
$GHIDRA_INSTALL_DIR/support/analyzeHeadless /tmp/test_project Test \
    -import test/kernels/saxpy_dg2.bin \
    -processor "IntelGPU:LE:64:XeHPG" -cspec zebin \
    -scriptPath scripts -postScript DecompToFile.java

# Compile new test kernels (requires Docker with oneAPI)
docker run --rm -v $(pwd)/test/sycl:/workspace \
    intel/oneapi-basekit:latest \
    bash -c 'cd /workspace && icpx -fsycl -fsycl-targets=spir64_gen \
    -Xs "-device dg2" *.cpp'
```

## Key Architecture Decisions

- **IntelGpuLoader** (section-based) takes priority over Ghidra's ELF loader for EM_INTELGT (205) files. This avoids segment overlap issues in Ghidra's standard ELF processing.
- **128-bit instruction encoding**: Intel GPU instructions are either 128-bit (16 bytes) or 64-bit compacted (8 bytes). Bit 29 of DWORD 0 distinguishes the two formats. SLEIGH tokens are split across four 32-bit DWORDs for uncompacted and two DWORDs for compacted.
- **Flag-based predication**: Intel GPU uses per-instruction flag register guards (f0.0, f0.1, f1.0, f1.1) rather than EXEC mask. This is modeled with empty P-code bodies to avoid decompiler elimination.
- **Send message descriptors**: All memory operations use SEND/SENDS instructions with 32-bit message descriptors encoding SFID (shared function ID), message type, address mode, and data size. The analyzer decodes these descriptors into human-readable comments.
- **ZE Binary metadata**: Kernel metadata is in `.ze_info` sections (YAML-like text) rather than binary `.note` sections. Parsed by the analyzer for kernel argument info, GRF count, SIMD size, SLM size.
- **Region-based addressing**: Intel GPU source operands use region descriptors (vstride, width, hstride) for cross-lane access. This is unique to Intel and not found in AMD or NVIDIA ISAs.
- **Architecture variant detection**: ELF e_flags encode GFXCORE_FAMILY (Gen9=0x0C, Gen12=0x0E, Xe-HPG=0x11, Xe-HPC=0x12, Xe2=0x14/0x15) for automatic language variant selection.

## File Layout

- `data/languages/*.sinc` — Sleigh instruction definitions
- `data/languages/intelgpu_base.sinc` — Tokens, registers, address spaces, operand tables
- `data/languages/intelgpu_alu.sinc` — ALU instructions (mov, add, mul, mad, logic, shift, math)
- `data/languages/intelgpu_flow.sinc` — Control flow (if/else/endif, while, call/ret, goto/join)
- `data/languages/intelgpu_memory.sinc` — Send messages and sync instructions
- `data/languages/intelgpu_xe_hpg.slaspec` — Top-level spec for Xe-HPG (Arc)
- `data/languages/intelgpu_gen9.slaspec` — Top-level spec for Gen9
- `data/languages/intelgpu_gen12.slaspec` — Top-level spec for Gen12 / Xe-LP
- `data/languages/intelgpu_xe_hpc.slaspec` — Top-level spec for Xe-HPC
- `data/languages/intelgpu_xe2.slaspec` — Top-level spec for Xe2
- `src/main/java/intelgpu/IntelGpuLoader.java` — Custom ELF loader for ZE Binary
- `src/main/java/intelgpu/IntelGpuAnalyzer.java` — Post-load analysis (metadata, annotations)
- `scripts/*.java` — Ghidra post-analysis scripts

## Adding a New ISA Generation

1. Create `data/languages/intelgpu_<gen>.slaspec` with `@include` directives
2. Add a `<language>` entry in `data/languages/intelgpu.ldefs`
3. Add the GFXCORE_FAMILY mapping in `IntelGpuLoader.getArchVariant()`
4. If the new generation has encoding differences, create a generation-specific `.sinc` file
5. Compile Sleigh: `$GHIDRA_INSTALL_DIR/support/sleigh -a data/languages`
6. Test with real binaries from the target GPU

## Intel GPU ISA Encoding Reference

### DWORD 0 (Opcode and Control) — bits [31:0]

| Bits | Field | Description |
|---|---|---|
| [6:0] | opcode | 7-bit opcode |
| [7] | dbg_ctrl | Debug control |
| [11:8] | exec_size | SIMD1/2/4/8/16/32 |
| [12] | pred_inv | Predicate inversion |
| [15:13] | pred_ctrl | Predicate flag (none/f0.0/f0.1/f1.0/f1.1) |
| [19:16] | cond_mod | Conditional modifier (z/nz/g/ge/l/le) |
| [20] | access_mode | Align1 vs Align16 |
| [23:21] | dep_ctrl | Dependency control |
| [24] | saturate | Saturation |
| [28:25] | flag_subreg | Flag sub-register for cond_mod |
| [29] | cmpt_ctrl | Compaction (0=128-bit, 1=64-bit) |
| [31:30] | reserved | Reserved |

### Key Opcodes

| Opcode | Mnemonic | Category |
|---|---|---|
| 0x00 | NOP | Control |
| 0x01 | MOV | ALU |
| 0x20–0x2F | JMPI–WAIT | Control flow |
| 0x30 | SYNC | Synchronization |
| 0x31–0x34 | SEND/SENDS | Memory |
| 0x38 | MATH | Extended math |
| 0x40–0x50 | ADD–CBIT | Integer ALU |
| 0x56 | ADD3 | Three-way add |
| 0x57 | DPAS | Matrix (XMX) |
| 0x58–0x5B | MAD–CMPN | Ternary ALU |
| 0x60–0x6C | AND–SEL | Logic/shift |
