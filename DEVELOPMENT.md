# Development Guide

## Project Overview

Ghidra processor module for Intel GPU (Gen9–Xe2) instruction disassembly and decompilation. Loads Intel GPU ZE Binary ELF files (`.bin`, Level Zero binaries) and provides SLEIGH-based instruction decoding with P-code semantics.

**Project stats:** 5 architecture variants (four decoded), 104 real test binaries,
12 analysis scripts, 4 Java core classes. Measured accuracy against `iga64`:
100% of the corpus rendered exactly — 26,085 of 26,085 instructions, nothing
undecoded and nothing disagreeing — see [`docs/ACCURACY.md`](docs/ACCURACY.md).

**The instruction files are generated.** Do not hand-edit
`data/languages/intelgpu_*_isa.sinc`; edit `scripts/gen_sleigh.py` or the
derived tables in `data/encoding/` and regenerate. The entries in those tables
were read back from `iga64` ([`docs/ENCODING.md`](docs/ENCODING.md)); the
encoding this module carried before was written from memory and was wrong in a
way no self-check could detect.

## Quick Start

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.4_PUBLIC
export JAVA_HOME=/path/to/jdk21

# Build extension ZIP
gradle buildExtension

# Regenerate the instruction files from the derived encoding tables
python3 scripts/gen_sleigh.py

# Compile a variant.  -l is not optional: without it the compiler accepts
# overlapping constructor patterns and picks a winner arbitrarily.
$GHIDRA_INSTALL_DIR/support/sleigh -l -e data/languages/intelgpu_xe_hpg.slaspec

# Run Python tests
python3 -m pytest tests/ -v

# Measure accuracy against iga64 -- see scripts/accuracy/README.md


# Count recognised opcodes (not an accuracy measure -- see docs/ACCURACY.md)
python3 scripts/decode_coverage.py test/kernels/
```

## Build Commands

```bash
# Full extension build (produces installable ZIP)
gradle buildExtension

# Compile Sleigh only (faster iteration)
$GHIDRA_INSTALL_DIR/support/sleigh -a data/languages

# Compile Java only
javac -proc:none -d build/classes \
    -cp "$(find $GHIDRA_INSTALL_DIR -name '*.jar' | tr '\n' ':')" \
    src/main/java/intelgpu/*.java \
    src/main/java/ghidra/app/util/bin/format/elf/*/*.java

# Run all tests
python3 -m pytest tests/ -v

# Headless analysis test
$GHIDRA_INSTALL_DIR/support/analyzeHeadless /tmp/test_project Test \
    -import test/kernels/saxpy_dg2_saxpy.bin \
    -processor "IntelGPU:LE:64:XeHPG" -cspec zebin \
    -scriptPath scripts -postScript DecompToFile.java

# Compile new test kernels (Docker)
docker run --rm --platform linux/amd64 \
    -v $(pwd)/test:/workspace \
    intel/oneapi-basekit:latest \
    bash -c 'apt-get update -qq && apt-get install -y -qq intel-ocloc && \
    bash /workspace/sycl/compile_all.sh /workspace/kernels'

# CI test suite
bash scripts/ci_test.sh
```

## Key Architecture Decisions

### 1. Custom ELF Loader (IntelGpuLoader.java)

The `IntelGpuLoader` takes priority (tier 40) over Ghidra's built-in ELF loader (tier 50) for `EM_INTELGT` (205) files. This avoids segment overlap issues in Ghidra's standard ELF processing and provides:

- **Architecture auto-detection** from `GFXCORE_FAMILY` in ELF `e_flags`
- **Section-based loading** — maps `.text.*` (executable), `.ze_info` (metadata), `.rodata`/`.data` sections
- **Symbol table parsing** — creates functions from `STT_FUNC` symbols
- **Kernel naming** — extracts names from `.text.kernelName` section names

### 2. Dual-Width Instruction Encoding

Intel GPU instructions are either 128-bit (16 bytes) or 64-bit compacted (8 bytes). Bit 29 of DWORD 0 (`cmpt_ctrl`) distinguishes the two.

**Sleigh modeling:** We use four separate 32-bit tokens (`dword0`, `dword1`, `dword2`, `dword3`) for uncompacted instructions and two tokens (`compact_dw0`, `compact_dw1`) for compacted. Every constructor MUST consume all tokens for its format using `;` separators.

**Why not a single 128-bit token?** Sleigh tokens are limited to 64 bits maximum.

### 3. Flag-Based Predication

Intel GPU uses per-instruction flag register guards (`f0.0`, `f0.1`, `f1.0`, `f1.1`) rather than AMD's EXEC mask or NVIDIA's per-instruction predicates (`@P0`).

**Critical rule:** Flag registers are only READ in P-code branch conditions, never WRITTEN. If the decompiler sees a flag being set to a known value, it constant-folds and eliminates the "unreachable" branch. CMP instructions write to GRF destinations, not directly to flags.

### 4. Send Message Architecture

All memory operations use SEND/SENDS instructions with 32-bit message descriptors. The descriptor encodes:
- **SFID** [3:0]: Shared Function ID (UGM=0, SLM=3, URB=4, Sampler=7)
- **Address type** [5:4]: Stateless A64, BTI, A32, SLM
- **Message type** [16:12]: Load, Store, Atomic, Fence
- **Response length** [28:25]: GRFs returned
- **Message length** [31:29]: GRFs sent

The analyzer (`IntelGpuAnalyzer.decodeMsgDescriptor()`) decodes these at analysis time and adds comments.

### 5. Types are on the operands, not the mnemonic

Each operand carries its own 4-bit type field, and `iga64` prints it as a suffix
on the operand rather than on the mnemonic: `add (16|M0) r6.0<1>:d
r2.0<1;1,0>:d r10.0<0;1,0>:d`. This module prints it the same way, so a
disassembly can be diffed against `iga64` directly.

The type also sets the units of the sub-register index — `r6.2:d` is byte
offset 8, `r6.2:uw` is byte offset 4 — which is why the token layout puts each
operand's type and sub-register in the same token (see `scripts/gen_sleigh.py`).

### 6. ZE Binary Metadata

Kernel metadata is in `.ze_info` sections as YAML-like text (not binary `.note` like AMD). The analyzer parses this for:
- **Kernel name**, SIMD size, GRF count
- **SLM size** (shared local memory per workgroup)
- **Barrier count**
- **Payload arguments** (arg_type, offset, size, arg_index, addrmode)

## File Layout

```
ghidra-intelgpu/
├── data/languages/
│   ├── intelgpu_base.sinc      # Spaces, register file, p-code operations (hand-written)
│   ├── intelgpu_gen9_isa.sinc  # GENERATED — lengths only; Gen9 is not decoded
│   ├── intelgpu_gen12_isa.sinc # GENERATED by scripts/gen_sleigh.py
│   ├── intelgpu_xe_hpg_isa.sinc  # GENERATED
│   ├── intelgpu_xe_hpc_isa.sinc  # GENERATED
│   ├── intelgpu_xe2_isa.sinc     # GENERATED
│   ├── intelgpu_xe_hpg.slaspec # Xe-HPG variant (base + its generated ISA file)
│   ├── intelgpu_gen9.slaspec   # Gen9 variant
│   ├── intelgpu_gen12.slaspec  # Gen12 / Xe-LP variant
│   ├── intelgpu_xe_hpc.slaspec # Xe-HPC variant
│   ├── intelgpu_xe2.slaspec    # Xe2 variant
│   ├── intelgpu.ldefs          # Language definitions (5 variants)
│   ├── intelgpu.cspec          # Compiler spec (kernel calling convention)
│   └── intelgpu.pspec          # Processor spec (pc, flags, context)
├── src/main/java/
│   ├── intelgpu/
│   │   ├── IntelGpuLoader.java     # ZE Binary ELF loader (385 lines)
│   │   └── IntelGpuAnalyzer.java   # GPU analysis (564 lines)
│   └── ghidra/app/util/bin/format/elf/
│       ├── extend/IntelGpu_ElfExtension.java     # ELF extension (37 lines)
│       └── relocation/IntelGpu_ElfRelocationHandler.java  # Relocation (32 lines)
├── scripts/
│   ├── *.java                  # 12 Ghidra analysis scripts (1445 lines)
│   ├── *.py                    # Python analysis tools
│   └── *.sh                    # Shell scripts (CI, Sleigh validation)
├── test/
│   ├── kernels/                # Pre-compiled GPU binaries (100+ files)
│   └── sycl/                   # SYCL/OpenCL kernel sources (18 files)
├── tests/
│   ├── conftest.py             # Pytest fixtures
│   └── test_*.py               # Python unit tests
└── docs/
    ├── opcodes.csv             # Opcode reference, derived from iga64 (65 opcodes)
    ├── ACCURACY.md             # Measured agreement with iga64, and what is not decoded
    ├── ENCODING.md             # How the encoding was derived, and the field layout
    ├── RISK_ASSESSMENT.md      # Security risk analysis
    ├── STIG_CHECKLIST.md       # Compliance checklist
    └── SUPPLY_CHAIN.md         # Supply chain documentation
```

## Adding a New Instruction

Instructions are generated from measured encoding tables. Adding one means
establishing the encoding first.

1. **Establish the opcode against `iga64`.**
   Take a real instruction word out of the corpus, set bits [6:0] to the
   candidate opcode, and see what `iga64` calls it. `docs/ENCODING.md` has the
   container and the procedure. The opcode map this module shipped before was
   written from memory and had `mov` at 0x01 (it is 0x61), `and` at 0x06 (0x65)
   and `nop` at 0x00 (0x60).

2. **Establish the operand shape the same way.** Flip each bit of a real
   instance and record which part of `iga64`'s rendering moves; then hold
   everything else fixed and enumerate the field to get its value table. Put the
   result in `data/encoding/`.

3. **Add it to `scripts/gen_sleigh.py`** — usually one entry in `OPCODES` with
   its shape (`b1` one-source, `b2` two-source, `nullary`), or a new emitter if
   the operand shape is new.

4. **Regenerate and compile.**

   ```bash
   python3 scripts/gen_sleigh.py
   $GHIDRA_INSTALL_DIR/support/sleigh -l -e data/languages/intelgpu_xe_hpg.slaspec
   ```

   `-l` is not optional: without it the compiler accepts constructor patterns
   that overlap and picks a winner arbitrarily.

5. **Watch for the halting rule.** SLEIGH does not backtrack. If a constructor's
   pattern matches but one of its operand sub-tables does not, disassembly stops
   at that address and the rest of the section is lost — with UNKNOWN still
   reading zero. Either make the sub-table total over the field values it can
   see, or exclude the uncovered condition in the *parent* pattern so the
   catch-all takes it.

6. **Update `docs/opcodes.csv`.** `tests/test_variant_gating.py` cross-checks it
   against the generator and fails if they drift.

7. **Measure.** Run `scripts/accuracy/` and confirm the exact-match rate moved
   and that no instruction that previously matched now disagrees. A new
   constructor that renders *something* for an instruction that used to be
   marked undecoded is a regression unless it renders the right thing.

## Adding a New ISA Generation

1. Derive its encoding tables against `iga64` at that platform, following
   `docs/ENCODING.md`. Do not assume it shares a layout with an existing
   variant: Xe-HPC and Xe2 differ from Gen12 and Xe-HPG in the positions of
   execution size, execution offset, predicate control and the flag register,
   and in how sub-register offsets are counted.
2. Add it to `VARIANTS` in `scripts/gen_sleigh.py` with its family, and add its
   tables to `data/encoding/`.
3. Add a `<language>` entry in `data/languages/intelgpu.ldefs`.
4. Add the `GFXCORE_FAMILY` code mapping in `IntelGpuLoader.getArchVariant()`.
5. Build a corpus for it and measure. A variant with no corpus cannot be
   claimed to work — that is why Gen9 currently decodes lengths only.
5. Compile kernels: `ocloc compile -file test.cl -device <target>`
6. Validate with `iga64 -d -p <platform> kernel.bin`

## Debugging Tips

### Sleigh compilation errors

```bash
# Compile with verbose output
$GHIDRA_INSTALL_DIR/support/sleigh data/languages/intelgpu_xe_hpg.slaspec data/languages/intelgpu_xe_hpg.sla
```

Common issues:
- **"duplicate constructor"** — two constructors match the same bit pattern; add more constraining fields
- **"token not consumed"** — uncompacted constructors must reference all 4 tokens with `;` separators
- **"ambiguous"** — add `dst_type=X` to typed constructors to disambiguate from untyped versions

### Unknown instructions in real binaries

```bash
# Check what opcodes appear in a binary
python3 scripts/opcode_frequency.py test/kernels/saxpy_dg2_saxpy.bin

# Dump sections for investigation
python3 scripts/dump_ze_sections.py test/kernels/saxpy_dg2_saxpy.bin --disasm

# Cross-reference with iga64
iga64 -d -p xe-hpg test/kernels/saxpy_dg2_saxpy.bin
```

### Decompiler issues

- **Eliminated branches:** Ensure flag registers (`f0_0` etc.) are never written in P-code
- **Missing code paths:** GPU divergent control flow hides paths; use `DisassembleAll.java` to force-decode
- **Constant folding gone wrong:** Check if inline constants are resolving as register reads

## Intel GPU ISA Encoding Reference

### DWORD 0 (Opcode and Control) — bits [31:0]

| Bits | Field | Sleigh Token | Description |
|---|---|---|---|
| [6:0] | opcode | `opcode` | 7-bit instruction opcode |
| [7] | dbg_ctrl | `dbg_ctrl` | Debug control / reserved |
| [11:8] | exec_size | `exec_size` | SIMD width: 0=1, 1=2, 2=4, 3=8, 4=16, 5=32 |
| [12] | pred_inv | `pred_inv` | Predicate inversion (0=normal, 1=inverted) |
| [15:13] | pred_ctrl | `pred_ctrl` | Predicate: 0=none, 1=f0.0, 2=f0.1, 3=f1.0, 4=f1.1 |
| [19:16] | cond_mod | `cond_mod` | Condition: 0=none, 1=.z, 2=.nz, 3=.g, 4=.ge, 5=.l, 6=.le, 8=.ov, 9=.un |
| [20] | access_mode | `access_mode` | 0=Align1, 1=Align16 (deprecated in Xe) |
| [23:21] | dep_ctrl | `dep_ctrl` | Dependency control / mask control |
| [24] | saturate | `saturate` | 0=off, 1=clamp to type range |
| [28:25] | flag_subreg | `flag_subreg` | Flag sub-register for cond_mod |
| [29] | cmpt_ctrl | `cmpt_ctrl` | 0=128-bit uncompacted, 1=64-bit compacted |
| [31:30] | reserved | `dw0_rsvd` | Reserved |

### DWORD 1 (Destination) — bits [63:32]

| Bits | Field | Sleigh Token | Description |
|---|---|---|---|
| [39:32] | dst_reg | `dst_reg` | Destination register (0-127=GRF, 128+=ARF) |
| [40] | dst_rf | `dst_rf` | Register file (0=GRF, 1=ARF) |
| [44:41] | dst_subreg | `dst_subreg` | Destination sub-register |
| [46:45] | dst_hstride | `dst_hstride` | Destination horizontal stride |
| [52:48] | dst_type | `dst_type` | Data type (see Data Types table) |
| [63:56] | src0_reg | `src0_reg` | Source 0 register number |

### Key Opcodes

| Range | Opcode | Mnemonic | Category |
|---|---|---|---|
| 0x00 | 0x00 | NOP | Scheduling hint |
| 0x01 | 0x01 | MOV | Register move |
| 0x20–0x2F | 0x20 | JMPI | Jump immediate |
| | 0x22 | IF | Structured if |
| | 0x25 | ENDIF | End structured if |
| | 0x26 | WHILE | While loop back-edge |
| | 0x29 | HALT | Terminate thread |
| | 0x2B | CALL | Call subroutine |
| | 0x2C | RET | Return |
| 0x30 | 0x30 | SYNC | Barrier / fence |
| 0x31–0x34 | 0x31 | SEND | Memory send |
| | 0x33 | SENDS | Split send (2 sources) |
| 0x38 | 0x38 | MATH | Extended math pipe |
| 0x40–0x50 | 0x40 | ADD | Add |
| | 0x41 | MUL | Multiply |
| | 0x48 | MAC | Multiply-accumulate |
| | 0x4A | ADDC | Add with carry |
| | 0x50 | CBIT | Popcount |
| 0x51–0x5C | 0x54 | DP4A | Dot product 4 |
| | 0x57 | DPAS | Matrix (XMX) |
| | 0x58 | MAD | Multiply-add |
| | 0x5A | CMP | Compare |
| 0x60–0x6C | 0x60 | AND | Bitwise AND |
| | 0x65 | SHL | Shift left |
| | 0x6C | SEL | Conditional select |

## Commit Guidelines

- Review commit messages before committing
- Never force push to main without explicit approval
- Run `python3 -m pytest tests/ -v` before committing
