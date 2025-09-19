# Intel GPU Instruction Encoding Reference

## Overview

Intel GPU EU (Execution Unit) instructions are **128 bits (16 bytes)** by default, with a compacted form at **64 bits (8 bytes)**. Bit 29 of DWORD 0 (`CmptCtrl`) distinguishes the two formats.

All instructions are **little-endian**.

## 128-bit Uncompacted Format

```
Byte:  0       4       8       12      15
       ├───────┼───────┼───────┼───────┤
       │DWORD 0│DWORD 1│DWORD 2│DWORD 3│
       │Opcode │  Dst  │ Src0  │ Src1  │
       │+Ctrl  │+Src0  │+Src1  │ /Imm  │
       └───────┴───────┴───────┴───────┘
```

### DWORD 0 — Opcode and Control (bits [31:0])

```
 31 30 29 28 27 26 25 24 23 22 21 20 19 18 17 16 15 14 13 12 11 10  9  8  7  6  5  4  3  2  1  0
├──┬──┬──┬──────────────┬──┬──────────┬──┬──────────────┬──────────┬──┬────────────┬──┬───────────────┤
│Rs│  │Cp│  FlagSubReg  │Sa│ DepCtrl  │AM│   CondMod    │ PredCtrl │PI│  ExecSize  │Db│    Opcode     │
│vd│  │Ct│   [28:25]    │tu│ [23:21]  │  │   [19:16]    │ [15:13]  │nv│  [11:8]    │  │    [6:0]      │
└──┴──┴──┴──────────────┴──┴──────────┴──┴──────────────┴──────────┴──┴────────────┴──┴───────────────┘
```

| Bits | Field | Values |
|------|-------|--------|
| [6:0] | Opcode | 7-bit instruction opcode (see Opcode Map) |
| [7] | DbgCtrl | Debug control (0=off) |
| [11:8] | ExecSize | 0=SIMD1, 1=SIMD2, 2=SIMD4, 3=SIMD8, 4=SIMD16, 5=SIMD32 |
| [12] | PredInv | 0=normal, 1=inverted predicate |
| [15:13] | PredCtrl | 0=none, 1=f0.0, 2=f0.1, 3=f1.0, 4=f1.1, 5=anyv, 6=allv |
| [19:16] | CondMod | 0=none, 1=.z, 2=.nz, 3=.g, 4=.ge, 5=.l, 6=.le, 8=.ov, 9=.un |
| [20] | AccessMode | 0=Align1 (default), 1=Align16 (deprecated in Xe) |
| [23:21] | DepCtrl | Dependency/mask control |
| [24] | Saturate | 0=off, 1=clamp result to data type range |
| [28:25] | FlagSubReg | Flag sub-register for conditional modifier results |
| [29] | CmptCtrl | **0=uncompacted (128-bit), 1=compacted (64-bit)** |
| [31:30] | Reserved | Must be 0 |

### DWORD 1 — Destination (bits [63:32])

```
 63 62 61 60 59 58 57 56 55 54 53 52 51 50 49 48 47 46 45 44 43 42 41 40 39 38 37 36 35 34 33 32
├────────────────────────┬─────────┬───────────────────────┬────────┬──────────────┬──┬────────────────┤
│      Src0RegNum        │ Rsvd    │       DstType          │DstHStr │  DstSubReg   │RF│   DstRegNum    │
│       [63:56]          │[55:53]  │       [52:48]          │[46:45] │   [44:41]    │  │    [39:32]     │
└────────────────────────┴─────────┴───────────────────────┴────────┴──────────────┴──┴────────────────┘
```

| Bits | Field | Description |
|------|-------|-------------|
| [39:32] | DstRegNum | 0-127=GRF (r0-r127), 128=null, 129=a0, 130-131=acc, 132-135=flags |
| [40] | DstRegFile | 0=GRF, 1=ARF |
| [44:41] | DstSubRegNum | Sub-register number within the GRF |
| [46:45] | DstHorizStride | Horizontal stride: 0=0, 1=1, 2=2, 3=4 |
| [52:48] | DstType | Data type (see type encoding below) |
| [63:56] | Src0RegNum | Source 0 register number |

### DWORD 2 — Source 0 and Source 1 (bits [95:64])

| Bits | Field | Description |
|------|-------|-------------|
| [64] | Src0RegFile | 0=GRF, 1=ARF |
| [68:65] | Src0SubRegNum | Sub-register number |
| [70:69] | Src0SrcMod | 0=none, 1=abs, 2=negate, 3=negate+abs |
| [74:71] | Src0VertStride | Vertical stride (region descriptor) |
| [77:75] | Src0Width | Width (region descriptor) |
| [79:78] | Src0HorizStride | Horizontal stride (region descriptor) |
| [84:80] | Src0Type | Source 0 data type |
| [92:85] | Src1RegNum | Source 1 register number |
| [93] | Src1RegFile | 0=GRF, 1=ARF |
| [95:94] | Src1SubRegNum[1:0] | Source 1 sub-register (low bits) |

### DWORD 3 — Source 1 continued / Immediate (bits [127:96])

For register source 1:

| Bits | Field | Description |
|------|-------|-------------|
| [97:96] | Src1SubRegNum[3:2] | Source 1 sub-register (high bits) |
| [99:98] | Src1SrcMod | Source modifier |
| [103:100] | Src1VertStride | Vertical stride |
| [106:104] | Src1Width | Width |
| [108:107] | Src1HorizStride | Horizontal stride |
| [113:109] | Src1Type | Source 1 data type |

For immediate source 1 (when src1 is a literal):

| Bits | Field | Description |
|------|-------|-------------|
| [127:96] | Imm32 | 32-bit immediate value |

## 64-bit Compacted Format

When `CmptCtrl=1` (bit 29), the instruction is only 8 bytes:

```
Byte:  0       4       7
       ├───────┼───────┤
       │DWORD 0│DWORD 1│
       │Opcode │Dst+Src│
       │+Ctrl  │Regs   │
       └───────┴───────┘
```

### Compact DWORD 0 (same layout as uncompacted DWORD 0)

CmptCtrl (bit 29) = 1.

### Compact DWORD 1

| Bits | Field | Description |
|------|-------|-------------|
| [39:32] | DstReg | Destination register |
| [47:40] | Src0Reg | Source 0 register |
| [55:48] | Src1Reg | Source 1 register |
| [63:56] | CompactCtrl | Compaction control (indexes into compaction tables) |

Compacted instructions use lookup tables (defined in the Intel PRM) to expand the reduced fields back to full format. The `CompactCtrl` field selects the table entries.

## Data Type Encoding

The `DstType`, `Src0Type`, and `Src1Type` fields use this 5-bit encoding:

| Code | Type | Size | Display | Description |
|------|------|------|---------|-------------|
| 0 | UB | 1 byte | `:ub` | Unsigned byte |
| 1 | B | 1 byte | `:b` | Signed byte |
| 2 | UW | 2 bytes | `:uw` | Unsigned word |
| 3 | W | 2 bytes | `:w` | Signed word |
| 4 | UD | 4 bytes | `:ud` | Unsigned double-word |
| 5 | D | 4 bytes | `:d` | Signed double-word |
| 6 | UQ | 8 bytes | `:uq` | Unsigned quad-word |
| 7 | Q | 8 bytes | `:q` | Signed quad-word |
| 8 | HF | 2 bytes | `:hf` | IEEE 754 half-precision float |
| 9 | F | 4 bytes | `:f` | IEEE 754 single-precision float |
| 10 | DF | 8 bytes | `:df` | IEEE 754 double-precision float |
| 11 | NF | — | `:nf` | No type / native format |
| 12 | BF | 2 bytes | `:bf` | Brain floating point (bfloat16) |
| 13 | V | 4 bytes | `:v` | Packed signed half-byte vector |
| 14 | UV | 4 bytes | `:uv` | Packed unsigned half-byte vector |
| 15 | VF | 4 bytes | `:vf` | Packed restricted float vector |

## Region Descriptors

Intel GPU source operands use region-based addressing with three parameters:

```
src0_reg<VStride;Width,HStride>
```

- **VStride** (vertical stride): step between rows in the register
- **Width**: number of elements per row
- **HStride** (horizontal stride): step between elements within a row

Common patterns:

| Region | Meaning | Use Case |
|--------|---------|----------|
| `<1;1,0>` | Scalar broadcast | Same value to all channels |
| `<8;8,1>` | SIMD8 contiguous | Normal per-channel access |
| `<16;16,1>` | SIMD16 contiguous | Wide per-channel access |
| `<0;1,0>` | Scalar | Single element |
| `<4;4,1>` | SIMD4 | Quarter-size access |
| `<2;1,0>` | Stride-2 broadcast | Every-other-element |

## Send Message Descriptor

The 32-bit message descriptor encodes the memory operation for SEND/SENDS:

```
 31 30 29 28 27 26 25 24 23 22 21 20 19 18 17 16 15 14 13 12 11 10  9  8  7  6  5  4  3  2  1  0
├──────────┬──────────────┬─────────────────────────────────────────────────────────┬────────┬────────┤
│  MsgLen  │   RespLen    │              Message-Type-Specific Fields               │AddrType│  SFID  │
│ [31:29]  │   [28:25]    │                                                         │ [5:4]  │ [3:0]  │
└──────────┴──────────────┴─────────────────────────────────────────────────────────┴────────┴────────┘
```

### SFID (Shared Function ID)

| SFID | Name | Description |
|------|------|-------------|
| 0x0 | UGM | Untyped Global Memory (stateless load/store/atomic) |
| 0x1 | UGML | Untyped Global Memory Long (64-bit address) |
| 0x2 | TGM | Typed Global Memory (typed surfaces) |
| 0x3 | SLM | Shared Local Memory (per-workgroup) |
| 0x4 | URB | Unified Return Buffer (fixed-function pipeline) |
| 0x5 | BTD | Bindless Thread Dispatch |
| 0x7 | Sampler | Texture sampling |
| 0xC | RT | Render Target write |

### Address Type

| Code | Type | Description |
|------|------|-------------|
| 0 | Stateless A64 | 64-bit virtual address (global memory) |
| 1 | BTI | Binding Table Index (surface-based) |
| 2 | A32 | 32-bit address |
| 3 | SLM | Shared Local Memory address |

### UGM/SLM Message Types

| Code | Type | Description |
|------|------|-------------|
| 0 | Load | Untyped data read |
| 1 | Load Block | Block data read |
| 2 | Store | Untyped data write |
| 3 | Store Block | Block data write |
| 4 | Atomic | Atomic read-modify-write |
| 5 | Atomic Float | Floating-point atomic |
| 6 | Fence | Memory fence |

## MATH Sub-Functions

The MATH instruction (opcode 0x38) uses the `CondMod` field to select the math function:

| CondMod | Function | Operation |
|---------|----------|-----------|
| 0x1 | INV | Reciprocal: 1/x |
| 0x2 | LOG | Base-2 logarithm: log2(x) |
| 0x3 | EXP | Base-2 exponential: 2^x |
| 0x4 | SQRT | Square root |
| 0x5 | RSQ | Reciprocal square root: 1/sqrt(x) |
| 0x6 | SIN | Sine |
| 0x7 | COS | Cosine |
| 0x8 | FDIV | Float divide (two-source) |
| 0x9 | IDIV | Integer divide (two-source) |
| 0xA | IREM | Integer remainder (two-source) |
| 0xB | INVM | IEEE 754 inverse macro |
| 0xC | RSQRTM | IEEE 754 rsqrt macro |
| 0xD | SINCOS | Combined sin+cos (sin→dst, cos→acc) |
| 0xE | POW | Power: x^y (two-source) |

## Architecture Differences

| Feature | Gen9 | Gen12/Xe-LP | Xe-HPG | Xe-HPC | Xe2 |
|---------|------|-------------|--------|--------|-----|
| GRFs per thread | 128 | 128 | 128 | 128 (or 256) | 128 |
| GRF width | 32B | 32B | 32B | 64B | 32B |
| DPAS | No | No | Yes | Yes (wider) | Yes |
| DP4A | No | Yes | Yes | Yes | Yes |
| ADD3 | No | No | Yes | Yes | Yes |
| BFloat16 | No | No | Yes | Yes | Yes |
| Compact encoding | Yes | Yes | Yes | Limited | Yes |
| Region descriptors | Full | Full | Full | Restricted | Full |

## References

- [IGC ZE Binary Writer](https://github.com/intel/intel-graphics-compiler/tree/master/IGC/ZEBinWriter/zebin/spec) — Authoritative ZE Binary format spec
- [IGC IGA Library](https://github.com/intel/intel-graphics-compiler/tree/master/visa/iga) — Intel GPU Assembler/Disassembler source
- [IGC Opcodes.hpp](https://github.com/intel/intel-graphics-compiler/blob/master/visa/iga/IGALibrary/IR/Opcodes.hpp) — Opcode enum definitions
- Intel Programmer's Reference Manual Volume 4 — Full EU ISA specification
