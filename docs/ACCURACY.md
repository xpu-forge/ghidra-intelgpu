<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Measured accuracy

## What was measured

Every instruction in the compiler-produced part of the test corpus was
disassembled twice — once by this module, once by `iga64`, Intel's own
disassembler — and the two renderings were compared operand by operand.

* **Corpus**: 142 `.text` sections from 104 `ocloc`-produced ZE-binary kernels,
  **26,085 instructions**, across Gen12/Xe-LP (`tgllp`), Xe-HPG (`dg2`),
  Xe-LPG (`mtl`), Xe-HPC (`pvc`) and Xe2 (`bmg`). 16,402 use the 128-bit
  encoding and 9,683 the 64-bit compacted one.
* **Excluded**: the 13 hand-assembled `ET_EXEC` fixtures in `test/kernels`.
  They are not valid GPU machine code — `iga64` rejects every one of them
  ("invalid register number", "GED error decoding instruction") — because they
  were written against this module's earlier, incorrect opcode map. They are
  kept as loader fixtures and are measured by nothing.
* **Method and normalisation rules**: `scripts/accuracy/README.md`. The harness
  is in this repository and reproduces the figures below.

## Result

| | before | after |
|---|---|---|
| exact match with `iga64` | **0.00%** (0 / 26,085) | **84.33%** (21,997 / 26,085) |
| decoded, but rendered differently | **100.00%** (26,085) | **0.00%** (0) |
| — of which the mnemonic itself was wrong | 80.39% (20,969) | 0 |
| not decoded, rendered `(undecoded.N)` | 0.00% (0) | 15.67% (4,088) |

The "before" column is the state at commit `9789544`, measured with the same
harness and the same normalisation rules. It decoded every instruction in the
corpus and got none of them right — `mov` came out as `or`, `and` as `shl`,
`nop` as `and` — because the opcode map had been written rather than measured.
Nothing failed to decode, so nothing looked wrong: the module's own coverage
metric counted opcodes against a table that was itself the error, and reported
100%.

Of the instructions this module now decodes, **every one matches `iga64`
exactly**. Where it cannot decode an instruction it says so rather than
guessing.

### By platform

| platform | instructions | before | after |
|---|---|---|---|
| tgllp (Gen12 / Xe-LP) | 5,491 | 0.00% | 86.71% |
| dg2 (Xe-HPG) | 6,152 | 0.00% | 83.39% |
| mtl (Xe-LPG) | 6,133 | 0.00% | 83.35% |
| pvc (Xe-HPC) | 4,391 | 0.00% | 83.97% |
| bmg (Xe2) | 3,918 | 0.00% | 84.41% |

Gen9 is not in this table: it has no compiler-produced corpus here, and it is
not decoded (see below).

### By instruction family

| family | instructions | before | after |
|---|---|---|---|
| arithmetic | 10,398 | 0.00% | 79.89% |
| move / compare | 6,646 | 0.00% | 98.72% |
| bitwise | 3,780 | 0.00% | 94.37% |
| memory (`send`) | 1,623 | 0.00% | 0.00% |
| padding (`illegal`) | 1,366 | 0.00% | 100.00% |
| control flow | 928 | 0.00% | 100.00% |
| `sync` | 653 | 0.00% | 88.36% |
| `nop` | 309 | 0.00% | 100.00% |
| extended math | 302 | 0.00% | 100.00% |
| convert / round | 80 | 0.00% | 100.00% |

## What is not decoded, and why

4,088 instructions (15.67%) render as `(undecoded.128)` or `(undecoded.64)`.
Those constructors exist so the instruction still has the right *length* and a
linear read of the section stays in step; nothing is claimed about their
operands.

| not decoded | count | reason |
|---|---|---|
| three-source form (`mad`, `add3`, `bfn`, `csel`, `dp4a`) | 2,376 | a distinct field layout, with 3-bit types and a shared float/integer selector bit; not yet derived |
| `send` / `sendc` | 1,623 | the extended and message descriptors are assembled from fragments scattered across the word, whose positions have not been derived |
| `sync.allrd` / `sync.allwr` / register-operand `sync.bar` | 76 | the scoreboard-mask operand rendering has not been derived |
| 64-bit immediates (`:uq`, `:q`, `:df`) | 13 | the literal spans the last two dwords, which no token of this tiling covers; decoding the low half would print a wrong value *and* a conditional modifier that is not there |

All Gen9 instructions are undecoded. Gen9 uses a third encoding family — a
different opcode map again, plus Align1/Align16 access modes — which has not
been derived, and there is no compiler-produced Gen9 corpus here to check it
against. The module previously decoded Gen9 with the Xe opcode map, producing a
confident wrong mnemonic for every Gen9 instruction; it now decodes Gen9
instruction lengths and nothing else.

## Software scoreboard

`iga64` prints a trailing `{...}` block carrying the software-scoreboard
dependency annotation and the instruction options (`Compacted`, `Atomic`,
`AccWrEn`, `Breakpoint`, `ExBSO`, ...). That is genuinely encoded state — 8
bits on Gen12/Xe-HPG, 10 on Xe-HPC/Xe2 — and this module renders none of it. It
is excluded from the figures above rather than counted as a mismatch, and is
recorded here so the exclusion is visible rather than silent.
