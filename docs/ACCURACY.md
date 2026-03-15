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

| | before | first pass | now |
|---|---|---|---|
| exact match with `iga64` | **0.00%** (0 / 26,085) | 84.33% (21,997) | **100.00%** (26,085 / 26,085) |
| decoded, but rendered differently | **100.00%** (26,085) | 0.00% (0) | **0.00%** (0) |
| — of which the mnemonic itself was wrong | 80.39% (20,969) | 0 | 0 |
| not decoded, rendered `(undecoded.N)` | 0.00% (0) | 15.67% (4,088) | **0.00%** (0) |

The "before" column is the state at commit `9789544`, measured with the same
harness and the same normalisation rules. It decoded every instruction in the
corpus and got none of them right — `mov` came out as `or`, `and` as `shl`,
`nop` as `and` — because the opcode map had been written rather than measured.
Nothing failed to decode, so nothing looked wrong: the module's own coverage
metric counted opcodes against a table that was itself the error, and reported
100%.

The "first pass" column is the state at commit `94531f5`, which replaced the
invented map with a measured one and left four families deliberately undecoded
rather than guessed. Those four have since been derived, by the same procedure
and against the same oracle. **The measurement itself has not changed**: the
harness under `scripts/accuracy/` is byte-for-byte the one that produced the
84.33% figure, including which conventions it normalises and what it excludes.

### By platform

| platform | instructions | before | first pass | now |
|---|---|---|---|---|
| tgllp (Gen12 / Xe-LP) | 5,491 | 0.00% | 86.71% | **100.00%** |
| dg2 (Xe-HPG) | 6,152 | 0.00% | 83.39% | **100.00%** |
| mtl (Xe-LPG) | 6,133 | 0.00% | 83.35% | **100.00%** |
| pvc (Xe-HPC) | 4,391 | 0.00% | 83.97% | **100.00%** |
| bmg (Xe2) | 3,918 | 0.00% | 84.41% | **100.00%** |

Gen9 is not in this table: it has no compiler-produced corpus here, and it is
not decoded (see below).

### By instruction family

| family | instructions | before | first pass | now |
|---|---|---|---|---|
| arithmetic | 10,398 | 0.00% | 79.89% | **100.00%** |
| move / compare | 6,646 | 0.00% | 98.72% | **100.00%** |
| bitwise | 3,780 | 0.00% | 94.37% | **100.00%** |
| memory (`send`) | 1,623 | 0.00% | 0.00% | **100.00%** |
| padding (`illegal`) | 1,366 | 0.00% | 100.00% | **100.00%** |
| control flow | 928 | 0.00% | 100.00% | **100.00%** |
| `sync` | 653 | 0.00% | 88.36% | **100.00%** |
| `nop` | 309 | 0.00% | 100.00% | **100.00%** |
| extended math | 302 | 0.00% | 100.00% | **100.00%** |
| convert / round | 80 | 0.00% | 100.00% | **100.00%** |

## What closed the last 15.67%

Four families, each derived the same way — bit-flip survey against `iga64`,
then a reference decode checked against every corpus instance of that family
*before* any of it was written into the grammar. `docs/ENCODING.md` has the
derived layouts.

| family | count | share |
|---|---:|---|
| three-source form, 128-bit (`mad`, `add3`, `bfn`, `csel`) | 1,414 | 5.42% |
| three-source form, compacted (`mad`, `add3`) | 962 | 3.69% |
| `send` / `sendc` | 1,623 | 6.22% |
| `sync.allrd` / `sync.allwr` scoreboard masks, and compacted `sync.bar` | 76 | 0.29% |
| 64-bit immediates (`:uq`, `:df`) | 13 | 0.05% |

## A grammar can be 100% right and still lose a section

SLEIGH does not backtrack. A constructor whose pattern matches but whose
operand sub-table cannot resolve does not fall through to the next candidate:
it fails at that address, and in a flow-following sweep it takes the rest of
the section with it while `UNKNOWN` stays at zero. Agreement on every
instruction a compiler emits says nothing about a word the compiler happens not
to emit.

`scripts/accuracy/totality.sh` checks that separately: 120,000 pseudo-random
words per variant, with the opcode field swept over its whole range and the
compaction bit set both ways, decoded through `PseudoDisassembler`. Every one
must produce an instruction — it does not matter what, but a word the grammar
does not recognise must reach the `(undecoded.N)` catch-all rather than fail.

Run against the grammar as it stood at the 84.33% measurement, that check found
1,047 words across the four decoded variants that halted the decoder: the
two-source immediate form did not constrain the immediate's type to the ones
its operand table renders, and the compacted immediate forms' data-type index
sets included indices with no immediate constructor. Both are fixed, and all
600,000 words now decode on all five variants.

## What is still not decoded

* **Gen9.** A third encoding family — a different opcode map again, plus
  Align1 / Align16 access modes — which has not been derived, and there is no
  compiler-produced Gen9 corpus here to check it against. The module decodes
  Gen9 instruction *lengths* and nothing else. It previously decoded Gen9 with
  the Xe opcode map, producing a confident wrong mnemonic for every Gen9
  instruction.
* **A `:q` (signed 64-bit) immediate.** `iga64` prints it in signed decimal;
  the value has to be reassembled from the last two dwords in a disassembly
  action, and a reassembled value carries no signedness to print it with.
  `:uq` and `:df`, which `iga64` prints in hex, are decoded.
* **Compacted `bfn` and `csel`.** `iga64` accepts both, but where the boolean
  function and the conditional modifier live in the compacted word has not been
  established, and no corpus kernel contains one.
* **Compacted `sync.allrd` / `sync.allwr` on Gen12 and Xe-HPG.** The compaction
  table names the control indices, but `iga64` rejected every compacted word
  this survey built for them, so where the mask sits in that form is not
  established. It is decoded on Xe-HPC and Xe2, where it is witnessed.
* **`send` with a register extended descriptor whose immediate part is
  non-zero, on platforms other than Xe2.** Xe-HPG and Xe-HPC print only
  `a0.N` there, which is what the grammar renders; Xe2 prints
  `0x8000:a0.0`, which it also renders.

Each of these renders `(undecoded.128)` / `(undecoded.64)`, which keeps the
instruction's *length* correct so a linear read of the section stays in step,
and says nothing about the operands rather than guessing them.

## Software scoreboard

`iga64` prints a trailing `{...}` block carrying the software-scoreboard
dependency annotation and the instruction options (`Compacted`, `Atomic`,
`AccWrEn`, `Breakpoint`, `ExBSO`, ...). That is genuinely encoded state — 8
bits on Gen12/Xe-HPG, 10 on Xe-HPC/Xe2 — and this module renders none of it. It
is excluded from the figures above rather than counted as a mismatch, exactly
as it was for the 84.33% figure, and is recorded here so the exclusion is
visible rather than silent. **The denominator has not changed**: 26,085 both
times, with the same block excluded on both sides.
