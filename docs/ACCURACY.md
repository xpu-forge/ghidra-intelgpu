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

The "before" column is the state before the opcode map was replaced, measured with the same
harness and the same normalisation rules. It decoded every instruction in the
corpus and got none of them right — `mov` came out as `or`, `and` as `shl`,
`nop` as `and` — because the opcode map had been written rather than measured.
Nothing failed to decode, so nothing looked wrong: the module's own coverage
metric counted opcodes against a table that was itself the error, and reported
100%.

The "first pass" column is the state after the change that replaced the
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

## What the corpus figure does not cover

The 100% above is a statement about 26,085 instructions a compiler emitted. It
is not a statement about the encoding. Two things it cannot see, and one of
them was hiding three real defects:

* an instruction form no compiler emits. The corpus contains no `movi`, no `~`
  source modifier and no indirect operand at all;
* a word that is not a valid instruction, which the grammar may still decode
  confidently and wrongly. That is exactly what this module did before the
  encoding was measured, and nothing in a corpus figure would show it.

`scripts/accuracy/totality.sh` now measures both, by putting every swept word
to `iga64` as well and requiring the two to agree word for word. **Where
`iga64` decodes, the grammar must render the same text under the same
normalisations; where `iga64` refuses, the grammar must reach the
`(undecoded.N)` catch-all and name nothing.**

### The swept space

700,000 words: per variant, 120,000 with the opcode field driven over its whole
range and the compaction bit set both ways, plus 20,000 whose branch-target
dwords point at an instruction start in the blob. Gen9 is swept for totality
only — its opcode map was never derived and there is no Gen9 ground truth
here — which leaves 560,000 words with an oracle.

| | words | agree |
|---|---:|---:|
| **all swept words with an oracle** | 559,987 | **81.87%** |
| — `iga64` decoded the word | 51,450 | **69.67%** rendered identically |
| — `iga64` refused the word | 508,537 | **83.11%** reached the catch-all as required |

| variant | words | agree |
|---|---:|---:|
| Gen12 / Xe-LP | 139,999 | 82.60% |
| Xe-HPG | 139,996 | 82.01% |
| Xe-HPC | 139,999 | 81.35% |
| Xe2 | 139,993 | 81.53% |

13 words are counted and not scored: 11 that `iga64`'s own formatter died
rendering, and 2 whose Ghidra decode depends on what was decoded before them.
Neither tool gave an answer for those, and neither is allowed to flatter or to
penalise the figure. `scripts/accuracy/README.md` has the detail.

**So the corpus 100% does not describe the module over the swept space, and was
never going to.** Both figures are real and they measure different things: the
grammar renders every instruction a compiler emits exactly as Intel's own
disassembler does, and agrees with it on about four words in five when the
input is arbitrary. The second number is the one to quote about the encoding.

### Where the remaining disagreement is

Of the 51,450 words `iga64` decoded, 8,907 (17.3%) reach the catch-all: forms
this grammar does not implement at all — `bfe`, `bfi2`, `dp4a`, `dpas`,
`madm`, `brd`, `brc`, `calla`, compacted `csel` and compacted `bfn`. Those are
gaps, not wrong answers.

6,697 (13.0%) are decoded by both and rendered differently. By cause:

| cause | words |
|---|---:|
| indirect operand (`r[a0.3,-241]`) rendered as a direct register | 4,199 |
| `sync`'s operand, and the register form of a branch target | 2,028 |
| saturation not rendered in the compacted form | 829 |
| predicate prefix | 328 |
| `macl`'s conditional modifier on Xe-HPC | 49 |
| operand count | 37 |

85,900 words (16.9% of the 508,537 `iga64` refused) are decoded by the grammar
anyway. What `iga64` objected to, in order: a register number that does not
exist (32,138), a branch target outside the blob (7,000), a compacted word with
no valid expansion (4,996), an invalid source register file (4,469), a reserved
data-type or execution-size code, and the software-scoreboard field, which this
grammar does not render at all. The branch-target and scoreboard objections are
not about the encoding of the word and a SLEIGH grammar cannot make them; they
are still counted against the figure rather than subtracted from it.

### What the sweep found, and what was fixed

Three defects, each established by enumerating the field against `iga64` per
opcode per platform (`scripts/accuracy/probe_modifiers.py`) rather than
inferred from the disagreement that pointed at it:

* **`and`, `or`, `xor` and `not` spell source-modifier value 2 as `~`**, a
  bitwise complement, not `-`. Every other opcode that reads the field as a
  modifier spells it `-`.
* **Eleven opcodes do not read the source-modifier field as a modifier at all**
  — `addc`, `bfi1`, `bfrev`, `cbit`, `fbh`, `fbl`, `illegal`, `nop`, `rol`,
  `ror`, `subb` — and nine do not read the conditional-modifier field as one:
  `bfi1`, `bfrev`, `cbit`, `fbh`, `fbl`, `illegal`, `mach`, `movi`, `nop`.
  `iga64` accepts every value of those fields there and prints nothing.
* **`movi` takes two sources, not one.** `iga64` renders three operands for it
  on all four platforms, on every one of the 871 swept words both tools
  decoded, and never two.

Together those accounted for 7,565 of the 13,906 rendering disagreements the
first sweep found: the swept-space figure went from 79.51% to 81.87% and the
"`iga64` decoded" figure from 55.02% to 69.67%, with the corpus unchanged at
26,085 / 26,085. The grammar got slightly *smaller*, because the nine opcodes
with no conditional modifier now need one constructor each instead of two.

### Open, and deliberately not guessed at

* The indirect addressing mode in the compacted encoding: 4,199 words where
  `iga64` renders `r[a0.N,offset]` and the grammar renders a direct register.
  Where the addressing mode sits in the compacted source index has not been
  established.
* The register form of a branch target. Every branch word in the sweep that
  `iga64` accepts is that form — it refuses the immediate form on
  target-range grounds — and the grammar implements only the immediate form.
* `macl`'s conditional-modifier field on Xe-HPC. It is measured on Xe2, and
  the probe's word would not decode as `macl` at `-p=12p72`; the Xe2 result is
  **not** extrapolated to it.
* The 256-entry architecture-register name table contains 16 `RegName`
  placeholders and names such as `null12`, `ip8` and `f15.0` that `iga64`
  prints when asked but refuses to decode. They are the largest single source
  of over-decoding. Establishing which indices are real needs its own
  enumeration.
* Destination type 8 is `bf8` in `srnd`, on Xe-HPC and Xe2. The type table
  records 8 as naming no type, which is what was measured for the two-source
  form. Whether the type table is per-form has not been established, and it is
  not being changed on one instruction's evidence.

## A grammar can be 100% right and still lose a section

SLEIGH does not backtrack. A constructor whose pattern matches but whose
operand sub-table cannot resolve does not fall through to the next candidate:
it fails at that address, and in a flow-following sweep it takes the rest of
the section with it while `UNKNOWN` stays at zero. Agreement on every
instruction a compiler emits says nothing about a word the compiler happens not
to emit.

`scripts/accuracy/totality.sh` checks that separately, and before it checks
anything about correctness: 140,000 pseudo-random words per variant decoded
through `PseudoDisassembler`. Every one must produce an instruction — it does
not matter what, but a word the grammar does not recognise must reach the
`(undecoded.N)` catch-all rather than fail. All 700,000 do.

Run against the grammar as it stood at the 84.33% measurement, that check found
1,047 words across the four decoded variants that halted the decoder: the
two-source immediate form did not constrain the immediate's type to the ones
its operand table renders, and the compacted immediate forms' data-type index
sets included indices with no immediate constructor. Both are fixed, and all
700,000 words now decode on all five variants.

### Mnemonic coverage

All 52 base mnemonics the grammar defines are reached by the sweep. 43 are also
confirmed exactly against `iga64` by it; the other nine are `break`, `else`,
`endif`, `goto`, `if`, `jmpi`, `join`, `while` and `srnd`.

The eight branch mnemonics are confirmed by the corpus instead, which holds 928
control-flow instructions, all exact. The sweep cannot confirm them: `iga64`
refuses any branch whose target leaves the kernel, and of the branch words it
does accept — the branch-target supplement exists to produce them — every
one is the register-target form, which this grammar does not implement.

`srnd` is confirmed by neither. It needs destination type 8 and source type 9,
a combination `iga64` accepts in 40 of 4,096 enumerated type triples and that
no swept word produced; the corpus contains no `srnd` either. It is the one
mnemonic in the grammar with no confirmation from any source.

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
