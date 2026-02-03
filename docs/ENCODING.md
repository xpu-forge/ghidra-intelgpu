<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Where the encoding facts come from

The field positions, value tables and register names in
`data/encoding/*.json` were obtained by asking Intel's own disassembler what a
given instruction word means, and recording the answer.
`scripts/gen_sleigh.py` turns those tables into the per-variant `.sinc` files.

This matters because the previous version of this module shipped an opcode map
that was simply wrong — `mov` was decoded as `or`, `and` as `shl`, `nop` as
`and` — while reporting a 100% "decode rate", because nothing failed to decode.
A grammar that is checked only against itself will report perfect health in
that state.

## The oracle

`iga64`, the Intel Graphics Assembler, ships with
[intel-graphics-compiler](https://github.com/intel/intel-graphics-compiler).
It disassembles a raw kernel binary for a named platform:

```
iga64 -d -p=12p71 -Xprint-pc -Xprint-bits -Xprint-hex-floats kernel.krn
```

`-Xprint-pc` gives each instruction's byte offset, `-Xprint-bits` its raw
encoding, and `-Xprint-hex-floats` prints floating-point immediates as their
bit pattern (SLEIGH cannot format a float, and comparing `0x3F800000` against
`1.0` would penalise a correct decode for a rendering convention).

A container with the tool, and with the `ocloc` needed to rebuild the corpus:

```
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl
RUN curl -sSLO 'https://github.com/intel/intel-graphics-compiler/releases/download/v2.40.13/intel-igc-core-2_2.40.13%2B22418_amd64.deb' \
 && curl -sSLO 'https://github.com/intel/intel-graphics-compiler/releases/download/v2.40.13/intel-igc-opencl-2_2.40.13%2B22418_amd64.deb' \
 && curl -sSLO 'https://github.com/intel/compute-runtime/releases/download/26.31.39395.13/intel-ocloc_26.31.39395.13-0_amd64.deb' \
 && curl -sSLO 'https://github.com/intel/compute-runtime/releases/download/26.31.39395.13/libigdgmm12_22.10.0_amd64.deb' \
 && dpkg -i ./*.deb && ldconfig
```

`iga64` is then at `/usr/local/bin/iga64`.  Platform arguments:

| corpus suffix | GPU                          | `-p=`   | Ghidra variant |
|---------------|------------------------------|---------|----------------|
| `gen9`        | Skylake                      | `9`     | `Gen9`         |
| `tgllp`       | Tiger Lake / DG1 (Xe-LP)     | `12p1`  | `Gen12`        |
| `dg2`         | Arc Alchemist (Xe-HPG)       | `12p71` | `XeHPG`        |
| `mtl`         | Meteor Lake (Xe-LPG)         | `12p71` | `XeHPG`        |
| `pvc`         | Ponte Vecchio (Xe-HPC)       | `12p72` | `XeHPC`        |
| `bmg`         | Battlemage / Lunar Lake (Xe2)| `2`     | `Xe2`          |

## How a field is established

Two probes, both in the measurement harness:

**Which bits are a field.**  Take a real instruction word out of the corpus,
flip one bit, disassemble, and classify which part of the rendering moved —
mnemonic, execution size, a particular operand's register / sub-register /
region / type, and so on.  Repeating that for all 128 bits partitions the word
into fields without a single assumption.

**What a field's values mean.**  Hold everything else fixed, enumerate the
field over its whole range, and record what the vendor tool prints for each
value.  That is where `execsize`, `execoff`, `predpfx`, `condmod`, the type
table, the source-region table and the 256-entry architecture-register name
table in `data/encoding/encoding.json` and `regions.json` come from.

Nothing is extrapolated between platforms: the survey is repeated per platform,
which is how the two distinct field layouts were found.  Xe-HPC and Xe2 use a
wider software-scoreboard field (10 bits rather than 8), which pushes execution
size, execution offset, predicate control and the flag register to different
positions than on Gen12 and Xe-HPG.  A grammar that assumed one layout for all
five variants would decode two of them wrongly while reporting no failures.

## What is deliberately not decoded

* Anything whose encoding could not be established from the oracle renders as
  `(undecoded.128)` / `(undecoded.64)`.  These constructors exist so an
  instruction still has the right *length*: SLEIGH does not backtrack, and a
  gap with no total fallback stops the decode of the whole rest of the section
  while `UNKNOWN` stays at zero.
* Type codes 8, 12, 14 and 15 name no type on any platform measured, and 13 is
  bfloat16 only on Xe-HPC and Xe2.  Unnamed codes render `:???`.
* The trailing `{...}` block `iga64` prints — the software-scoreboard
  dependency annotation plus instruction options such as `{Compacted}`,
  `{Atomic}`, `{AccWrEn}` — is real encoded state that this grammar does not
  render.  It is excluded from the agreement measurement and reported
  separately rather than quietly forgotten.

## Re-deriving the tables

The harness that produced `data/encoding/*.json` lives outside the repository
because it needs Docker and a network; the procedure above is enough to
reproduce it.  After regenerating the tables:

```
python3 scripts/gen_sleigh.py
$GHIDRA_INSTALL_DIR/support/sleigh -l -e data/languages/intelgpu_xe_hpg.slaspec
```

`-l` is not optional: without it the compiler accepts overlapping constructor
patterns silently and picks a winner arbitrarily.  Every variant must reach
`exit=0` with no "cannot be distinguished" and no errors.

## Measured field layout

These positions replace the ones this file carried previously, which described
`ExecSize` at [11:8], `PredCtrl` at [15:13], `CondMod` at [19:16] and
`Saturate` at [24]. None of those is where the field is on any platform
measured, and the grammar built from them decoded `mov` as `or`.

All bit numbers are within the 128-bit instruction, little-endian, bit 0 being
the least significant bit of byte 0.

### Common to both Xe families

| bits | field |
|---|---|
| [6:0] | opcode |
| [7] | debug control |
| [29] | compaction (1 = the instruction is 8 bytes, not 16) |
| [30] | breakpoint |
| [31] | mask control — the `(W)` write-enable / no-mask flag |
| [32] | atomic |
| [33] | accumulator write-enable (and, on a branch, branch control — the `.b` suffix; on Xe-HPC/Xe2, the odd byte of the destination sub-register) |
| [34] | saturate |
| [35] | destination address mode (indirect) |
| [39:36] | destination type |
| [43:40] | source-0 type |
| [45:44] | source-0 modifier |
| [46] | source-0 is an immediate |
| [47] | source-1 is an immediate |
| [49:48] | destination horizontal stride |
| [50] | destination register file (1 = GRF, 0 = architecture register) |
| [55:51] | destination sub-register |
| [63:56] | destination register |
| [65:64] | source-0 horizontal stride |
| [66] | source-0 register file |
| [71:67] | source-0 sub-register |
| [79:72] | source-0 register |
| [80] | source-0 address mode |
| [83:81] | source-0 width |
| [91:88] | source-1 type |
| [95:92] | conditional modifier (and the sub-function of `math` and `sync`) |
| [97:96] | source-1 horizontal stride |
| [98] | source-1 register file |
| [103:99] | source-1 sub-register |
| [111:104] | source-1 register |
| [112] | source-1 address mode |
| [115:113] | source-1 width |
| [121:120] | source-1 modifier |

### Where the two families differ

| field | Gen12, Xe-HPG | Xe-HPC, Xe2 |
|---|---|---|
| software scoreboard | [15:8] | [17:8] |
| execution size | [18:16] | [20:18] |
| execution offset | [21:19] | [25:24] |
| flag register | [23:22] (f0.0–f1.1) | [23:21] (f0.0–f3.1) |
| predicate control | [27:24] | [27:26] |
| predicate inversion | [28] | [28] |
| source-0 vertical stride | [87:84] | [86:84] |
| source-1 vertical stride | [119:116] | [118:116] |
| sub-register unit | 1 byte | 2 bytes, plus an odd-byte bit at [33] (destination) and [87] (source 0) |

A grammar that assumed one layout for both would decode two of the five
variants wrongly while reporting no failures at all.

### Branch forms

`jmpi`, `if`, `else`, `endif`, `while`, `break`, `goto`, `join` put two 32-bit
relative targets in the last two dwords: **JIP in [127:96]**, UIP in [95:64],
both byte offsets from the start of the instruction. `iga64` prints JIP first,
so the two-target forms read the *last* dword first. Getting that the wrong way
round leaves every field of a branch correct and its two operands transposed —
137 instructions in the corpus, caught only by the operand-level diff.

### Compacted form

A compacted instruction replaces the control and operand fields with small
indices into per-platform compaction tables. The tables in
`data/encoding/compact.json` and `compactB.json` were enumerated against
`iga64`, so each entry has a vendor-tool witness.

| bits | Gen12, Xe-HPG | Xe-HPC, Xe2 |
|---|---|---|
| [15:8] / [17:7] | software scoreboard | software scoreboard |
| control index | [28:24] | [22:18] |
| data-type index | [34:30] | [28:26] and [31:30] (split around the compaction bit) |
| sub-register index | [39:35] (destination, source 0, source 1) | [51:48] (destination, source 0) |
| destination register | [23:16] | [39:32] |
| source-0 register | [47:40] | [47:40] |
| source-0 index | [51:48] | [25:23] |
| source-1 index | [55:52] | [55:52] (also carries source 1's sub-register) |
| source-1 register | [63:56] | [63:56] |
| immediate | [63:52], 12 bits | [63:52], 12 bits |

A compacted immediate is sign-extended for signed integer types, zero-extended
for unsigned ones, and for a float it is the *top* twelve bits of the 32-bit
pattern.
