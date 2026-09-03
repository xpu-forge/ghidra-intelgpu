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

`iga64` is then at `/usr/local/bin/iga64`.  It takes a raw stream of
instruction words — no container, no ELF — which is what makes it usable as an
oracle for pseudo-random words as well as for extracted `.text` sections.  Two
things are needed to sweep with it:

* `--output-on-fail`, with `-o`.  Without it, one word `iga64` cannot decode
  suppresses the listing for the whole file, and a sweep of arbitrary words is
  nearly all such words.  With it, every word appears, and the ones it refused
  are named on stderr by byte offset.  The two invocations were checked against
  each other on the corpus: they render all 26,085 instructions identically, so
  the flag adds words rather than changing any.
* words packed at their own lengths.  `iga64` walks the stream, so a compacted
  word must occupy eight bytes and a full one sixteen, or the walk drifts out
  of step with the offsets the words were written at.  The harness checks that
  the offsets `iga64` reports are the offsets it wrote, rather than assuming
  it.

Platform arguments:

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
  while `UNKNOWN` stays at zero.  `docs/ACCURACY.md` lists what is still in
  this category; on the corpus, nothing is.
* Every pattern *head* must be total over what it matches, for the same reason:
  a head that matches and then cannot resolve an operand halts the decoder just
  as a gap would, and no corpus can prove it does not, because a compiler does
  not emit the words that trigger it.  `scripts/accuracy/totality.sh` decodes
  140,000 pseudo-random words per variant, with the opcode field swept over its
  whole range and the compaction bit set both ways, and requires every one to
  produce an instruction — and then puts every one of them to `iga64` and
  requires the two decodes to agree.  `docs/ACCURACY.md` has the figure.
* Type codes 8, 12, 14 and 15 name no type on any platform measured, and 13 is
  bfloat16 only on Xe-HPC and Xe2.  Unnamed codes render `:???`.  In the
  three-source form the table differs: 13 names no type there even on Xe-HPC,
  and 15 is `nf` on Gen12 and Xe-HPG.
* The trailing `{...}` block `iga64` prints — the software-scoreboard
  dependency annotation plus instruction options such as `{Compacted}`,
  `{Atomic}`, `{AccWrEn}` — is real encoded state that this grammar does not
  render.  It is excluded from the agreement measurement and reported
  separately rather than quietly forgotten.

## Fields that are not read the same way by every opcode

The source-modifier and conditional-modifier fields were surveyed on one
instruction and the result applied to all of them.  Sweeping arbitrary words
past `iga64` showed that is wrong three times over, so both fields were
re-enumerated per opcode per platform by `scripts/accuracy/probe_modifiers.py`,
whose output is `data/encoding/opmod.json`.

**Source modifier.**  Three tables, not one:

| value | most opcodes | `and` `or` `xor` `not` | `addc` `bfi1` `bfrev` `cbit` `fbh` `fbl` `illegal` `nop` `rol` `ror` `subb` |
|---|---|---|---|
| 0 | | | |
| 1 | `(abs)` | `(abs)` | |
| 2 | `-` | `~` | |
| 3 | `-(abs)` | `-(abs)` | |

The four boolean operations negate bitwise, and `iga64` spells that `~`.  The
eleven in the third column do not read the field as a modifier at all: `iga64`
accepts every value of it and prints nothing.  The same holds on all four
platforms, except that `lzd` is in the third column on Xe2 and the first on the
other three, which is what was measured and is not smoothed over.

**Conditional modifier.**  Two tables.  `bfi1`, `bfrev`, `cbit`, `fbh`, `fbl`,
`illegal`, `mach`, `movi` and `nop` print nothing for any of its sixteen
values; every other opcode uses the table above.  `macl` is in that set on Xe2;
on Xe-HPC the probe's word would not decode as `macl` at all, so `macl` keeps
the general table there rather than inheriting Xe2's answer.

**`movi` takes two sources.**  It was recorded as a one-source form.  `iga64`
renders three operands for it on every platform, on all 871 swept words both
tools decoded, and never two.  No corpus kernel contains a `movi`.

## Facts the sweep established but that are not in the tables

Recorded here rather than written into `data/encoding/`, because one
instruction's behaviour is not yet a rule:

* **Destination type 8 is `bf8` in `srnd`, on Xe-HPC and Xe2**, with source
  type 9 (`hf`).  Enumerating the destination, source-0 and source-1 type
  fields over all 4,096 combinations at `-p=12p72` and `-p=2`, `iga64` accepts
  40 of them and every one has `dsttype=8`.  The type table above records 8 as
  naming no type, which is what the two-source survey measured.  Whether the
  type table is per-form has not been established.
* **The architecture-register name table has entries `iga64` will print but not
  decode.**  Indices 0xE0—0xEF render as the literal `RegName`, and names such
  as `null12`, `ip8` and `f15.0` come back from the enumeration but are
  rejected with "invalid register number" or "invalid arf register" when they
  appear in a word.  They are the largest single source of over-decoding in the
  sweep.  Which indices are real needs its own enumeration.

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

A clean compile is not sufficient evidence that the result is usable.  Ghidra's
`.sla` decoder caps the *uncompressed* stream at 16 MiB and gives no warning,
and several constructs compile at `exit=0` and then produce a file Ghidra
refuses to load.  Load each `.sla` and decode something with it; the largest of
the five here is 3.4 MB uncompressed, 20% of that cap.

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

### Three-source form (`mad`, `add3`, `bfn`, `csel`)

Opcodes 0x5B `mad`, 0x52 `add3`, 0x6B `bfn`, 0x72 `csel`. `add3` and `bfn`
exist only from Xe-HPG on: `iga64` rejects opcodes 0x52 and 0x6B at `-p=12p1`
in both the full and the compacted encoding.

A three-source instruction needs a fourth register field, so the
width/vertical-stride pair each source has in the two-source form is gone. What
replaces it, and what else moves, was established by flipping every bit of a
real `add3` and a real `mad` out of the corpus, on each platform.

| bits | field |
|---|---|
| [34] | saturate |
| [35] and [43] | source-0 vertical stride, low bit then high bit |
| [38:36] | destination type, low three bits |
| [39] | **type selector, shared by all four operands** |
| [42:40] | source-0 type, low three bits |
| [45:44] | source-0 modifier |
| [46] | source 0 is a 16-bit immediate |
| [47] | source 2 is a 16-bit immediate |
| [48] | destination horizontal stride: 0 → `<1>`, 1 → `<2>`. [49] is ignored |
| [50] | destination register file |
| [55:51] | destination sub-register (but see Gen12, below) |
| [63:56] | destination register |
| [65:64] | source-0 horizontal stride |
| [66] | source-0 register file |
| [71:67] | source-0 sub-register |
| [79:72] | source-0 register |
| [79:64] | source-0 immediate, when [46] is set |
| [82:80] | source-2 type, low three bits |
| [83] and [91] | source-1 vertical stride, low bit then high bit |
| [85:84] | source-2 modifier |
| [87:86] | source-1 modifier |
| [90:88] | source-1 type, low three bits |
| [95:92] | conditional modifier |
| [97:96] | source-1 horizontal stride |
| [98] | source-1 register file |
| [103:99] | source-1 sub-register |
| [111:104] | source-1 register |
| [113:112] | source-2 horizontal stride |
| [114] | source-2 register file |
| [119:115] | source-2 sub-register |
| [127:120] | source-2 register |
| [127:112] | source-2 immediate, when [47] is set |

The **type selector at [39] is one bit for all four operands**, not one per
operand: the printed type is `(bit39 << 3) | that operand's own three bits`,
read through the same type table as everywhere else. Confirmed directly rather
than inferred — with bit 39 set, a destination coded 2 and a source coded 1
print `:f` and `:hf` in the same instruction, so the bit is shared and combines
per operand. Codes 8, 12, 13 and 14 name no type here on any platform, and 15
is `nf` on Gen12 and Xe-HPG only. Note 13 is **not** bfloat16 in this form even
on Xe-HPC, where the two-source form does name it.

Vertical stride is a two-bit field split across the word — [35] and [43] for
source 0, [83] and [91] for source 1 — indexing `[0, 1, 4, 8]`. Every one of
the four values has a vendor-tool witness. Horizontal stride is two contiguous
bits indexing `[0, 1, 2, 4]`. Sources 0 and 1 print `<vertical;horizontal>`;
source 2 prints `<horizontal>` alone.

The immediate is **sixteen** bits, not the 32 of the two-source form. `iga64`
prints it in hex for `:ub` (low byte only), `:uw`, `:ud`, `:uq`, `:hf`, `:f` and
`:df`, and in signed decimal for `:w`, `:d` and `:q`. For `:b` it prints the low
byte as a raw *character* rather than a number, and for `:nf` it prints `???`;
those two are excluded in the parent pattern so the instruction falls to the
catch-all rather than being rendered with a control character.

**Gen12's destination sub-register is different.** Enumerating the field for
`:ub`, where nothing is divided away, the Gen12 destination steps 0, 8, 16, 24
in blocks of eight field values — two bits in 8-byte units — while its three
sources step 0..31 one byte at a time and every operand on Xe-HPG does the
same. Xe-HPC and Xe2 use the whole five-bit field in 2-byte units, as they do
in the two-source form. A grammar that assumed the destination behaved like the
sources would put every Gen12 `mad` with a non-zero destination offset in the
wrong place.

`bfn`'s boolean function is eight bits — [95:92] as the high nibble and [87:84]
as the low, i.e. the bits the other three instructions use for the conditional
modifier and the source-1/source-2 modifiers. All 256 renderings are in
`data/encoding/bfn.json`; they were read back from `iga64` on `12p71`, `12p72`
and `2`, which agree on every entry, and none is rejected. The truth table is
indexed with source 0 as the low bit: 0x96 is `bfn.(s0^s1^s2)`, 0xAA is
`bfn.(s0)`.

### Compacted three-source form

Same four register fields, one per byte, and three five-bit index fields —
control, source and sub-register — into per-platform tables. The tables in
`data/encoding/compact3.json` were read back from `iga64` by enumerating the
cross product of the three indices, twice: once with the corpus word's own
register numbers and once with every register field set to 0x20, which names
`acc0` in the architecture file and `r32` in the general file and so never
causes a rejection that has nothing to do with the index being probed. Both
runs were done for both opcodes. Every index of both tables is covered, and no
index disagrees with itself across the four runs.

| bits | Gen12, Xe-HPG | Xe-HPC, Xe2 |
|---|---|---|
| software scoreboard | [15:8] | [17:8] |
| control index | [28:24] | [22:18] |
| source index | [34:30] | **[25:21]** |
| sub-register index | [39:35] | [28:26] and [31:30], split around the compaction bit |
| destination register | [23:16] | [39:32] |
| source-0 register | [47:40] | [47:40] |
| source-2 register | [55:48] | [55:48] |
| source-1 register | [63:56] | [63:56] |

The source index on Xe-HPC and Xe2 is bits **[25:21]** — the top two bits of the
control index and the three above them — not the three-bit field alone. A table
keyed on those three bits disagrees with itself on six of its eight entries;
keyed on all five it is single-valued on all 256 combinations that exist. (The
two indices overlap, so only 8 source indices are reachable per control index;
a constructor naming an inconsistent pair is an impossible pattern, which the
SLEIGH compiler rejects outright.)

The control index carries the option prefix, execution size and offset,
saturation, the destination's region and register file, and the printed type of
all four operands. The source index carries each source's modifier, region and
register file. The sub-register index expands to a byte offset per operand,
which `iga64` then prints in units of that operand's type — so the offset is
read from the control index with the *narrowest* type available, the one that
loses the fewest low bits to the division. The compacted three-source form has
no immediate, no conditional modifier and no predicate on any platform: over the
whole cross product on all four, `iga64` printed only `` and `(W)` as the
prefix and never a conditional modifier or a non-register operand.

### `send` / `sendc`

Opcodes 0x31 and 0x32, on all four platforms. The rendering is

```
[pfx] send.<sfid> (exec) dst src0 src1[:len] exdesc desc
```

| bits | field |
|---|---|
| [39] | ExBSO — and also extended-descriptor bit 15 |
| [42:40] | `a0` sub-register, when the extended descriptor is a register |
| [48] | descriptor is a register (then it prints `a0.0`, always) |
| [49] | extended descriptor is a register |
| [50] | destination register file |
| [63:56] | destination register |
| [66] | source-0 register file — `iga64` rejects anything but the general file |
| [79:72] | source-0 register |
| [95:92] | message type (SFID) |
| [98] | source-1 register file |
| [103:99] | source-1 length |
| [111:104] | source-1 register |

The two descriptors are assembled from fragments scattered across the word.
Both maps came out **identical on all four platforms**:

| descriptor bits | word bits |
|---|---|
| desc[10:0] | [91:81] |
| desc[19:11] | [121:113] |
| desc[24:20] | [55:51] |
| desc[29:25] | [71:67] |
| desc[31:30] | [123:122] |
| exdesc[23:11] | [47:35] |
| exdesc[25:24] | [65:64] |
| exdesc[27:26] | [97:96] |
| exdesc[31:28] | [127:124] |
| exdesc[10:6] | [103:99] — **Gen12 only** |

`exdesc[5:0]` is never encoded: no word bit feeds it on any platform. On Gen12
the source-1 length is not printed as its own operand at all; the same five bits
appear inside the printed extended descriptor as `exdesc[10:6]`.

No tiling of the word into SLEIGH tokens can hold these: `desc[24]` is in byte 6
and `desc[29:25]` in byte 8, so one token must contain bytes 6 to 8, while
`desc[31:28]` needs bytes 8 and 15 — ten bytes, and a token is at most eight.
The descriptors are therefore reassembled in the constructor's disassembly
action, which is what that mechanism is for. Ghidra prints the result as
`0x800058c`, `iga64` prints `0x0800058C`; the harness compares the value.

Three rendering rules differ by platform, each measured on all four:

* **Whether `:len` is printed.** Never on Gen12. On Xe-HPG and Xe-HPC, unless
  the extended descriptor is a register and ExBSO is clear. Always on Xe2.
* **Whether a register extended descriptor also shows an immediate part.** Only
  on Xe2, and there it prints `0x8000:a0.0` rather than `a0.0`.
* **Which bits that immediate part contains.** Bits [42:40] are the `a0`
  sub-register, not `exdesc[18:16]`, so they are never in it. On Xe2 bit [39]
  — ExBSO — is dropped from it too, for every message type *except* 15 (`ugm`),
  which is the one type `iga64` does not read that bit as ExBSO. Enumerated per
  message type on every platform; without that distinction three `send.tgm`
  instructions in the corpus render `0x8000:a0.0` where `iga64` prints `a0.0`.

The 16-entry message-type table and the architecture-register names the send
form prints — bare, `ce` rather than `ce0.0` — are in `data/encoding/send.json`,
per platform. Gen12 rejects message types 1, 14 and 15; Xe2 renders type 9 as
`SFID::0xffffffff?`.

### Scoreboard masks and 64-bit immediates

`sync.allrd` and `sync.allwr` (sub-function 2 and 3 of opcode 0x01) take a
**32-bit** mask at [127:96]: bit *k* means scoreboard `$k`, printed as one
ascending comma-separated list, and `()` when the mask is zero. The mask is
printed when the source-0 immediate bit [46] is set and the source-0 register
otherwise — measured both ways on all four platforms. `iga64` names only three
sub-functions: 2, 3 and 14 (`bar`); every other value of [95:92] is rejected.

In the compacted form on Xe-HPC and Xe2 the same twelve-bit field the other
compacted instructions use for an immediate, [63:52], is the mask (of `$0`
to `$11`) for the two wait forms and a plain hex immediate for `sync.bar`.

A 64-bit immediate (`:uq`, `:q`, `:df`) is the last two dwords with the **high**
half first — the same order the branch forms put their targets in — so it, too,
is reassembled in a disassembly action, on the four-dword tiling the branch
forms already use.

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
