<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Known gaps

Measured state: [`docs/ACCURACY.md`](docs/ACCURACY.md). 84.3% of the corpus is
rendered exactly as `iga64` renders it, and nothing that is decoded disagrees
with it. What follows is what is *not* decoded, in the order that would most
improve that figure.

This file replaces an earlier gating TODO, and `docs/GAP_AUDIT.md` alongside
it. Both were written against an opcode map that turned out to be wrong — they
discussed gating DPAS to opcode 0x57, ADD3 to 0x56 and BFN to 0x70, none of
which is where those instructions live (0x59, 0x52, 0x6B; 0x70 is `cmp`). The
questions they raised were not answerable as posed.

## 1. Three-source form — 2,376 instructions, 9.1% of the corpus

`mad`, `add3`, `bfn`, `csel`, `dp4a`, `dpas`, `dpasw`, `madm`. A distinct field
layout: 3-bit types per operand plus a shared float/integer selector bit, a
fourth operand, and two-element regions (`<1;0>`). Both the 128-bit and
compacted forms are affected; the compacted three-source form needs its own
compaction tables.

Derivable with the same procedure as everything else — see
[`docs/ENCODING.md`](docs/ENCODING.md). The bit-flip survey of a `mad` has been
done and is in the commit history; the value tables have not.

## 2. `send` / `sendc` — 1,623 instructions, 6.2%

The operand shape is simple (`send.<sfid> (exec) dst src0 src1 exdesc desc`),
but the extended and message descriptors are assembled from fragments scattered
across the instruction word. Each fragment's position and weight has to be
established individually before the descriptor can be printed as one value.

This is the highest-value gap for anyone using the module for memory-safety
work: `send` is the only instruction that touches memory.

## 3. Gen9 — not decoded at all

A third encoding family: a different opcode map again (`mov` is 0x01 there, not
0x61), and Align1/Align16 access modes. There is also no compiler-produced Gen9
corpus in the repository to check a Gen9 grammar against — the one Gen9 fixture
in `test/kernels` is hand-assembled and `iga64` rejects it.

A corpus can be built: `ocloc` from compute-runtime 23.43 with IGC 1.0.17791
still supports `-device skl`, and the `.spv` sections of the existing corpus can
be recompiled for it.

## 4. `sync` scoreboard operands — 76 instructions

`sync.allrd` and `sync.allwr` take a scoreboard mask that `iga64` renders as
`($0)` or `($3,$5)`, and `sync.bar` has a register-operand form on Xe-HPC. The
mask encoding has not been derived.

## 5. 64-bit immediates — 13 instructions

A `:uq` / `:q` / `:df` literal spans the last two dwords. No token of the
current three-token tiling covers both, and the low half lands where the
conditional modifier field is, so decoding it would print a wrong value *and* a
conditional modifier that is not there. A separate tiling for this form (as the
branch instructions already use) would fix it.

## 6. Software scoreboard annotation

`iga64` prints 8 bits (Gen12/Xe-HPG) or 10 bits (Xe-HPC/Xe2) of scheduling
state per instruction in its trailing `{...}` block, along with instruction
options such as `Compacted`, `Atomic` and `AccWrEn`. None of it is rendered.
It is excluded from the accuracy figure rather than counted as a mismatch, and
saying so here is the point of this entry.

## 7. Residual per-operand items

* Type code 8 renders `:???`. It is `bf8` for at least some instructions on
  Xe-HPC and Xe2 — `iga64` accepts it for `mov` and rejects it for `add` — so
  the type table is op-dependent in a way the current tables do not capture.
  It does not occur in the corpus.
* Indirect addressing (`r[a0.0,64]`) is not rendered; the parent constructors
  exclude it so it falls to the catch-all. It does not occur in the corpus.
* No odd-byte sub-register bit was found for source 1 on Xe-HPC/Xe2, where
  destination and source 0 both have one. No byte-typed source 1 at an odd
  offset occurs in the corpus.
