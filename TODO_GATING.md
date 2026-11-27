<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Known gaps

Measured state: [`docs/ACCURACY.md`](docs/ACCURACY.md). 100% of the corpus is
rendered exactly as `iga64` renders it: nothing in it is left undecoded and
nothing disagrees. What follows is what is still *not* decoded — none of it
appears in the corpus, which is exactly why none of it can be measured here.

This file replaces an earlier gating TODO and an earlier gap-audit document
(both since removed). Both were written against an opcode map that turned out to be wrong — they
discussed gating DPAS to opcode 0x57, ADD3 to 0x56 and BFN to 0x70, none of
which is where those instructions live (0x59, 0x52, 0x6B; 0x70 is `cmp`). The
questions they raised were not answerable as posed.

## 1. Gen9 — not decoded at all

A third encoding family: a different opcode map again (`mov` is 0x01 there, not
0x61), and Align1/Align16 access modes. There is also no compiler-produced Gen9
corpus in the repository to check a Gen9 grammar against — the one Gen9 fixture
in `test/kernels` is hand-assembled and `iga64` rejects it.

A corpus can be built: `ocloc` from compute-runtime 23.43 with IGC 1.0.17791
still supports `-device skl`, and the `.spv` sections of the existing corpus can
be recompiled for it.

## 2. Software scoreboard annotation

`iga64` prints 8 bits (Gen12/Xe-HPG) or 10 bits (Xe-HPC/Xe2) of scheduling
state per instruction in its trailing `{...}` block, along with instruction
options such as `Compacted`, `Atomic` and `AccWrEn`. None of it is rendered.
It is excluded from the accuracy figure rather than counted as a mismatch, and
saying so here is the point of this entry.

It is also the one remaining gap that cannot be closed without changing the
measurement: the harness strips the `{...}` block from `iga64`'s side and not
from this module's, so rendering it would make every instruction mismatch until
`scripts/accuracy/canon.py` changed too. That would move the headline figure
for a reason that has nothing to do with the grammar, which is why it has been
left alone.

## 3. Residual per-operand items

* Type code 8 renders `:???`. It is `bf8` for at least some instructions on
  Xe-HPC and Xe2 — `iga64` accepts it for `mov` and rejects it for `add` — so
  the type table is op-dependent in a way the current tables do not capture.
  It does not occur in the corpus.
* Indirect addressing (`r[a0.0,64]`) is not rendered; the parent constructors
  exclude it so it falls to the catch-all. It does not occur in the corpus.
* No odd-byte sub-register bit was found for source 1 on Xe-HPC/Xe2, where
  destination and source 0 both have one. No byte-typed source 1 at an odd
  offset occurs in the corpus.

## Not decoded, and not in the corpus either

Each of these renders `(undecoded.N)` with the right length. None appears in any
of the 104 corpus kernels, so none of them costs anything measurable — which
also means none of them can be checked by measuring.

* A `:q` (signed 64-bit) immediate. `iga64` prints it in signed decimal; the
  literal has to be reassembled from the last two dwords in a disassembly
  action, and a reassembled value carries no signedness to print it with.
  `:uq` and `:df`, which `iga64` prints in hex, are decoded.
* Compacted `bfn` and `csel`. `iga64` accepts both; where the boolean function
  and the conditional modifier live in the compacted word has not been
  established.
* Compacted `sync.allrd` / `sync.allwr` on Gen12 and Xe-HPG. The compaction
  table names the control indices, but `iga64` rejected every compacted word
  the survey built for them. Decoded on Xe-HPC and Xe2, where it is witnessed.
