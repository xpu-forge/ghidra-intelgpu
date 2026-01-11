# Per-variant gating — open questions

After the DPAS / ADD3 / BFN / DPASW gating commits, the following items
still need a human-confirmed answer before they can be moved out of the
shared `.sinc` set. Each represents an opcode whose current "decodes on
every variant" behaviour is suspect.

> **Resolved (items 1–3):** DPASW confirmed Xe-HPC-only and
> already correctly gated; `opcodes.csv` annotation corrected from
> "Xe-HPC+" to "Xe-HPC only". SRND (typed `.hf`/`.bf` + compacted) moved
> out of shared `intelgpu_misc.sinc` / `intelgpu_alu.sinc` into
> `intelgpu_xe_hpc_ext.sinc` + `intelgpu_xe2_ext.sinc` per IGC
> `hasSrnd()` (IGFX_XE_HPC_CORE + IGFX_XE2_HPG_CORE). Verified at the
> compiled-`.sla` level and pinned by `tests/test_dpas_gating.py`
> (`test_variant_srnd_gating`). **Item 4 (LSC sub-ops, Gen9 8-bit
> immediates) remains open** — needs per-opcode iga64 ground-truthing.

## 1. DPASW on Xe2 — present or removed?  ✅ RESOLVED (Xe-HPC only)

- **Symptom:** `docs/opcodes.csv` annotates DPASW (0x72) as "Xe-HPC+",
  which by the inclusive `+` convention would include Xe2.
- **Evidence the other way:** Intel IGC
  `Compiler/CISACodeGen/Platform.hpp` defines `hasDPASW()` against
  `IGFX_XE_HPC_CORE` only. The Battlemage / Lunar Lake (`Xe2`) ISA
  reference does not list DPASW; the consensus reading is that DPASW
  was a PVC-specific instruction (`hf` and `bf` typed variants) and was
  dropped when XMX was unified on Xe2.
- **Current state in this repo:** DPASW lives only in
  `intelgpu_xe_hpc_ext.sinc`. `intelgpu_xe2_ext.sinc` does NOT include
  it. If the IGC reading is wrong and DPASW is in fact retained on Xe2,
  the Xe2 ext file needs the same three constructors appended (typed
  `.hf`, typed `.bf`, compacted).
- **Action requested:** confirm against an Xe2 (Battlemage) iga64 build,
  or Mesa `src/intel/compiler/brw_eu_emit.c` Xe2 path. Until then, leave
  DPASW out of Xe2 and update `docs/opcodes.csv` to say "Xe-HPC only"
  (rather than "Xe-HPC+").

## 2. SRND (opcode 0x4D) — which variants actually ship it?  ✅ RESOLVED (Xe-HPC + Xe2)

- **Current placement:** typed SRND constructors (`.hf`, `.bf`) live in
  shared `intelgpu_misc.sinc`, so all five variants decode them. The
  comment in `intelgpu_misc.sinc` annotates SRND as "Xe2+".
- **Evidence:** IGC `Compiler/CISACodeGen/Platform.hpp` has
  `hasSrnd()` for both `IGFX_XE_HPC_CORE` (PVC) and `IGFX_XE2_HPG_CORE`
  (Battlemage). Gen9 / Gen12 / Xe-HPG do not support it.
- **Action requested:** move SRND out of `intelgpu_misc.sinc` and into
  `intelgpu_xe_hpc_ext.sinc` + `intelgpu_xe2_ext.sinc` once a human has
  confirmed whether the "Xe2+" annotation should actually read
  "Xe-HPC and Xe2" (i.e. include Ponte Vecchio).

## 3. Compacted SRND in `intelgpu_alu.sinc`  ✅ RESOLVED (moved with typed SRND)

- A compacted `:SRND c_exec_size ...` constructor at
  `intelgpu_alu.sinc:811` is hit even on Gen9 / Gen12. Same gating
  question as #2; move together with the typed variants once resolved.

## 4. Other opcodes the GAP_AUDIT flagged but were not moved

The audit (docs/GAP_AUDIT.md, section 2.2 / 2.3) also mentions:

- Xe-HPC LSC (load/store cache) sub-ops decoded on every variant.
- Xe2 LSC sub-op changes.
- 8-bit immediate forms specific to Gen9.

These need a per-variant constructor split similar to DPAS, but require
opcode-by-opcode ground-truthing first. Not in scope for the DPAS /
ADD3 / BFN / DPASW commit set.
