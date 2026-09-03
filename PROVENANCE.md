<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Provenance

This file lists the references for this module and records how its
instruction encodings are validated, so that anyone correcting an encoding
knows what the current figures rest on.

## References

The projects and documents below are listed for the reader's benefit and to
acknowledge the work.

- [Intel GPU ISA Reference (Xe)](https://www.intel.com/content/www/us/en/docs/oneapi/optimization-guide-gpu/)
- [Programmer's Reference Manual — Execution Units](https://01.org/linuxgraphics)
- [ZE Binary Format Specification](https://github.com/intel/intel-graphics-compiler/tree/master/IGC/ZEBinWriter/zebin/spec) — MIT-style (see project)
- [Level Zero Specification](https://github.com/oneapi-src/level-zero-spec) — MIT
- [Intel Graphics Compiler (IGC)](https://github.com/intel/intel-graphics-compiler) — MIT-style (see project)
- [Intel Compute Runtime (NEO)](https://github.com/intel/compute-runtime)
- [OpenCL Intercept Layer](https://github.com/intel/opencl-intercept-layer)

## Licence

This module is AGPL-3.0-or-later; see LICENSE.

## Validation status

The encoding facts in `data/encoding/` were established by asking `iga64`,
Intel's own disassembler, what a given instruction word means, and recording
the answer. `docs/ENCODING.md` documents the procedure; `iga64` was used as an
oracle.

The result is measured, not asserted: `scripts/accuracy/` diffs this module's
disassembly against `iga64` operand by operand over the whole corpus, and
`docs/ACCURACY.md` reports the figure.  A second check,
`scripts/accuracy/totality.sh`, covers what a corpus cannot. It decodes
pseudo-random words twice over: once to confirm that no constructor pattern can
match and then fail, which in SLEIGH would silently discard the rest of a
section, and once against `iga64`, requiring the grammar to render what the
vendor tool renders and to name nothing where the vendor tool refuses the word.
That second check is what the corpus figure cannot give, and it reads lower:
81.87% over 560,000 words, against 100% over the corpus. Both are in
`docs/ACCURACY.md`, and the lower one is the honest statement about the
encoding. Note what that replaced. This section
previously pointed at a coverage number that counted opcodes against the
module's own opcode table — and that table was wrong, so the number read 100%
while the module agreed with `iga64` on nothing. A validation that can only
compare a module against itself is not a validation.

## Contributing

Anyone adding or correcting an encoding must say how they established it —
see CONTRIBUTING.md. Contributions derived from differently-licensed projects
may require an attribution notice, and in some cases cannot be accepted.
