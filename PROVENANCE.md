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

This module is validated: its decode output is checked against real,
toolchain-produced binaries in CI. See the README for current coverage.

## Contributing

Anyone adding or correcting an encoding must say how they established it —
see CONTRIBUTING.md. Contributions derived from differently-licensed projects
may require an attribution notice, and in some cases cannot be accepted.
