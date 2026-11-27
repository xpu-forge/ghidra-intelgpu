# Risk Assessment

## Overview

ghidra-intelgpu is a Ghidra processor module that adds Intel GPU (Gen9–Xe2)
disassembly and decompilation support. It processes untrusted binary input
(GPU kernel ELF files) within Ghidra's sandboxed JVM environment.

## Risk Categories

### Input Processing (Low Risk)
- **ELF parsing**: Custom section-based loader reads ELF headers and section data.
  All reads are bounds-checked. Malformed files produce error messages, not crashes.
- **ZE Info parsing**: YAML-like text parsing with string operations. No eval or
  code execution from parsed content.
- **Instruction decoding**: SLEIGH-based decoding is sandboxed within Ghidra's
  framework. Unknown opcodes produce "UNKNOWN" placeholders.

### Supply Chain (Low Risk)
- **No external dependencies**: Build depends only on Ghidra SDK.
- **No network access**: The module operates entirely offline.
- **Builds from source**: CI builds from source against a pinned Ghidra version.
- **SBOM provided**: CycloneDX SBOM and SHA256SUMS in release artifacts.

### Information Disclosure (Low Risk)
- **No telemetry or data collection**: The module does not phone home.
- **Local processing only**: All analysis runs on the local machine.
- **No credential handling**: The module does not manage any secrets.

## Mitigations

1. All ELF section reads check bounds before accessing byte arrays
2. String table reads terminate at NUL bytes with length limits
3. Symbol table iteration uses entry size from ELF headers
4. ZE Info parsing uses simple string splitting (no regex DoS risk)
5. Ghidra's JVM sandbox provides memory safety guarantees
