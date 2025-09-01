#!/usr/bin/env python3
"""Generate a CycloneDX SBOM for ghidra-intelgpu.

Produces a minimal SBOM listing the project and its Ghidra SDK dependency.

Usage:
    python3 generate_sbom.py > dist/sbom.json
"""

import json
import sys


def generate_sbom():
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "ghidra-intelgpu",
                "version": "1.0.0",
                "description": "Intel GPU (Gen9-Xe2) Processor Module for Ghidra",
                "licenses": [{"license": {"id": "MIT"}}],
            }
        },
        "components": [
            {
                "type": "framework",
                "name": "Ghidra",
                "version": "12.0.4",
                "description": "NSA Ghidra Software Reverse Engineering Framework",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "purl": "pkg:github/NationalSecurityAgency/ghidra@12.0.4",
            }
        ],
    }
    return sbom


if __name__ == "__main__":
    json.dump(generate_sbom(), sys.stdout, indent=2)
    print()
