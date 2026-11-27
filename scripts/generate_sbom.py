#!/usr/bin/env python3
"""Generate a CycloneDX SBOM for ghidra-intelgpu.

Produces a minimal SBOM listing the project and its Ghidra framework
dependency.

The project version is read from the repository, never hard-coded: from
``GITHUB_REF_NAME`` when the release workflow runs on a tag, otherwise from
``git describe --tags --abbrev=0``.  A leading ``v`` is stripped.  The Ghidra
version is read from ``$GHIDRA_INSTALL_DIR/Ghidra/application.properties``.

Usage:
    python3 scripts/generate_sbom.py > dist/sbom.json
"""

import json
import os
import subprocess
import sys

REPO = "ghidra-intelgpu"
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def project_version():
    ref = os.environ.get("GITHUB_REF_NAME", "")
    if os.environ.get("GITHUB_REF_TYPE") == "tag" and ref:
        tag = ref
    else:
        try:
            tag = subprocess.run(
                ["git", "describe", "--tags", "--abbrev=0"],
                cwd=PROJECT_DIR,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            sys.exit("generate_sbom.py: cannot determine the version (no tag; set GITHUB_REF_NAME)")
    return tag[1:] if tag.startswith("v") else tag


def ghidra_version():
    install = os.environ.get("GHIDRA_INSTALL_DIR")
    if not install:
        return None
    props = os.path.join(install, "Ghidra", "application.properties")
    try:
        with open(props, encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("application.version="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return None


def generate_sbom():
    version = project_version()
    ghidra = {
        "type": "framework",
        "name": "Ghidra",
        "description": "NSA Ghidra Software Reverse Engineering Framework",
        "licenses": [{"license": {"id": "Apache-2.0"}}],
    }
    gv = ghidra_version()
    if gv:
        ghidra["version"] = gv
        ghidra["purl"] = f"pkg:github/NationalSecurityAgency/ghidra@{gv}"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": REPO,
                "version": version,
                "description": "Intel GPU (Gen9-Xe2) Processor Module for Ghidra",
                "licenses": [{"license": {"id": "AGPL-3.0-or-later"}}],
                "purl": f"pkg:github/xpu-forge/{REPO}@{version}",
            }
        },
        "components": [ghidra],
    }


if __name__ == "__main__":
    json.dump(generate_sbom(), sys.stdout, indent=2)
    print()
