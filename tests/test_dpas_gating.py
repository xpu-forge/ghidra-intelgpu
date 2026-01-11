"""Regression tests for per-variant gating of Xe-HPG+ opcodes.

DPAS (opcode 0x57), ADD3 (0x56), and BFN (0x70) are Xe-HPG+ features
per Intel IGC Platform.hpp. DPASW (0x72) is Xe-HPC only. SRND (0x4D) is
Xe-HPC / Xe2 only (IGC hasSrnd(): IGFX_XE_HPC_CORE + IGFX_XE2_HPG_CORE).
Prior to the per-variant ext.sinc split, these instructions decoded
successfully on Gen9 and Gen12 binaries that physically cannot execute
them.

These tests recompile the per-variant .sla files (if a Ghidra install
is reachable) and walk the compiled sleigh tables to confirm the
expected per-variant constructor visibility:

  * Gen9 / Gen12        : no DPAS, no ADD3, no BFN, no DPASW, no SRND
  * Xe-HPG              : DPAS + ADD3 + BFN, no DPASW, no SRND
  * Xe-HPC              : DPAS + ADD3 + BFN + DPASW + SRND
  * Xe2                 : DPAS + ADD3 + BFN + SRND, no DPASW

The .sla format is a tiny header ("sla\\x04") followed by a zlib stream
containing an XML-ish dump of the compiled tables. Constructor mnemonics
appear verbatim in that stream, so checking for opcode mnemonic
substrings is sufficient to confirm a constructor is/isn't present.
"""

import os
import shutil
import struct
import subprocess
import zlib

import pytest

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(TEST_DIR)
LANG_DIR = os.path.join(PROJECT_DIR, "data", "languages")

VARIANTS = ["gen9", "gen12", "xe_hpg", "xe_hpc", "xe2"]

# Expected per-variant visibility for each mnemonic.
#   True  -> at least one constructor with this mnemonic must be present.
#   False -> the mnemonic must NOT appear as a constructor anywhere in
#            the variant's .sla.  (DPAS substring of DPASW is excluded
#            below.)
EXPECTED = {
    "gen9":   {"DPAS": False, "ADD3": False, "BFN": False, "DPASW": False, "SRND": False},
    "gen12":  {"DPAS": False, "ADD3": False, "BFN": False, "DPASW": False, "SRND": False},
    "xe_hpg": {"DPAS": True,  "ADD3": True,  "BFN": True,  "DPASW": False, "SRND": False},
    "xe_hpc": {"DPAS": True,  "ADD3": True,  "BFN": True,  "DPASW": True,  "SRND": True},
    "xe2":    {"DPAS": True,  "ADD3": True,  "BFN": True,  "DPASW": False, "SRND": True},
}


def _find_sleigh():
    """Return absolute path to a Ghidra sleigh launcher, or None."""
    env = os.environ.get("GHIDRA_INSTALL_DIR")
    if env:
        cand = os.path.join(env, "support", "sleigh")
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    on_path = shutil.which("sleigh")
    if on_path:
        return on_path
    # Last-resort: common dev install location used by this project.
    fallback = "/path/to/ghidra_12.0.4_PUBLIC/support/sleigh"
    if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
        return fallback
    return None


def _sla_path(variant):
    return os.path.join(LANG_DIR, f"intelgpu_{variant}.sla")


def _decompress_sla(path):
    """Decompress a Ghidra .sla into the raw text-ish payload."""
    with open(path, "rb") as f:
        raw = f.read()
    # Header is "sla\\x04" (4 bytes) followed by a zlib stream.
    if raw[:3] != b"sla":
        raise AssertionError(f"{path} is not a .sla file (magic mismatch)")
    return zlib.decompress(raw[4:])


def _count_mnemonic(blob, mnemonic):
    """Count occurrences of an opcode mnemonic, excluding longer-name
    substrings (e.g. DPAS inside DPASW)."""
    raw = blob.count(mnemonic.encode("ascii"))
    if mnemonic == "DPAS":
        # DPAS is a strict substring of DPASW; subtract those to count
        # only true DPAS constructor / mnemonic strings.
        raw -= blob.count(b"DPASW")
    return raw


@pytest.fixture(scope="module")
def fresh_sla(tmp_path_factory):
    """Recompile every variant's .sla into a tmp dir if a Ghidra
    install is reachable; otherwise fall back to the in-tree .sla files
    so the test is still meaningful in CI environments that lack
    Ghidra.

    Returns a mapping variant_name -> decompressed payload bytes.
    """
    sleigh = _find_sleigh()
    payloads = {}

    if sleigh is None:
        # CI fallback: read whatever .sla is committed / built in tree.
        for v in VARIANTS:
            p = _sla_path(v)
            if not os.path.isfile(p):
                pytest.skip(
                    f"sleigh not on PATH and {p} missing; cannot verify gating"
                )
            payloads[v] = _decompress_sla(p)
        return payloads

    work = tmp_path_factory.mktemp("sla")
    # sleigh -a wants a directory of .slaspec; copy the language dir to
    # avoid stomping on the in-tree .sla outputs.
    for fname in os.listdir(LANG_DIR):
        if fname.endswith((".slaspec", ".sinc", ".pspec", ".cspec", ".ldefs")):
            shutil.copy(os.path.join(LANG_DIR, fname), work)
    proc = subprocess.run(
        [sleigh, "-a", str(work)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        pytest.fail(
            "sleigh -a failed:\n" + proc.stdout + "\n" + proc.stderr
        )
    assert "5 languages successfully compiled" in proc.stdout, proc.stdout

    for v in VARIANTS:
        p = os.path.join(work, f"intelgpu_{v}.sla")
        assert os.path.isfile(p), f"{p} not produced by sleigh"
        payloads[v] = _decompress_sla(p)
    return payloads


@pytest.mark.parametrize("variant", VARIANTS)
def test_variant_dpas_gating(fresh_sla, variant):
    """DPAS must appear only on Xe-HPG / Xe-HPC / Xe2."""
    count = _count_mnemonic(fresh_sla[variant], "DPAS")
    if EXPECTED[variant]["DPAS"]:
        assert count > 0, (
            f"{variant}: expected DPAS constructors in .sla but found 0"
        )
    else:
        assert count == 0, (
            f"{variant}: DPAS leaked into .sla "
            f"({count} occurrences) — Xe-HPG+ gating regression"
        )


@pytest.mark.parametrize("variant", VARIANTS)
def test_variant_add3_gating(fresh_sla, variant):
    """ADD3 must appear only on Xe-HPG+."""
    count = _count_mnemonic(fresh_sla[variant], "ADD3")
    if EXPECTED[variant]["ADD3"]:
        assert count > 0, f"{variant}: expected ADD3, found 0"
    else:
        assert count == 0, (
            f"{variant}: ADD3 leaked into .sla "
            f"({count} occurrences) — Xe-HPG+ gating regression"
        )


@pytest.mark.parametrize("variant", VARIANTS)
def test_variant_bfn_gating(fresh_sla, variant):
    """BFN must appear only on Xe-HPG+."""
    count = _count_mnemonic(fresh_sla[variant], "BFN")
    if EXPECTED[variant]["BFN"]:
        assert count > 0, f"{variant}: expected BFN, found 0"
    else:
        assert count == 0, (
            f"{variant}: BFN leaked into .sla "
            f"({count} occurrences) — Xe-HPG+ gating regression"
        )


@pytest.mark.parametrize("variant", VARIANTS)
def test_variant_dpasw_gating(fresh_sla, variant):
    """DPASW must appear only on Xe-HPC (per IGC Platform.hpp)."""
    count = _count_mnemonic(fresh_sla[variant], "DPASW")
    if EXPECTED[variant]["DPASW"]:
        assert count > 0, f"{variant}: expected DPASW, found 0"
    else:
        assert count == 0, (
            f"{variant}: DPASW leaked into .sla "
            f"({count} occurrences) — Xe-HPC-only gating regression"
        )


@pytest.mark.parametrize("variant", VARIANTS)
def test_variant_srnd_gating(fresh_sla, variant):
    """SRND (0x4D) must appear only on Xe-HPC / Xe2 (per IGC hasSrnd():
    IGFX_XE_HPC_CORE and IGFX_XE2_HPG_CORE). Gen9 / Gen12 / Xe-HPG do
    not support stochastic rounding."""
    count = _count_mnemonic(fresh_sla[variant], "SRND")
    if EXPECTED[variant]["SRND"]:
        assert count > 0, f"{variant}: expected SRND, found 0"
    else:
        assert count == 0, (
            f"{variant}: SRND leaked into .sla "
            f"({count} occurrences) — Xe-HPC/Xe2-only gating regression"
        )


def test_dpas_bit_pattern_does_not_decode_on_gen9(fresh_sla):
    """Encode a synthetic 16-byte uncompacted DPAS (opcode 0x57,
    cmpt_ctrl=0) and confirm Gen9's .sla does not advertise any
    constructor that can claim it. We do this by string-checking that
    the Gen9 .sla payload contains no DPAS mnemonic at all — there's
    no way for it to decode the encoding without a DPAS constructor.
    """
    # Encoding: opcode bits = 0x57 in the low 7 bits of dw0.
    # Bit 29 (cmpt_ctrl) must be 0 for a 128-bit instruction.
    dw0 = 0x57
    instr = struct.pack("<IIII", dw0, 0, 0, 0)
    assert len(instr) == 16
    # opcode field validated against the encoding (low 7 bits of dw0).
    assert (struct.unpack("<I", instr[:4])[0] & 0x7F) == 0x57
    # And cmpt_ctrl is clear (bit 29 of dw0).
    assert (struct.unpack("<I", instr[:4])[0] >> 29) & 1 == 0

    assert _count_mnemonic(fresh_sla["gen9"], "DPAS") == 0, (
        "Gen9 .sla contains a DPAS constructor — gating regression"
    )
