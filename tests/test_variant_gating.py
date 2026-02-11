"""Per-variant gating of instructions that only some generations have.

This file replaces an earlier version that asserted the same idea against the
wrong facts: it pinned DPAS to opcode 0x57, ADD3 to 0x56, BFN to 0x70 and
DPASW to 0x72, none of which is where those instructions live.  Measured
against iga64 the map is 0x59 DPAS, 0x5A DPASW, 0x52 ADD3, 0x6B BFN, 0x53 MACL
and 0x54 SRND; 0x70 is `cmp`.  The tests now check the gating that the grammar
actually implements, and check it against the derived opcode table in
data/encoding/, so the two cannot drift apart silently again.

The `.sla` format is a short header ("sla\\x04") followed by a zlib stream in
which constructor mnemonics appear verbatim, so a substring search is enough to
tell whether a constructor for a mnemonic exists in a variant.
"""

import csv
import os
import shutil
import subprocess
import zlib

import pytest

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(TEST_DIR)
LANG_DIR = os.path.join(PROJECT_DIR, "data", "languages")

VARIANTS = ["gen9", "gen12", "xe_hpg", "xe_hpc", "xe2"]
# Ghidra language variant name for each sleigh file stem, as used in the
# derived opcode table.
CSV_NAME = {"gen12": "Gen12", "xe_hpg": "XeHPG", "xe_hpc": "XeHPC", "xe2": "Xe2"}

# Instructions the grammar decodes and that exist only from a given generation.
# macl and srnd are Xe-HPC and Xe2 only; every other decoded opcode is present
# on all four decoded variants.
EXPECTED = {
    "gen9":   {"macl": False, "srnd": False},
    "gen12":  {"macl": False, "srnd": False},
    "xe_hpg": {"macl": False, "srnd": False},
    "xe_hpc": {"macl": True, "srnd": True},
    "xe2":    {"macl": True, "srnd": True},
}


def _find_sleigh():
    env = os.environ.get("GHIDRA_INSTALL_DIR")
    if env:
        cand = os.path.join(env, "support", "sleigh")
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("sleigh")


def _decompress_sla(path):
    with open(path, "rb") as f:
        raw = f.read()
    if raw[:3] != b"sla":
        raise AssertionError(f"{path} is not a .sla file (magic mismatch)")
    return zlib.decompress(raw[4:])


@pytest.fixture(scope="module")
def fresh_sla():
    """Compile every variant and return the decompressed .sla payloads."""
    sleigh = _find_sleigh()
    if sleigh is None:
        pytest.skip("no Ghidra sleigh compiler found (set GHIDRA_INSTALL_DIR)")
    out = {}
    for variant in VARIANTS:
        spec = os.path.join(LANG_DIR, f"intelgpu_{variant}.slaspec")
        # -l reports constructor patterns that cannot be told apart; without it
        # the compiler accepts overlapping patterns and picks a winner
        # arbitrarily.
        proc = subprocess.run([sleigh, "-l", "-e", spec],
                              capture_output=True, text=True, timeout=900)
        combined = proc.stdout + proc.stderr
        assert proc.returncode == 0, f"{variant}: sleigh failed\n{combined}"
        assert "cannot be distinguished" not in combined, \
            f"{variant}: overlapping constructor patterns\n{combined}"
        assert "ERROR" not in combined, f"{variant}: sleigh errors\n{combined}"
        out[variant] = _decompress_sla(os.path.join(LANG_DIR,
                                                    f"intelgpu_{variant}.sla"))
    return out


def _has_mnemonic(payload, mnemonic):
    """Look for a constructor mnemonic in the decompressed .sla.

    Strings are stored length-prefixed with a 0x80|len marker byte, so
    prefixing the search with that byte avoids matching `mov` inside `movi`.
    """
    b = mnemonic.encode()
    assert len(b) < 16, "length-prefix trick only covers short mnemonics"
    return bytes([0x80 | len(b)]) + b in payload


@pytest.mark.parametrize("variant", VARIANTS)
def test_variant_gating(fresh_sla, variant):
    """Only Xe-HPC and Xe2 may decode macl and srnd."""
    for mnemonic, expected in EXPECTED[variant].items():
        found = _has_mnemonic(fresh_sla[variant], mnemonic)
        assert found == expected, (
            f"{variant}: {mnemonic} present={found}, expected {expected}")


@pytest.mark.parametrize("variant", ["gen12", "xe_hpg", "xe_hpc", "xe2"])
def test_core_mnemonics_present(fresh_sla, variant):
    """A regression guard for the opcode map itself.

    The module previously decoded mov as or, and as shl and nop as and, because
    the opcode map was invented rather than measured.  These are the mnemonics
    every decoded variant must carry.
    """
    for mnemonic in ("mov", "add", "mul", "and", "or", "xor", "shl", "shr",
                     "cmp", "sel", "nop", "illegal", "goto", "join", "endif",
                     "math.inv", "sync.nop"):
        assert _has_mnemonic(fresh_sla[variant], mnemonic), \
            f"{variant}: missing {mnemonic}"


def test_gen9_decodes_nothing(fresh_sla):
    """Gen9 uses a third encoding family that has not been derived.

    It must decode instruction lengths and nothing else, rather than fall back
    on the Xe opcode map and produce confident wrong mnemonics.
    """
    payload = fresh_sla["gen9"]
    assert _has_mnemonic(payload, "(undecoded.128)")
    assert _has_mnemonic(payload, "(undecoded.64)")
    for mnemonic in ("mov", "add", "shl", "cmp"):
        assert not _has_mnemonic(payload, mnemonic), \
            f"gen9 should not decode {mnemonic} with an unverified opcode map"


def test_opcode_table_matches_grammar():
    """docs/opcodes.csv and the generator's opcode map must agree.

    Both are derived from the same enumeration against iga64; if one is edited
    without the other, this fails.
    """
    import sys
    sys.path.insert(0, os.path.join(PROJECT_DIR, "scripts"))
    import gen_sleigh

    with open(os.path.join(PROJECT_DIR, "docs", "opcodes.csv"), newline="") as f:
        table = {int(r["opcode_hex"], 16): r for r in csv.DictReader(f)}
    for op, (mnemonic, _shape) in gen_sleigh.OPCODES.items():
        assert op in table, f"opcode 0x{op:02x} missing from docs/opcodes.csv"
        assert table[op]["mnemonic"] == mnemonic, (
            f"0x{op:02x}: grammar says {mnemonic}, "
            f"docs/opcodes.csv says {table[op]['mnemonic']}")
    for plat_ops in gen_sleigh.PLATFORM_EXTRA.values():
        for op, (mnemonic, _shape) in plat_ops.items():
            assert op in table, f"opcode 0x{op:02x} missing from docs/opcodes.csv"
            assert table[op]["mnemonic"] == mnemonic


@pytest.mark.parametrize("variant", ["gen12", "xe_hpg", "xe_hpc", "xe2"])
def test_platform_restricted_opcodes(variant):
    """Every opcode the derived table marks unavailable on a platform must be
    absent from that platform's generator opcode map."""
    import sys
    sys.path.insert(0, os.path.join(PROJECT_DIR, "scripts"))
    import gen_sleigh

    plat = {"gen12": "12p1", "xe_hpg": "12p71",
            "xe_hpc": "12p72", "xe2": "2"}[variant]
    with open(os.path.join(PROJECT_DIR, "docs", "opcodes.csv"), newline="") as f:
        table = {int(r["opcode_hex"], 16): r for r in csv.DictReader(f)}
    extra = gen_sleigh.PLATFORM_EXTRA.get(plat, {})
    for op in extra:
        assert CSV_NAME[variant] in table[op]["platforms"].split(), (
            f"0x{op:02x} is emitted for {variant} but the derived table says "
            f"it is not available there")
