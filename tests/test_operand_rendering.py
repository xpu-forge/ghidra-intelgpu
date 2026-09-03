"""Per-opcode reading of the source-modifier and conditional-modifier fields.

These two fields are not read the same way by every opcode, and the grammar
rendered one table for all of them until the sweep against iga64 caught it:
`and`, `or`, `xor` and `not` spell source-modifier value 2 as a bitwise
complement, a dozen opcodes do not read either field as a modifier at all and
iga64 prints nothing for any of its values, and `movi` takes two sources rather
than one.  None of that is visible from the corpus -- no compiler-produced
kernel in `test/kernels` contains a `~`, a `movi`, or any of the words that
would have shown it -- so the corpus agreed completely with a grammar that had
all three wrong.

The facts pinned here come from `scripts/accuracy/probe_modifiers.py`, which
enumerates each field over its whole range per opcode per platform against
iga64.  The tests check that the generated grammar still says what was
measured, so the derivation and the grammar cannot drift apart in silence.
"""

import json
import os
import re

import pytest

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(TEST_DIR)
LANG_DIR = os.path.join(PROJECT_DIR, "data", "languages")
ENC_DIR = os.path.join(PROJECT_DIR, "data", "encoding")

# sleigh file stem -> iga64 platform, for the four variants with a derived map
PLAT = {"gen12": "12p1", "xe_hpg": "12p71", "xe_hpc": "12p72", "xe2": "2"}
BOOLEAN = {"and", "or", "xor", "not"}
# opcodes iga64 accepts every value of the source-modifier field for and prints
# nothing for: the field is not a modifier there
NO_SRC_MOD = {"addc", "bfi1", "bfrev", "cbit", "fbh", "fbl", "illegal", "nop", "rol", "ror", "subb"}
# ...and the same for the conditional-modifier field
NO_COND = {"bfi1", "bfrev", "cbit", "fbh", "fbl", "illegal", "mach", "movi", "nop"}


@pytest.fixture(scope="module")
def opmod():
    path = os.path.join(ENC_DIR, "opmod.json")
    if not os.path.exists(path):
        pytest.skip("data/encoding/opmod.json not present")
    return json.load(open(path))


def _by_mnemonic(opmod, plat, field):
    return {rec["mnemonic"]: rec["values"] for rec in opmod[plat][field].values()}


def _isa(variant):
    path = os.path.join(LANG_DIR, f"intelgpu_{variant}_isa.sinc")
    if not os.path.exists(path):
        pytest.skip(f"{path} not generated")
    return open(path).read()


@pytest.mark.parametrize("variant", sorted(PLAT))
def test_boolean_ops_complement(opmod, variant):
    """and/or/xor/not print `~` for source-modifier value 2, not `-`."""
    tab = _by_mnemonic(opmod, PLAT[variant], "src0mod")
    for mn in BOOLEAN:
        assert tab.get(mn) == ["", "(abs)", "~", "-(abs)"], f"{variant}: {mn} src0 modifier table"
    isa = _isa(variant)
    assert 'Src0ModB: "~" is src0mod=2' in isa, f"{variant}: no boolean source-modifier table"
    for mn in BOOLEAN:
        assert re.search(rf'^:"{mn}" .*Src0ModB\^Src0Op', isa, re.M), f"{variant}: {mn} does not use it"


@pytest.mark.parametrize("variant", sorted(PLAT))
def test_ops_without_a_source_modifier(opmod, variant):
    """A dozen opcodes read the field as something else; nothing is printed."""
    tab = _by_mnemonic(opmod, PLAT[variant], "src0mod")
    isa = _isa(variant)
    assert 'Src0ModZ: "" is src0mod=2' in isa, f"{variant}: no empty source-modifier table"
    for mn in sorted(NO_SRC_MOD - {"illegal", "nop"}):
        if mn not in tab:
            continue
        assert tab[mn] == ["", "", "", ""], f"{variant}: {mn} src0 modifier table"
        assert re.search(rf'^:"{mn}" .*Src0ModZ\^Src0Op', isa, re.M), f"{variant}: {mn} still renders a modifier"


@pytest.mark.parametrize("variant", sorted(PLAT))
def test_ops_without_a_conditional_modifier(opmod, variant):
    """...and nine read the conditional-modifier field as something else."""
    tab = _by_mnemonic(opmod, PLAT[variant], "condmod")
    isa = _isa(variant)
    for mn in sorted(NO_COND - {"illegal", "nop"}):
        if mn not in tab:
            continue
        assert tab[mn] == [""] * 16, f"{variant}: {mn} conditional-modifier table"
        # no constructor for it may carry a CondCode operand
        for line in isa.splitlines():
            if line.startswith(f':"{mn}" '):
                assert "CondCode" not in line, f"{variant}: {mn} still renders a conditional modifier"
                assert "CCond " not in line, f"{variant}: {mn} still renders one in the compacted form"


@pytest.mark.parametrize("variant", sorted(PLAT))
def test_movi_takes_two_sources(variant):
    """iga64 renders three operands for movi on every platform, never two."""
    isa = _isa(variant)
    heads = [ln for ln in isa.splitlines() if ln.startswith(':"movi" ')]
    assert heads, f"{variant}: no movi constructor"
    assert any("Src1Op" in ln or "CSrc1Body" in ln for ln in heads), f"{variant}: movi is still one-source"
