#!/usr/bin/env python3
"""Generate the per-variant Intel GPU SLEIGH instruction files.

The encoding facts this consumes live in ``data/encoding/*.json``.  Each entry
was obtained by taking a real instruction word out of the test corpus,
changing exactly one field, and recording what Intel's own disassembler
(``iga64``, shipped with intel-graphics-compiler) rendered for it.
``docs/ENCODING.md`` describes the procedure and how to redo it.

Two encoding families are covered:

  A  Gen12 / Xe-LP and Xe-HPG / Xe-LPG (``tgllp``, ``dg2``, ``mtl``)
  B  Xe-HPC and Xe2 (``pvc``, ``bmg``) -- a wider software-scoreboard field
     moves execution size, execution offset, predicate control and the flag
     register to different bit positions.

Output syntax deliberately matches ``iga64``'s so that a Ghidra disassembly can
be diffed against the vendor tool directly instead of eyeballed.

SLEIGH does not backtrack: if a constructor's pattern matches but one of its
operand sub-tables does not, disassembly stops at that address instead of
trying the next candidate.  Every sub-table emitted here is therefore total
over the field values it can see, and any condition a sub-table cannot cover
(indirect addressing, an immediate in the src0 slot of a two-source
instruction) is excluded in the *parent* pattern so the catch-all constructor
picks it up and the instruction stream stays in step.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ENC = os.path.join(ROOT, "data", "encoding")
LANG = os.path.join(ROOT, "data", "languages")

VARIANTS = [
    # Gen9 uses a third encoding family -- a different opcode map, Align1 /
    # Align16 access modes, and different field positions again.  None of it
    # has been derived yet, so the Gen9 variant decodes instruction *lengths*
    # only and renders every instruction as undecoded.  That is deliberate: the
    # module previously decoded Gen9 with the Xe opcode map, which produced
    # confident and wrong mnemonics for every instruction.
    ("gen9", None, "A", "Gen9 (Skylake) -- lengths only, not yet decoded"),
    ("gen12", "12p1", "A", "Gen12 / Xe-LP (Tiger Lake, DG1)"),
    ("xe_hpg", "12p71", "A", "Xe-HPG / Xe-LPG (DG2 Alchemist, Meteor Lake)"),
    ("xe_hpc", "12p72", "B", "Xe-HPC (Ponte Vecchio)"),
    ("xe2", "2", "B", "Xe2 (Battlemage, Lunar Lake)"),
]

COMMON = dict(
    opcode=(0, 6),
    dbgctrl=(7, 7),
    cmptctrl=(29, 29),
    bkpt=(30, 30),
    maskctrl=(31, 31),
    atomic=(32, 32),
    accwren=(33, 33),
    sat=(34, 34),
    dstaddr=(35, 35),
    dsttype=(36, 39),
    src0type=(40, 43),
    src0mod=(44, 45),
    src0immrf=(46, 46),
    src1immrf=(47, 47),
    dsthstride=(48, 49),
    dstrf=(50, 50),
    dstsubreg=(51, 55),
    dstreg=(56, 63),
    src0hstride=(64, 65),
    src0rf=(66, 66),
    src0subreg=(67, 71),
    src0reg=(72, 79),
    src0addr=(80, 80),
    src0width=(81, 83),
    src1type=(88, 91),
    condmod=(92, 95),
    src1hstride=(96, 97),
    src1rf=(98, 98),
    src1subreg=(99, 103),
    src1reg=(104, 111),
    src1addr=(112, 112),
    src1width=(113, 115),
    src1mod=(120, 121),
)
# Unit of the sub-register field, in bytes.  On Xe-HPC and Xe2 the field counts
# 2-byte units and the odd byte lives in a separate bit, so a byte-typed
# operand at an odd offset needs both.  Positions established by bit-flipping
# a `mov (2|M0) r1.10<1>:ub r0.11<0;1,0>:ub` against iga64.  No such bit was
# found for source 1, and no byte-typed source 1 at an odd offset appears in
# the corpus, so source 1 uses the field alone.
SUBREG_UNIT = {"A": 1, "B": 2}
SUBREG_ODDBIT = {"B": {"dst": 33, "src0": 87}}

FAMILY = {
    "A": dict(
        swsb=(8, 15),
        execsize=(16, 18),
        execoff=(19, 21),
        flagreg=(22, 23),
        predctrl=(24, 27),
        predinv=(28, 28),
        src0vstride=(84, 87),
        src1vstride=(116, 119),
    ),
    "B": dict(
        swsb=(8, 17),
        execsize=(18, 20),
        flagreg=(21, 23),
        execoff=(24, 25),
        predctrl=(26, 27),
        predinv=(28, 28),
        src0vstride=(84, 86),
        src1vstride=(116, 118),
    ),
}

# Opcode map, derived by enumerating bits [6:0] against iga64 on each platform.
# 'b1'/'b2' are the one- and two-source basic forms; everything else is a form
# this generator does not yet render and is deliberately left to the catch-all.
OPCODES = {
    0x00: ("illegal", "nullary"),
    0x40: ("add", "b2"),
    0x41: ("mul", "b2"),
    0x42: ("avg", "b2"),
    0x43: ("frc", "b1"),
    0x44: ("rndu", "b1"),
    0x45: ("rndd", "b1"),
    0x46: ("rnde", "b1"),
    0x47: ("rndz", "b1"),
    0x48: ("mac", "b2"),
    0x49: ("mach", "b2"),
    0x4A: ("lzd", "b1"),
    0x4B: ("fbh", "b1"),
    0x4C: ("fbl", "b1"),
    0x4D: ("cbit", "b1"),
    0x4E: ("addc", "b2"),
    0x4F: ("subb", "b2"),
    0x60: ("nop", "nullary"),
    0x61: ("mov", "b1"),
    0x62: ("sel", "b2"),
    # movi is two-source, not one: iga64 renders three operands for it on all
    # four platforms, on every one of the 871 swept words both tools decoded,
    # and never two.  No corpus kernel contains a movi, which is why the corpus
    # never contradicted the one-source form.
    0x63: ("movi", "b2"),
    0x64: ("not", "b1"),
    0x65: ("and", "b2"),
    0x66: ("or", "b2"),
    0x67: ("xor", "b2"),
    0x68: ("shr", "b2"),
    0x69: ("shl", "b2"),
    0x6C: ("asr", "b2"),
    0x6E: ("ror", "b2"),
    0x6F: ("rol", "b2"),
    0x70: ("cmp", "b2"),
    0x71: ("cmpn", "b2"),
    0x77: ("bfrev", "b1"),
    0x79: ("bfi1", "b2"),
}
# Opcodes that exist only from a given platform onward.  Gen12 has none of
# these; leaving them out of the Gen12 tables is what stops a Tiger Lake binary
# decoding an Xe-HPG-only instruction.
PLATFORM_EXTRA = {
    "12p1": {},
    "12p71": {},
    "12p72": {0x53: ("macl", "b2"), 0x54: ("srnd", "b2")},
    "2": {0x53: ("macl", "b2"), 0x54: ("srnd", "b2")},
}

# Type value -> (printed suffix, size in bytes).  Values 8, 12, 14 and 15 name
# no type on any platform measured, and 13 is bfloat16 only on Xe-HPC / Xe2;
# unnamed slots render "???" rather than a plausible-looking guess.
TYPES = {
    0: ("ub", 1),
    1: ("uw", 2),
    2: ("ud", 4),
    3: ("uq", 8),
    4: ("b", 1),
    5: ("w", 2),
    6: ("d", 4),
    7: ("q", 8),
    9: ("hf", 2),
    10: ("f", 4),
    11: ("df", 8),
    13: ("bf", 2),
}
SIZE_CLASS = {1: [], 2: [], 4: [], 8: []}
for _v in range(16):
    SIZE_CLASS[TYPES.get(_v, ("???", 1))[1]].append(_v)

# Immediate rendering per type value: iga64 prints unsigned integer immediates
# in hex and signed ones in signed decimal.  Floating-point immediates are
# compared against iga64 -Xprint-hex-floats, so both sides show the bit pattern.
IMM_ALIAS = {
    0: ("i8h", "ub"),
    1: ("i16h", "uw"),
    2: ("i32h", "ud"),
    4: ("i8d", "b"),
    5: ("i16d", "w"),
    6: ("i32d", "d"),
    8: ("i32h", "???"),
    9: ("i16h", "hf"),
    10: ("i32h", "f"),
    12: ("i32h", "???"),
    13: ("i16h", "bf"),
    14: ("i32h", "???"),
    15: ("i32h", "???"),
}
# 64-bit immediate types (uq, q, df) put the literal across the last two
# dwords, which no single token of this tiling spans, and the low half of it
# lands where the conditional modifier would be.  Decoding the low 32 bits
# would print a wrong value *and* a conditional modifier that is not there, so
# these are left to the catch-all instead.
IMM_UNDECODED = {3, 7, 11}
# Of those, the two iga64 prints in hexadecimal are decoded through the
# disassembly action that reassembles the literal; :q (7) is printed in signed
# decimal, which a reassembled value cannot carry, so it stays undecoded.
IMM64_TYPES = {3, 11}
# Type values Src1Imm can render, which is what the two-source
# immediate form must constrain itself to.
S1IMM_TYPES = [v for v in range(16) if v not in IMM_UNDECODED]

# Conditional-modifier values that iga64 renders as nothing at all.
COND_NONE = [0, 7, 10, 11, 12, 13, 14, 15]
COND_SOME = [v for v in range(16) if v not in COND_NONE]
# ARF high nibbles whose register name iga64 prints without a sub-register.
ARF_NOSUB = [0, 4, 6, 10, 14]

# Bit positions of the compacted (64-bit) form, Gen12 / Xe-HPG family.
COMPACT_F = dict(
    opcode=(0, 6),
    dbg=(7, 7),
    swsb=(8, 15),
    dstreg=(16, 23),
    ctrl=(24, 28),
    cmpt=(29, 29),
    dt=(30, 34),
    sub=(35, 39),
    src0reg=(40, 47),
    src0idx=(48, 51),
    src1idx=(52, 55),
    src1reg=(56, 63),
    imm=(52, 63),
)
TYPESIZE = (
    {t: sz for t, sz in TYPES.values()}
    if False
    else {
        "ub": 1,
        "b": 1,
        "uw": 2,
        "w": 2,
        "hf": 2,
        "bf": 2,
        "ud": 4,
        "d": 4,
        "f": 4,
        "v": 4,
        "uv": 4,
        "vf": 4,
        "uq": 8,
        "q": 8,
        "df": 8,
    }
)
# How iga64 renders a compacted 12-bit immediate, by printed type: signed
# decimal for signed integer types, hex for unsigned ones, and for a float the
# 12 bits are the top of the 32-bit pattern.  Established by enumerating the
# field (see docs/ENCODING.md).
IMM_SIGNED = {"b", "w", "d", "q"}
IMM_FLOAT = {"f"}

# Branch forms.  A branch instruction puts its 32-bit relative targets in the
# last two dwords: JIP in the last, UIP in the one before it, both byte offsets
# from the start of the instruction.  iga64 prints JIP first, so the two-target
# forms read the *last* dword first -- getting that round the wrong way put 137
# of the corpus's branches out by having the operands transposed while every
# other field matched.  Only the shapes observed in the corpus or
# confirmed against iga64 are listed; the rest of the 0x2x range is left to the
# catch-all rather than guessed at.
BRANCH2 = {0x22: "if", 0x24: "else", 0x28: "break", 0x2E: "goto"}
BRANCH1 = {0x25: "endif", 0x27: "while", 0x2F: "join"}
# jmpi is the one branch iga64 prints without an execution size.
BRANCH_NOEXEC = {0x20: "jmpi"}

# `math` and `sync` put a sub-function where an ALU instruction puts the
# conditional modifier, and iga64 prints neither an execution size for sync nor
# a conditional modifier for either.  Values enumerated against iga64; the
# entries it rejects on every base tried are left out rather than invented, and
# so are the two `mme`-typed forms (invm, rsqtm), whose operands render
# differently again.
MATH1 = {1: "inv", 2: "log", 3: "exp", 4: "sqt", 5: "rsqt", 6: "sin", 7: "cos"}
MATH2 = {11: "idiv", 12: "iqot", 13: "irem"}
SYNC_NOP = 0
SYNC_BAR = 14
# sync sub-functions that take a scoreboard mask.  Enumerating
# the sub-function field on all four platforms gives exactly
# three named values: 2, 3 and 14; every other value is rejected.
SYNC_ALLRD = 2
SYNC_ALLWR = 3

# ---------------------------------------------------------------------------
# Three-source form (mad, add3, bfn, csel).
#
# A distinct field layout, established the same way as the rest: every bit of a
# real `add3` and a real `mad` out of the corpus was flipped and the change in
# iga64's rendering recorded, on each platform.  What it does NOT share with
# the two-source form is the operand encoding -- three sources need a fourth
# register field, so the width/vertical-stride pair each source has in the
# two-source form is replaced by a two-bit vertical stride, and each operand's
# type shrinks to three bits with ONE selector bit, [39], shared by all four:
# the printed type is (bit39 << 3) | the operand's own three bits, read through
# the same type table as everywhere else.  Confirmed directly: with bit 39 set,
# a destination coded 2 and a source coded 1 print ":f" and ":hf" in the same
# instruction, so the bit is shared rather than per-operand.
#
# Also unlike the two-source form: the destination's horizontal stride is one
# bit ([48], 0 -> <1>, 1 -> <2>) with [49] ignored, each source's region prints
# as <vertical;horizontal> (source 2 as <horizontal> alone), and an immediate
# is SIXTEEN bits -- [79:64] in the source-0 slot, [127:112] in the source-2
# slot -- not the 32 bits of the two-source form.
THREE_OPS = {0x52: "add3", 0x5B: "mad", 0x6B: "bfn", 0x72: "csel"}
# add3 and bfn do not exist on Gen12 / Xe-LP: iga64 rejects opcodes 0x52 and
# 0x6b at -p=12p1 in both the full and the compacted encoding, and accepts them
# from Xe-HPG on.  Listing them for Gen12 would decode a Tiger Lake word as an
# instruction that generation does not have.
THREE_BY_PLATFORM = {
    "12p1": [0x5B, 0x72],
    "12p71": [0x52, 0x5B, 0x6B, 0x72],
    "12p72": [0x52, 0x5B, 0x6B, 0x72],
    "2": [0x52, 0x5B, 0x6B, 0x72],
}
# Bit positions within the 128-bit word.  Bits 32..79 form token u1 and bits
# 80..127 token u2, which is the coarsest tiling that keeps each operand's
# register, sub-register, region and (for the destination and source 0) type in
# a single token, so each is a self-contained sub-table.
THREE_F = dict(
    sat=(34, 34),
    s0vlo=(35, 35),
    dty=(36, 39),
    tsel=(39, 39),
    s0ty=(39, 42),
    s0t3=(40, 42),
    s0vhi=(43, 43),
    s0mod=(44, 45),
    s0imm=(46, 46),
    s2imm=(47, 47),
    dhs=(48, 48),
    drf=(50, 50),
    dsub=(51, 55),
    dreg=(56, 63),
    s0hs=(64, 65),
    s0rf=(66, 66),
    s0sub=(67, 71),
    s0reg=(72, 79),
    imm0=(64, 79),
    s2t3=(80, 82),
    s1vlo=(83, 83),
    s2mod=(84, 85),
    bfnlo=(84, 87),
    s1mod=(86, 87),
    s1t3=(88, 90),
    s1vhi=(91, 91),
    cond=(92, 95),
    bfnhi=(92, 95),
    s1hs=(96, 97),
    s1rf=(98, 98),
    s1sub=(99, 103),
    s1reg=(104, 111),
    s2hs=(112, 113),
    s2rf=(114, 114),
    s2sub=(115, 119),
    s2reg=(120, 127),
    imm2=(112, 127),
)
# Vertical stride is a two-bit field split across the word -- [35] and [43] for
# source 0, [83] and [91] for source 1 -- indexing this table.  Every one of
# the four values has a vendor-tool witness.
T3_VSTRIDE = [0, 1, 4, 8]
T3_HSTRIDE = [0, 1, 2, 4]
# Type codes of the three-source form, per family.  Enumerated for all four
# operands on all four platforms: 8, 12, 13 and 14 name no type anywhere, and
# 15 is `nf` on Gen12 and Xe-HPG only.  Note 13 is NOT bfloat16 here even on
# Xe-HPC, where the two-source form does name it.
T3_TYPES = {
    "A": {
        0: ("ub", 1),
        1: ("uw", 2),
        2: ("ud", 4),
        3: ("uq", 8),
        4: ("b", 1),
        5: ("w", 2),
        6: ("d", 4),
        7: ("q", 8),
        9: ("hf", 2),
        10: ("f", 4),
        11: ("df", 8),
        15: ("nf", 4),
    },
    "B": {
        0: ("ub", 1),
        1: ("uw", 2),
        2: ("ud", 4),
        3: ("uq", 8),
        4: ("b", 1),
        5: ("w", 2),
        6: ("d", 4),
        7: ("q", 8),
        9: ("hf", 2),
        10: ("f", 4),
        11: ("df", 8),
    },
}
# How iga64 renders the 16-bit three-source immediate, by type code.  Codes not
# listed are excluded in the *parent* pattern so the instruction falls to the
# catch-all rather than being rendered wrongly:
#   4 (:b)  -- iga64 prints the low byte as a raw character, not a number;
#   15 (:nf) and every code that names no type -- iga64 prints "???".
T3_IMMFMT = {0: "h8", 1: "h16", 2: "h16", 3: "h16", 5: "d16", 6: "d16", 7: "d16", 9: "h16", 10: "h16", 11: "h16"}
# The compacted three-source form is derived for `mad` and `add3` only: those
# are the two the corpus contains.  iga64 does accept a compacted `bfn` and a
# compacted `csel`, but where the boolean function and the conditional modifier
# live in the compacted word has not been established, so those two fall to the
# catch-all with the right length rather than being rendered with a guessed
# function.
THREE_COMPACT_OPS = [0x52, 0x5B]

# The destination sub-register of the three-source form on Gen12 / Xe-LP is two
# bits counting 8-byte units, where every other operand on that platform (and
# every operand on the others) uses the whole five-bit field.  Measured by
# enumerating the field for :ub, where nothing is divided away: on Gen12 the
# destination steps 0, 8, 16, 24 in blocks of eight field values, and the three
# sources step 0..31 one byte at a time.
T3_DSTSUB_GEN12 = True

# Compacted field positions for the Xe-HPC / Xe2 family.  The data-type index
# is split across two runs of bits, with the compaction bit in between.
COMPACT_FB = dict(
    opcode=(0, 6),
    swsb=(7, 17),
    ctrl=(18, 22),
    src0idx=(23, 25),
    dtlo=(26, 28),
    cmpt=(29, 29),
    dthi=(30, 31),
    dstreg=(32, 39),
    src0reg=(40, 47),
    sub=(48, 51),
    src1idx=(52, 55),
    src1reg=(56, 63),
    imm=(52, 63),
)


BFN_TABLE = json.load(open(os.path.join(ENC, "bfn.json")))["mnemonic"]

# Per-opcode source-modifier and conditional-modifier renderings, enumerated
# against iga64 by scripts/accuracy/probe_modifiers.py.  These fields are not
# read the same way by every opcode, and rendering one table everywhere put a
# modifier or a conditional modifier on thousands of swept words where the
# vendor tool puts none:
#
#   * on `and`, `or`, `xor` and `not` the source-modifier value 2 is a bitwise
#     complement and prints "~", not "-";
#   * on `addc`, `bfi1`, `bfrev`, `cbit`, `fbh`, `fbl`, `illegal`, `nop`, `rol`,
#     `ror` and `subb` the source-modifier field is not a modifier at all --
#     iga64 accepts every value of it and prints nothing;
#   * on `bfi1`, `bfrev`, `cbit`, `fbh`, `fbl`, `illegal`, `mach`, `macl`,
#     `movi` and `nop` the same is true of the conditional-modifier field.
#
# No corpus kernel contains any of these, which is why the corpus agreed
# completely with a grammar that got them wrong.
OPMOD = json.load(open(os.path.join(ENC, "opmod.json")))
BOOL_MOD = ["", "(abs)", "~", "-(abs)"]
NO_MOD = ["", "", "", ""]


def remod(disp, kind):
    """One compaction-table modifier rendering, read as the opcode reads it.

    The compaction tables were harvested against an arithmetic opcode, so their
    modifier column carries the arithmetic spelling.  A compacted word expands
    to the 128-bit word, and the same per-opcode rule then applies to it.
    """
    if kind == "Z":
        return ""
    if kind == "B" and disp == "-":
        return "~"
    return disp


def opmod_kind(plat, field, opcode):
    """ "B" (boolean), "Z" (not a modifier) or "" (as measured for arithmetic).

    Only a complete enumeration decides: a value the oracle refused says
    nothing about the field, and concluding "Z" from the one value that
    happened to decode would invent a rule rather than measure one.
    """
    rec = OPMOD.get(plat, {}).get(field, {}).get(str(opcode))
    if not rec or any(v is None for v in rec["values"]) or rec.get("disputed"):
        return ""
    vals = rec["values"]
    if all(v == "" for v in vals):
        return "Z"
    if field != "condmod" and vals[2] == "~":
        return "B"
    return ""


def dtset(values):
    """Constraint over the split data-type index of the Xe-HPC / Xe2 form."""
    return "(" + " | ".join(f"(c_dtlo={v & 7} & c_dthi={(v >> 3) & 3})" for v in values) + ")"


def arf_name(n):
    """Architecture-register name with the probe's sub-register suffix removed."""
    if not n:
        return "???"
    return re.sub(r"\.\d+$", "", n)


def bits(fam, name):
    return FAMILY[fam].get(name) or COMMON[name]


def orset(field, values):
    return "(" + " | ".join(f"{field}={v}" for v in values) + ")"


class Gen:
    def __init__(self, stem, plat, fam, desc, enc, rgn, cmp=None, sync=None, cmp3=None, snd=None):
        self.stem, self.plat, self.fam, self.desc = stem, plat, fam, desc
        self.enc, self.rgn, self.cmp, self.sync = enc, rgn, cmp, sync
        self.cmp3 = cmp3
        self.snd = snd
        self.out = []

    def w(self, s=""):
        self.out.append(s)

    def f(self, name, tok, extra=""):
        """Emit a field declaration, rebased on the token that contains it.
        tok is the token's first bit expressed as a multiple of 32 (t0 -> 0,
        t1 -> 1 i.e. bit 32, t2 -> 2.75 i.e. bit 88)."""
        lo, hi = bits(self.fam, name)
        base = int(32 * tok)
        self.w(f"    {name:<14}= ({lo - base},{hi - base}){extra}")

    # ---------------------------------------------------------------- tokens
    #
    # The 128-bit word is split into three tokens rather than four dwords:
    #
    #   t0  bytes  0..3   opcode and instruction control
    #   t1  bytes  4..10  destination and source 0, complete
    #   t2  bytes 11..15  source 1, complete
    #
    # This is not cosmetic.  iga64 prints a sub-register index in units of the
    # operand's type, so rendering an operand needs its type and its
    # sub-register *in the same token* -- a SLEIGH sub-table cannot span a
    # token boundary.  On the natural dword split, each operand's type sits in
    # one dword and its sub-register in the next, which forces the type size to
    # be resolved in the top-level constructor and multiplies it by sixteen.
    # With this tiling every operand is self-contained.
    def tokens(self):
        self.w("# " + "=" * 74)
        self.w(f"# Intel GPU EU instruction encoding -- {self.desc}")
        self.w("#")
        self.w("# GENERATED by scripts/gen_sleigh.py from data/encoding/*.json.")
        self.w("# Do not edit by hand: edit the generator or the encoding tables.")
        self.w(f"# Encoding family {self.fam}; iga64 platform -p={self.plat}.")
        self.w("# " + "=" * 74)
        self.w()
        self.w("define token t0 (32)")
        for n in (
            "opcode",
            "dbgctrl",
            "swsb",
            "execsize",
            "execoff",
            "flagreg",
            "predctrl",
            "predinv",
            "cmptctrl",
            "bkpt",
            "maskctrl",
        ):
            self.f(n, 0)
        self.w("    t0_any        = (0,31)")
        self.w(";")
        self.w()
        self.w("define token t1 (56)")
        for n in (
            "atomic",
            "accwren",
            "sat",
            "dstaddr",
            "dsttype",
            "src0type",
            "src0mod",
            "src0immrf",
            "src1immrf",
            "dsthstride",
            "dstrf",
            "src0hstride",
            "src0rf",
            "src0addr",
            "src0width",
            "src0vstride",
        ):
            self.f(n, 1)
        for n in ("src0hstride", "src0width", "src0vstride"):
            lo, hi = bits(self.fam, n)
            self.w(f"    {n + '_n':<14}= ({lo-32},{hi-32})")
        lo, hi = bits(self.fam, "dstsubreg")
        for sz in (1, 2, 4, 8):
            self.w(f"    dstsub{sz:<8}= ({lo-32},{hi-32})")
        odd = SUBREG_ODDBIT.get(self.fam, {})
        if "dst" in odd:
            self.w(f"    dstsub1odd    = ({lo-32},{hi-32})")
            self.w(f"    dstsublo      = ({odd['dst']-32},{odd['dst']-32})")
        lo, hi = bits(self.fam, "src0subreg")
        for sz in (1, 2, 4, 8):
            self.w(f"    src0sub{sz:<7}= ({lo-32},{hi-32})")
        if "src0" in odd:
            self.w(f"    src0sub1odd   = ({lo-32},{hi-32})")
            self.w(f"    src0sublo     = ({odd['src0']-32},{odd['src0']-32})")
        lo, hi = bits(self.fam, "dstreg")
        for a in ("dstreg_grf", "dstreg_arf", "dstreg_v", "dstarf_v"):
            self.w(f"    {a:<14}= ({lo-32},{hi-32})")
        self.w(f"    dstreg_hi     = ({lo-32+4},{hi-32})")
        lo, hi = bits(self.fam, "src0reg")
        for a in ("src0reg_grf", "src0reg_arf", "src0reg_v", "src0arf_v"):
            self.w(f"    {a:<14}= ({lo-32},{hi-32})")
        self.w(f"    src0reg_hi    = ({lo-32+4},{hi-32})")
        self.w("    t1_any        = (0,55)")
        self.w(";")
        self.w()
        self.w("define token t2 (40)")
        for n in ("src1type", "condmod", "src1hstride", "src1rf", "src1addr", "src1width", "src1vstride", "src1mod"):
            self.f(n, 2.75)
        for n in ("src1hstride", "src1width", "src1vstride"):
            lo, hi = bits(self.fam, n)
            self.w(f"    {n + '_n':<14}= ({lo-88},{hi-88})")
        lo, hi = bits(self.fam, "src1subreg")
        for sz in (1, 2, 4, 8):
            self.w(f"    src1sub{sz:<7}= ({lo-88},{hi-88})")
        lo, hi = bits(self.fam, "src1reg")
        for a in ("src1reg_grf", "src1reg_arf", "src1reg_v", "src1arf_v"):
            self.w(f"    {a:<14}= ({lo-88},{hi-88})")
        self.w(f"    src1reg_hi    = ({lo-88+4},{hi-88})")
        for i in range(4):
            self.w(f"    {'sbm%d' % i:<14}= ({8 + 8 * i},{15 + 8 * i})")
            self.w(f"    {'sbm%dp' % i:<14}= ({8 + 8 * i},{15 + 8 * i})")
            if i:
                self.w(f"    {'sbm%dl' % i:<14}= ({8 + 8 * i},{15 + 8 * i})")
        self.w("    i8h           = (8,15)")
        self.w("    i8d           = (8,15) signed dec")
        self.w("    i32h          = (8,39)")
        self.w("    i32d          = (8,39) signed dec")
        self.w("    i16h          = (8,23)")
        self.w("    i16d          = (8,23) signed dec")
        self.w("    immval        = (8,39)")
        self.w("    t2_any        = (0,39)")
        self.w(";")
        self.w()
        self.w("# Branch forms retile the word: a 32-bit relative target")
        self.w("# straddles the t1/t2 boundary, so branches use four dwords.")
        self.w("define token tb1 (32)")
        self.w("    brctl         = (1,1)")
        self.w("# The destination and the source-0 type, on the four-dword")
        self.w("# tiling.  A 64-bit immediate is the last two dwords, so the")
        self.w("# form that carries one has to be expressed here rather than")
        self.w("# on the tiling the other instructions use.")
        self.w("    b_sat         = (2,2)")
        self.w("    b_dsttype     = (4,7)")
        self.w("    b_dstty       = (4,7)")
        self.w("    b_src0type    = (8,11)")
        self.w("    b_src0immrf   = (14,14)")
        self.w("    b_dsths       = (16,17)")
        self.w("    b_dstrf       = (18,18)")
        for sz in (1, 2, 4, 8):
            self.w(f"    {'b_dsub%d' % sz:<14}= (19,23)")
        if "dst" in SUBREG_ODDBIT.get(self.fam, {}):
            self.w("    b_dsub1odd    = (19,23)")
            self.w("    b_dsublo      = (1,1)")
        for a in ("_grf", "_arf", "_v", "_arfv"):
            self.w(f"    {'b_dstreg' + a:<14}= (24,31)")
        self.w("    b_dstreg_hi   = (28,31)")
        self.w("    tb1_any       = (0,31)")
        self.w(";")
        self.w()
        self.w("define token tb2 (32)")
        self.w("    uip           = (0,31) signed")
        self.w("    i64hi         = (0,31)")
        self.w("    tb2_any       = (0,31)")
        self.w(";")
        self.w()
        self.w("define token tb3 (32)")
        self.w("    jip           = (0,31) signed")
        self.w("    i64lo         = (0,31)")
        self.w("    tb3_any       = (0,31)")
        self.w(";")
        self.w()
        self.compact_token()

    def compact_token(self):
        """The 64-bit compacted form, as one token.

        Compaction replaces the control and operand fields with small indices
        into per-platform tables.  Everything the renderer needs is inside this
        one 8-byte token, so each operand is again a self-contained sub-table.
        """
        if not self.cmp:
            self.w("# The compacted (64-bit) form is not decoded for this")
            self.w("# variant: no tables have been derived for it.  The token")
            self.w("# exists so the catch-all still consumes exactly eight")
            self.w("# bytes and the rest of the section stays in step.")
            self.w("define token tc (64)")
            self.w("    c_cmpt        = (29,29)")
            self.w("    c_any         = (0,63)")
            self.w(";")
            self.w()
            return
        if self.fam == "B":
            return self.compact_token_b()
        F = COMPACT_F
        self.w("define token tc (64)")
        for n in ("opcode", "dbg", "swsb", "ctrl", "cmpt", "dt", "src0idx", "src1idx"):
            lo, hi = F[n]
            self.w(f"    {'c_' + n:<14}= ({lo},{hi})")
        lo, hi = F["sub"]
        for pfx in ("d", "s0", "s1"):
            for sz in (1, 2, 4, 8):
                self.w(f"    {'c_%ssub%d' % (pfx, sz):<14}= ({lo},{hi})")
        for who in ("dst", "src0", "src1"):
            lo, hi = F[who + "reg"]
            for suf in ("_grf", "_arf", "_v", "_arfv"):
                self.w(f"    {'c_' + who + suf:<14}= ({lo},{hi})")
            self.w(f"    {'c_' + who + '_hi':<14}= ({lo+4},{hi})")
        lo, hi = F["imm"]
        self.w(f"    c_imms        = ({lo},{hi}) signed")
        self.w(f"    c_immu        = ({lo},{hi})")
        self.w(f"    c_immf        = ({lo},{hi})")
        self.w(f"    c_immv        = ({lo},{hi}) signed")
        self.w("    c_any         = (0,63)")
        self.w(";")
        self.w()

    # --------------------------------------------------------------- attach
    @staticmethod
    def wrap(items, per=8):
        return "\n".join("    " + " ".join(items[i : i + per]) for i in range(0, len(items), per))

    def attach(self):
        e = self.enc
        self.w("# Register names exactly as iga64 prints them.")
        self.w("attach names [ dstreg_grf src0reg_grf src1reg_grf ] [")
        self.w(self.wrap([f'"{n}"' for n in e["grfnames"]]))
        self.w("];")
        self.w()
        self.w("# The probe that produced these names had sub-register zero,")
        self.w('# so iga64 printed e.g. "acc0.0"; the sub-register is supplied')
        self.w('# separately here, and the trailing ".0" is trimmed off.')
        self.w("attach names [ dstreg_arf src0reg_arf src1reg_arf ] [")
        self.w(self.wrap([f'"{arf_name(n)}"' for n in e["arfnames"]]))
        self.w("];")
        self.w()
        self.w("# P-code storage.  The printed register name is exact; the")
        self.w("# modelled varnode is coarse -- several architecture-register")
        self.w("# sub-numbers share one, and a GRF is modelled by its first")
        self.w("# dword only, because the real register is 32 bytes wide and")
        self.w("# every operand is a strided region over it.")
        self.w("attach variables [ dstreg_v src0reg_v src1reg_v ] [")
        self.w(self.wrap([f"r{i % 128}" for i in range(256)]))
        self.w("];")
        self.w()
        NIB = {
            0: "null_reg",
            1: "a0",
            4: "ce0",
            5: "msg0",
            6: "null_reg",
            7: "sr0",
            8: "cr0",
            9: "n0",
            10: "null_reg",
            11: "tdr0",
            12: "tm0",
            13: "fc0",
            14: "null_reg",
            15: "dbg0",
        }
        av = []
        for i in range(256):
            hi, lo = i >> 4, i & 15
            av.append(f"acc{lo % 8}" if hi == 2 else (f"f{lo % 4}" if hi == 3 else NIB[hi]))
        self.w("attach variables [ dstarf_v src0arf_v src1arf_v ] [")
        self.w(self.wrap(av))
        self.w("];")
        self.w()
        self.w("attach names execsize [ " + " ".join(f'"{s}"' for s in e["execsize"]) + " ];")
        self.w("attach names execoff [ " + " ".join(f'"{s}"' for s in e["execoff"]) + " ];")
        self.w("attach names dsthstride [ " + " ".join(f'"{s}"' for s in e["dsthstride"]) + " ];")
        self.w()
        self.w("# Sub-register index is printed in units of the operand type,")
        self.w(f"# and the field itself counts {SUBREG_UNIT[self.fam]}-byte units,")
        self.w("# so the offset gets a name table per type size.")
        unit = SUBREG_UNIT[self.fam]
        for pfx in ("dst", "src0", "src1"):
            for sz in (1, 2, 4, 8):
                self.w(f"attach names {pfx}sub{sz} [ " + " ".join(f'".{(k * unit) // sz}"' for k in range(32)) + " ];")
        for pfx in SUBREG_ODDBIT.get(self.fam, {}):
            self.w(f"attach names {pfx}sub1odd [ " + " ".join(f'".{k * unit + 1}"' for k in range(32)) + " ];")
        self.w()

    # ------------------------------------------------------------ subtables
    def subtables(self):
        e, fam = self.enc, self.fam
        nflag = 1 << (bits(fam, "flagreg")[1] - bits(fam, "flagreg")[0] + 1)
        npred = 1 << (bits(fam, "predctrl")[1] - bits(fam, "predctrl")[0] + 1)
        self.w("# Write-enable / no-mask flag merged with the predicate, the way")
        self.w("# iga64 renders the pair.  Decomposed rather than enumerated over")
        self.w("# the cross product: the .sla decoder in Ghidra 12 fails to load a")
        self.w("# grammar much beyond a couple of thousand constructors, so tables")
        self.w("# are kept factored wherever the rendering allows it.")
        nopred = [pc for pc in range(npred) if not e["predpfx"]["0,0,0,%d" % pc]]
        haspred = [pc for pc in range(npred) if pc not in nopred]
        for inv in range(2):
            for fr in range(nflag):
                for pc in haspred:
                    body = e["predpfx"]["0,%d,%d,%d" % (inv, fr, pc)]
                    self.w(f'PredBody: "{body}" is predinv={inv} & flagreg={fr} ' f"& predctrl={pc} {{ }}")
        self.w(f'PredPfx: "" is maskctrl=0 & {orset("predctrl", nopred)} {{ }}')
        self.w(f'PredPfx: "(W)" is maskctrl=1 & {orset("predctrl", nopred)} {{ }}')
        self.w('PredPfx: "("^PredBody^")" is maskctrl=0 & PredBody { }')
        self.w('PredPfx: "(W&"^PredBody^")" is maskctrl=1 & PredBody { }')
        self.w()
        self.w('ExecInfo: "("^execsize^"|"^execoff^")" is execsize & execoff { }')
        self.w()
        self.w("# Conditional modifier, split from the flag register it writes")
        self.w("# because the two live in different dwords and SLEIGH cannot")
        self.w("# span a token boundary inside one sub-table.")
        for cm in range(16):
            s = e["condmod"]["0,%d" % cm]
            code = s.split(")")[0] + ")" if s else ""
            self.w(f'CondCode: "{code}" is condmod={cm} {{ }}' if code else f'CondCode: "" is condmod={cm} {{ }}')
        for fr in range(nflag):
            s = e["condmod"]["%d,1" % fr]
            name = s.split(")")[-1] if s else ""
            self.w(f'FlagSel: "{name}" is flagreg={fr} {{ }}')
        self.w()
        self.w('Sat: "" is sat=0 { }')
        self.w('Sat: "(sat)" is sat=1 { }')
        self.w()
        # Three source-modifier tables, not one: see OPMOD above.  Which one
        # an opcode uses is measured, not guessed, and an opcode the probe
        # could not settle keeps the arithmetic table it had.
        for tbl, fldname in (("Src0Mod", "src0mod"), ("Src1Mod", "src1mod")):
            for sfx, disps in (("", e["srcmod"]), ("B", BOOL_MOD), ("Z", NO_MOD)):
                for k, disp in enumerate(disps):
                    self.w(f'{tbl}{sfx}: "{disp}" is {fldname}={k} {{ }}')
        self.w()
        for tbl, fldname in (("DstType", "dsttype"), ("Src0Type", "src0type"), ("Src1Type", "src1type")):
            for v in range(16):
                t = TYPES.get(v)
                self.w(f'{tbl}: ":{t[0] if t else "???"}" is {fldname}={v} {{ }}')
        self.w()
        self.w("# Source region <vertical stride; width, horizontal stride>.")
        self.w("# Factored into the shapes iga64 actually prints rather than")
        self.w("# enumerated over 512 combinations per source.")
        for which in ("src0", "src1"):
            W = which.capitalize()
            vsb = bits(fam, which + "vstride")
            nv = 1 << (vsb[1] - vsb[0] + 1)
            tab = self.rgn[which]
            vsname, wname, hsname = {}, {}, {}
            for a in range(nv):
                m = re.match(r"^<(\d+);(\d+),(\d+)>$", tab["%d,0,0" % a])
                if m:
                    vsname[a] = m.group(1)
            for b in range(8):
                m = re.match(r"^<(\d+);(\d+),(\d+)>$", tab["0,%d,0" % b])
                if m:
                    wname[b] = m.group(2)
            for c in range(4):
                m = re.match(r"^<(\d+);(\d+),(\d+)>$", tab["0,0,%d" % c])
                if m:
                    hsname[c] = m.group(3)
            self.w(f"attach names {which}vstride_n [ " + " ".join(f'"{vsname.get(a, "?")}"' for a in range(nv)) + " ];")
            self.w(f"attach names {which}width_n [ " + " ".join(f'"{wname.get(b, "?")}"' for b in range(8)) + " ];")
            self.w(f"attach names {which}hstride_n [ " + " ".join(f'"{hsname.get(c, "?")}"' for c in range(4)) + " ];")
            shape = {}
            for a in range(nv):
                for b in range(8):
                    for c in range(4):
                        s0 = tab["%d,%d,%d" % (a, b, c)]
                        if (
                            a in vsname
                            and b in wname
                            and c in hsname
                            and s0 == "<%s;%s,%s>" % (vsname[a], wname[b], hsname[c])
                        ):
                            k = "A"
                        elif a in vsname and c in hsname and s0 == "<%s;%s>" % (vsname[a], hsname[c]):
                            k = "B"
                        elif b in wname and c in hsname and s0 == "<%s,%s>" % (wname[b], hsname[c]):
                            k = "C"
                        elif s0 == "<31;%s>" % hsname.get(c, "?"):
                            k = "D"
                        else:
                            k = "X"
                        shape.setdefault(k, set()).add((a, b))
            for k, disp in (
                ("A", f'"<"^{which}vstride_n^";"^{which}width_n^","' f'^{which}hstride_n^">"'),
                ("B", f'"<"^{which}vstride_n^";"^{which}hstride_n^">"'),
                ("C", f'"<"^{which}width_n^","^{which}hstride_n^">"'),
                ("D", f'"<31;"^{which}hstride_n^">"'),
            ):
                for a, b in sorted(shape.get(k, ())):
                    self.w(
                        f"{W}Rgn: {disp} is {which}vstride={a} & {which}width={b}"
                        f" & {which}vstride_n & {which}width_n & {which}hstride_n"
                        f" & {which}hstride {{ }}"
                    )
            # Encodings iga64 itself rejects: it prints the raw region bits back.
            # They cannot appear in code the hardware would run, so they render
            # as an explicit "unknown region" rather than a plausible number.
            for a, b in sorted(shape.get("X", ())):
                self.w(f'{W}Rgn: "<?>" is {which}vstride={a} & {which}width={b}' f" & {which}hstride {{ }}")
        self.w()
        self.w("# Destination operand: register, sub-register, stride, type and")
        self.w("# saturation, all inside token t1.")
        nosub = orset("dstreg_hi", ARF_NOSUB)
        withsub = orset("dstreg_hi", [n for n in range(16) if n not in ARF_NOSUB])
        odd = SUBREG_ODDBIT.get(fam, {})
        for sz in (1, 2, 4, 8):
            tc = orset("dsttype", SIZE_CLASS[sz])
            for fld, guard in self.sub_variants("dst", sz, odd):
                self.w(
                    f"DstOp: Sat^dstreg_grf^{fld}^dsthstride^DstType is "
                    f"Sat & dstaddr=0 & dstrf=1 & dstreg_grf & {fld} & {tc}"
                    f"{guard} & dsthstride & DstType & dstreg_v "
                    f"{{ export dstreg_v; }}"
                )
                self.w(
                    f"DstOp: Sat^dstreg_arf^{fld}^dsthstride^DstType is "
                    f"Sat & dstaddr=0 & dstrf=0 & {withsub} & dstreg_arf & "
                    f"{fld} & {tc}{guard} & dsthstride & DstType & dstarf_v "
                    f"{{ export dstarf_v; }}"
                )
            self.w(
                f"DstOp: Sat^dstreg_arf^dsthstride^DstType is "
                f"Sat & dstaddr=0 & dstrf=0 & {nosub} & dstreg_arf & {tc} & "
                f"dsthstride & DstType & dstarf_v {{ export dstarf_v; }}"
            )
        self.w()
        self.w("# Source operands, likewise self-contained.")
        # The modifier is concatenated by the parent rather than held here:
        # which of the three tables applies depends on the opcode, and these
        # bodies are shared by every opcode.  Folding it in would triple them.
        for which, rgn, typ in (
            ("src0", "Src0Rgn", "Src0Type"),
            ("src1", "Src1Rgn", "Src1Type"),
        ):
            W = which.capitalize()
            ns = orset(f"{which}reg_hi", ARF_NOSUB)
            ws = orset(f"{which}reg_hi", [n for n in range(16) if n not in ARF_NOSUB])
            for sz in (1, 2, 4, 8):
                tc = orset(f"{which}type", SIZE_CLASS[sz])
                for fld, guard in self.sub_variants(which, sz, odd):
                    self.w(
                        f"{W}Op: {which}reg_grf^{fld}^{rgn}^{typ} is "
                        f"{which}addr=0 & {which}rf=1 & "
                        f"{which}reg_grf & {fld} & {tc}{guard} & {rgn} & "
                        f"{typ} & {which}reg_v {{ export {which}reg_v; }}"
                    )
                    self.w(
                        f"{W}Op: {which}reg_arf^{fld}^{rgn}^{typ} is "
                        f"{which}addr=0 & {which}rf=0 & {ws} & "
                        f"{which}reg_arf & {fld} & {tc}{guard} & {rgn} & "
                        f"{typ} & {which}arf_v {{ export {which}arf_v; }}"
                    )
                self.w(
                    f"{W}Op: {which}reg_arf^{rgn}^{typ} is "
                    f"{which}addr=0 & {which}rf=0 & {ns} & "
                    f"{which}reg_arf & {tc} & {rgn} & {typ} & {which}arf_v "
                    f"{{ export {which}arf_v; }}"
                )
        self.w()
        self.w("# Immediate in the src1 slot.  iga64 prints unsigned integer")
        self.w("# immediates in hex and signed ones in signed decimal, at the")
        self.w("# width of the type; float immediates are compared against")
        self.w("# iga64 -Xprint-hex-floats, so both sides show the bit pattern.")
        for v in range(16):
            if v in IMM_UNDECODED:
                continue
            alias = IMM_ALIAS[v][0]
            self.w(
                f"Src1Imm: {alias}^Src1Type is src1type={v} & {alias} & Src1Type "
                f"& immval {{ export *[const]:4 immval; }}"
            )
        self.w()

    def compact_token_b(self):
        F = COMPACT_FB
        self.w("define token tc (64)")
        for n in ("opcode", "swsb", "ctrl", "cmpt", "src0idx", "dtlo", "dthi", "src1idx"):
            lo, hi = F[n]
            self.w(f"    {'c_' + n:<14}= ({lo},{hi})")
        lo, hi = F["sub"]
        for pfx in ("d", "s0"):
            for sz in (1, 2, 4, 8):
                self.w(f"    {'c_%ssub%d' % (pfx, sz):<14}= ({lo},{hi})")
        lo, hi = F["src1idx"]
        for sz in (1, 2, 4, 8):
            self.w(f"    {'c_s1sub%d' % sz:<14}= ({lo},{hi})")
        self.w(f"    c_s1mod       = ({lo},{hi})")
        self.w(f"    c_s1rgn       = ({lo},{hi})")
        for who in ("dst", "src0", "src1"):
            lo, hi = F[who + "reg"]
            for suf in ("_grf", "_arf", "_v", "_arfv"):
                self.w(f"    {'c_' + who + suf:<14}= ({lo},{hi})")
            self.w(f"    {'c_' + who + '_hi':<14}= ({lo+4},{hi})")
        lo, hi = F["imm"]
        self.w(f"    c_imms        = ({lo},{hi}) signed")
        self.w(f"    c_immu        = ({lo},{hi})")
        self.w(f"    c_immf        = ({lo},{hi})")
        self.w(f"    csbm0         = ({lo},{lo + 5})")
        self.w(f"    csbm0p        = ({lo},{lo + 5})")
        self.w(f"    csbm1         = ({lo + 6},{hi})")
        self.w(f"    csbm1p        = ({lo + 6},{hi})")
        self.w(f"    csbm1l        = ({lo + 6},{hi})")
        self.w("    c_any         = (0,63)")
        self.w(";")
        self.w()

    # ------------------------------------------------------- compacted form
    def compact(self):
        """Attach tables, operand sub-tables and constructors for the 64-bit
        compacted encoding.  Every table here was read back from iga64 by
        enumerating the corresponding index; see docs/ENCODING.md."""
        if not self.cmp:
            self.w("# No compacted tables derived for this variant.")
            self.w()
            return
        if self.fam == "B":
            return self.compact_b()
        c = self.cmp
        e = self.enc
        self.w("# " + "-" * 70)
        self.w("# Compacted (64-bit) form.")
        self.w("# " + "-" * 70)
        self.w("attach names [ c_dst_grf c_src0_grf c_src1_grf ] [")
        self.w(self.wrap([f'"{n}"' for n in e["grfnames"]]))
        self.w("];")
        self.w("attach names [ c_dst_arf c_src0_arf c_src1_arf ] [")
        self.w(self.wrap([f'"{arf_name(n)}"' for n in e["arfnames"]]))
        self.w("];")
        self.w("attach variables [ c_dst_v c_src0_v c_src1_v ] [")
        self.w(self.wrap([f"r{i % 128}" for i in range(256)]))
        self.w("];")
        av = self.arf_varnodes()
        self.w("attach variables [ c_dst_arfv c_src0_arfv c_src1_arfv ] [")
        self.w(self.wrap(av))
        self.w("];")
        self.w()
        self.w("# Sub-register index: the table expands to a byte offset per")
        self.w("# operand, which iga64 then prints in units of the operand type.")
        bo = c["subbytes"]
        for pfx, k in (("d", 0), ("s0", 1), ("s1", 2)):
            for sz in (1, 2, 4, 8):
                self.w(f"attach names c_{pfx}sub{sz} [ " + " ".join(f'".{bo[j][k] // sz}"' for j in range(32)) + " ];")
        self.w()
        self.w("# A compacted float immediate is the top twelve bits of the")
        self.w("# 32-bit pattern; SLEIGH cannot shift a field for display, so")
        self.w("# the shifted value is tabulated.")
        self.w("attach names c_immf [")
        self.w(self.wrap([f'"0x{(v << 20) & 0xFFFFFFFF:08X}"' for v in range(4096)], 6))
        self.w("];")
        self.w()
        # control index -> option prefix, execution size, conditional modifier,
        # destination region
        for name, key in (("CPfx", "pfx"), ("CExec", "ex"), ("CCond", "cond"), ("CCondZ", "cond")):
            for i, row in enumerate(c["ctrl"]):
                v = (row or {}).get(key, "") or ""
                if name == "CCondZ":
                    v = ""
                if name == "CPfx" and v:
                    v = f"({v})"
                self.w(f'{name}: "{v}" is c_ctrl={i} {{ }}')
        self.w("# The destination's horizontal stride comes out of the")
        self.w("# data-type index, not the control index.")
        for i, row in enumerate(c["dt"]):
            self.w(f'CDstRgn: "{(row or {}).get("dstrgn") or "<1>"}" is ' f"c_dt={i} {{ }}")
        self.w()
        # data-type index -> printed type per operand
        for name, key in (("CDstType", "dsttyp"), ("CSrc0Type", "s0typ"), ("CSrc1Type", "s1typ")):
            for i, row in enumerate(c["dt"]):
                t = (row or {}).get(key)
                self.w(f'{name}: "{":" + t if t else ":???"}" is c_dt={i} {{ }}')
        self.w()
        # source index -> modifier and region
        for name, tab, fld in (
            ("CSrc0Mod", "src0idx", "mod"),
            ("CSrc0Rgn", "src0idx", "rgn"),
            ("CSrc1Mod", "src1idx", "mod"),
            ("CSrc1Rgn", "src1idx", "rgn"),
        ):
            f = "c_src0idx" if "Src0" in name else "c_src1idx"
            for sfx in ("", "B", "Z") if fld == "mod" else ("",):
                for i, row in enumerate(c[tab]):
                    self.w(f'{name}{sfx}: "{remod((row or {}).get(fld, "") or "", sfx)}" is {f}={i} {{ }}')
        self.w()
        # operand bodies, grouped by (type size, register file)
        for who, key, regkey in (("dst", "dsttyp", "dstreg"), ("src0", "s0typ", "s0reg"), ("src1", "s1typ", "s1reg")):
            tbl = {"dst": "CDstBody", "src0": "CSrc0Body", "src1": "CSrc1Body"}[who]
            pfx = {"dst": "d", "src0": "s0", "src1": "s1"}[who]
            groups = {}
            for i, row in enumerate(c["dt"]):
                t = (row or {}).get(key)
                reg = (row or {}).get(regkey) or ""
                sz = TYPESIZE.get(t, 1)
                grf = bool(re.match(r"^r\d", reg)) if reg else True
                groups.setdefault((sz, grf), []).append(i)
            ns = orset(f"c_{who}_hi", ARF_NOSUB)
            ws = orset(f"c_{who}_hi", [n for n in range(16) if n not in ARF_NOSUB])
            for (sz, grf), dts in sorted(groups.items()):
                d = orset("c_dt", dts)
                if grf:
                    self.w(
                        f"{tbl}: c_{who}_grf^c_{pfx}sub{sz} is {d} & "
                        f"c_{who}_grf & c_{pfx}sub{sz} & c_{who}_v "
                        f"{{ export c_{who}_v; }}"
                    )
                else:
                    self.w(
                        f"{tbl}: c_{who}_arf^c_{pfx}sub{sz} is {d} & {ws} & "
                        f"c_{who}_arf & c_{pfx}sub{sz} & c_{who}_arfv "
                        f"{{ export c_{who}_arfv; }}"
                    )
                    self.w(
                        f"{tbl}: c_{who}_arf is {d} & {ns} & c_{who}_arf & " f"c_{who}_arfv {{ export c_{who}_arfv; }}"
                    )
        self.w()
        # immediates
        for tbl, key, slot in (("CImm", "imm", 2), ("CImm0", "imm1", 1)):
            for dts, rows in sorted(c[key].items(), key=lambda kv: int(kv[0])):
                t = self.imm_type(rows)
                if t is None:
                    continue
                alias = "c_immf" if t in IMM_FLOAT else "c_imms" if t in IMM_SIGNED else "c_immu"
                self.w(f'{tbl}: {alias}^":{t}" is c_dt={dts} & {alias} ' f"{{ export *[const]:4 {alias}; }}")
        self.w()

    def compact_b_offsets(self):
        """Byte offset per operand for each value of the compacted
        sub-register index, recovered from the narrowest typed data-type
        index that renders it."""
        c = self.cmp
        out = []
        for k, (tab, col, tkey) in enumerate((("sub", 0, "dsttyp"), ("sub", 1, "s0typ"), ("s1idx", 0, "s1typ"))):
            cand = []
            for d in range(32):
                row = c["dt"][d] or {}
                t = row.get(tkey)
                if t in TYPESIZE:
                    cand.append((TYPESIZE[t], d))
            cand.sort()
            vals = []
            for j in range(16):
                v = 0
                for sz, d in cand:
                    r = c[tab].get("%d,%d" % (d, j))
                    if r and r[col] is not None:
                        v = int(r[col]) * sz
                        break
                vals.append(v)
            out.append(vals)
        return out

    def compact_b(self):
        """Compacted form for Xe-HPC and Xe2.

        Same shape as the Gen12 / Xe-HPG one, with two differences: the
        data-type index is split around the compaction bit, and the
        sub-register of source 1 comes out of the source-1 index rather than
        the shared sub-register index.
        """
        c, e = self.cmp, self.enc
        self.w("# " + "-" * 70)
        self.w("# Compacted (64-bit) form.")
        self.w("# " + "-" * 70)
        self.w("attach names [ c_dst_grf c_src0_grf c_src1_grf ] [")
        self.w(self.wrap([f'"{n}"' for n in e["grfnames"]]))
        self.w("];")
        self.w("attach names [ c_dst_arf c_src0_arf c_src1_arf ] [")
        self.w(self.wrap([f'"{arf_name(n)}"' for n in e["arfnames"]]))
        self.w("];")
        self.w("attach variables [ c_dst_v c_src0_v c_src1_v ] [")
        self.w(self.wrap([f"r{i % 128}" for i in range(256)]))
        self.w("];")
        self.w("attach variables [ c_dst_arfv c_src0_arfv c_src1_arfv ] [")
        self.w(self.wrap(self.arf_varnodes()))
        self.w("];")
        self.w()
        self.w("# Sub-register index.  The index expands to a byte offset per")
        self.w("# operand; iga64 then prints it in units of the operand type.")
        self.w("# The offsets are recovered from the data-type index with the")
        self.w("# narrowest type available, which is the one that loses the")
        self.w("# fewest low bits to the division.")
        off = self.compact_b_offsets()
        for pfx, k in (("d", 0), ("s0", 1), ("s1", 2)):
            for sz in (1, 2, 4, 8):
                self.w(f"attach names c_{pfx}sub{sz} [ " + " ".join(f'".{off[k][j] // sz}"' for j in range(16)) + " ];")
        self.w()
        self.w("attach names c_immf [")
        self.w(self.wrap([f'"0x{(v << 20) & 0xFFFFFFFF:08X}"' for v in range(4096)], 6))
        self.w("];")
        self.w()
        for name, key in (("CPfx", "pfx"), ("CExec", "ex"), ("CCond", "cond"), ("CCondZ", "cond"), ("CSat", "dstmod")):
            for i, row in enumerate(c["ctrl"]):
                v = (row or {}).get(key, "") or ""
                if name == "CCondZ":
                    v = ""
                if name == "CPfx" and v:
                    v = f"({v})"
                self.w(f'{name}: "{v}" is c_ctrl={i} {{ }}')
        self.w("# On this family the destination's horizontal stride comes out")
        self.w("# of the data-type index, not the control index.")
        for i, row in enumerate(c["dt"]):
            self.w(f'CDstRgn: "{(row or {}).get("dstrgn") or "<1>"}" is ' f"{dtset([i])} {{ }}")
        self.w()
        for name, key in (("CDstType", "dsttyp"), ("CSrc0Type", "s0typ"), ("CSrc1Type", "s1typ")):
            for i, row in enumerate(c["dt"]):
                t = (row or {}).get(key)
                self.w(f'{name}: "{":" + t if t else ":???"}" is ' f"{dtset([i])} {{ }}")
        self.w()
        for name, fld in (("CSrc0Mod", "mod"), ("CSrc0Rgn", "rgn")):
            for sfx in ("", "B", "Z") if fld == "mod" else ("",):
                for i, row in enumerate(c["src0idx"]):
                    self.w(f'{name}{sfx}: "{remod((row or {}).get(fld, "") or "", sfx)}" is ' f"c_src0idx={i} {{ }}")
        # source-1 modifier and region come from the source-1 index; read them
        # from a data-type index whose source 1 is a register.
        ref = next((d for d in range(32) if c["s1idx"].get("%d,0" % d) and c["s1idx"]["%d,0" % d][2]), 0)
        for name, k, fld in (("CSrc1Mod", 1, "c_s1mod"), ("CSrc1Rgn", 2, "c_s1rgn")):
            for sfx in ("", "B", "Z") if k == 1 else ("",):
                for j in range(16):
                    row = c["s1idx"].get("%d,%d" % (ref, j))
                    self.w(f'{name}{sfx}: "{remod((row[k] if row else "") or "", sfx)}" is ' f"{fld}={j} {{ }}")
        self.w()
        for who, key, regkey, pfx, tbl in (
            ("dst", "dsttyp", "dstreg", "d", "CDstBody"),
            ("src0", "s0typ", "s0reg", "s0", "CSrc0Body"),
            ("src1", "s1typ", "s1reg", "s1", "CSrc1Body"),
        ):
            ns = orset(f"c_{who}_hi", ARF_NOSUB)
            ws = orset(f"c_{who}_hi", [n for n in range(16) if n not in ARF_NOSUB])
            for d in range(32):
                row = c["dt"][d] or {}
                reg = row.get(regkey) or ""
                grf = bool(re.match(r"^r\d", reg)) if reg else True
                dd = dtset([d])
                sz = TYPESIZE.get(row.get(key), 1)
                if grf:
                    self.w(
                        f"{tbl}: c_{who}_grf^c_{pfx}sub{sz} is {dd} & "
                        f"c_{who}_grf & c_{pfx}sub{sz} & c_{who}_v "
                        f"{{ export c_{who}_v; }}"
                    )
                else:
                    self.w(
                        f"{tbl}: c_{who}_arf^c_{pfx}sub{sz} is {dd} & {ws} & "
                        f"c_{who}_arf & c_{pfx}sub{sz} & c_{who}_arfv "
                        f"{{ export c_{who}_arfv; }}"
                    )
                    self.w(
                        f"{tbl}: c_{who}_arf is {dd} & {ns} & c_{who}_arf & " f"c_{who}_arfv {{ export c_{who}_arfv; }}"
                    )
        self.w()
        for tbl, key in (("CImm", "imm"), ("CImm0", "imm1")):
            for ds, rows in sorted(c[key].items(), key=lambda kv: int(kv[0])):
                t = self.imm_type(rows)
                if t is None:
                    continue
                alias = "c_immf" if t in IMM_FLOAT else "c_imms" if t in IMM_SIGNED else "c_immu"
                self.w(f'{tbl}: {alias}^":{t}" is {dtset([int(ds)])} & {alias} ' f"{{ export *[const]:4 {alias}; }}")
        self.w()

    @staticmethod
    def imm_type(rows):
        for _v, txt in rows:
            if txt and ":" in txt:
                return txt.rsplit(":", 1)[1]
        return None

    @staticmethod
    def arf_varnodes():
        NIB = {
            0: "null_reg",
            1: "a0",
            4: "ce0",
            5: "msg0",
            6: "null_reg",
            7: "sr0",
            8: "cr0",
            9: "n0",
            10: "null_reg",
            11: "tdr0",
            12: "tm0",
            13: "fc0",
            14: "null_reg",
            15: "dbg0",
        }
        out = []
        for i in range(256):
            hi, lo = i >> 4, i & 15
            out.append(f"acc{lo % 8}" if hi == 2 else (f"f{lo % 4}" if hi == 3 else NIB[hi]))
        return out

    def compact_instructions(self):
        if not self.cmp:
            return
        c = self.cmp
        # An index is an "immediate" index only if the immediate sub-table
        # really has a constructor for it: c["imm"] also holds indices whose
        # probe produced no printable type, and treating those as immediates
        # left them matched by a head whose operand could not resolve -- which
        # halts the decode of the section, because SLEIGH does not backtrack.
        immset = sorted(int(k) for k, rows in c["imm"].items() if self.imm_type(rows) is not None)
        imm0set = sorted(int(k) for k, rows in c["imm1"].items() if self.imm_type(rows) is not None)
        regset = [i for i in range(32) if i not in immset]
        src0regset = [i for i in range(32) if i not in imm0set]
        sel = dtset if self.fam == "B" else (lambda v: orset("c_dt", v))
        sat = "CSat^" if self.fam == "B" else ""
        satp = " & CSat" if self.fam == "B" else ""
        self.w("# Compacted constructors.  The conditional modifier and the flag")
        self.w("# register both come out of the control index here, so unlike the")
        self.w("# 128-bit form there is no second variant per opcode.  Which")
        self.w("# source-modifier and conditional-modifier tables an opcode reads")
        self.w("# those indices through is per-opcode, exactly as in the 128-bit")
        self.w("# form -- the compacted word expands to it.")
        for op, mn in self.ops_of("b1"):
            cc, s0m = self.ccond(op), self.smod(op, "src0", True)
            self.w(
                f':"{mn}" CPfx CExec {cc} {sat}CDstBody^CDstRgn^CDstType, '
                f"{s0m}^CSrc0Body^CSrc0Rgn^CSrc0Type is "
                f"c_opcode=0x{op:02x} & c_cmpt=1 & {sel(src0regset)}"
                f" & CPfx & CExec & {cc}{satp} & CDstBody & CDstRgn & "
                f"CDstType & {s0m} & CSrc0Body & CSrc0Rgn & CSrc0Type "
                f"{{ CDstBody = CSrc0Body; }}"
            )
            if imm0set:
                self.w(
                    f':"{mn}" CPfx CExec {cc} {sat}CDstBody^CDstRgn^CDstType, '
                    f"CImm0 is c_opcode=0x{op:02x} & c_cmpt=1 & "
                    f"{sel(imm0set)} & CPfx & CExec & "
                    f"{cc}{satp} & CDstBody & CDstRgn & CDstType & CImm0 "
                    f"{{ CDstBody = CImm0; }}"
                )
        for op, mn in self.ops_of("b2"):
            cc = self.ccond(op)
            s0m, s1m = self.smod(op, "src0", True), self.smod(op, "src1", True)
            self.w(
                f':"{mn}" CPfx CExec {cc} {sat}CDstBody^CDstRgn^CDstType, '
                f"{s0m}^CSrc0Body^CSrc0Rgn^CSrc0Type, "
                f"{s1m}^CSrc1Body^CSrc1Rgn^CSrc1Type is "
                f"c_opcode=0x{op:02x} & c_cmpt=1 & {sel(regset)}"
                f" & CPfx & CExec & {cc}{satp} & CDstBody & CDstRgn & "
                f"CDstType & {s0m} & CSrc0Body & CSrc0Rgn & CSrc0Type & "
                f"{s1m} & CSrc1Body & CSrc1Rgn & CSrc1Type "
                f"{{ CDstBody = EuAlu2(CSrc0Body, CSrc1Body); }}"
            )
            self.w(
                f':"{mn}" CPfx CExec {cc} {sat}CDstBody^CDstRgn^CDstType, '
                f"{s0m}^CSrc0Body^CSrc0Rgn^CSrc0Type, CImm is "
                f"c_opcode=0x{op:02x} & c_cmpt=1 & {sel(immset)} & CPfx & "
                f"CExec & {cc}{satp} & "
                f"CDstBody & CDstRgn & CDstType & {s0m} & CSrc0Body & "
                f"CSrc0Rgn & CSrc0Type & CImm "
                f"{{ CDstBody = EuAlu2(CSrc0Body, CImm); }}"
            )
        for op, mn in self.ops_of("nullary"):
            body = "{ EuIllegal(); }" if mn == "illegal" else "{ }"
            self.w(f':"{mn}" is c_opcode=0x{op:02x} & c_cmpt=1 & c_any {body}')
        if self.sync:
            nop = [i for i, t in enumerate(self.sync) if re.sub(r"^\([^)]*\)\s*", "", t).startswith("sync.nop")]
            arf = [
                d for d in range(32) if (c["dt"][d] or {}).get("s0reg") and not re.match(r"^r\d", c["dt"][d]["s0reg"])
            ]
            if nop and arf:
                self.w("# Compacted sync: the sub-function comes out of the")
                self.w("# control-index expansion, so the indices that mean")
                self.w("# `nop` were enumerated against iga64.")
                sel = dtset if self.fam == "B" else (lambda v: orset("c_dt", v))
                self.w(
                    f':"sync.nop" CPfx CSrc0Body is c_opcode=0x01 & c_cmpt=1 & '
                    f"{orset('c_ctrl', nop)} & {sel(arf)} & CPfx & CSrc0Body "
                    f"{{ }}"
                )
        self.w()

    @staticmethod
    def sub_variants(which, sz, odd):
        """(field, extra pattern) pairs covering a sub-register display.

        On the family that keeps the odd byte of the offset in a separate bit,
        a byte-typed operand needs one variant per value of that bit; wider
        types divide the odd byte away, so one variant covers them.
        """
        if sz != 1 or which not in odd:
            return [(f"{which}sub{sz}", "")]
        return [(f"{which}sub1", f" & {which}sublo=0"), (f"{which}sub1odd", f" & {which}sublo=1")]

    def dst64(self):
        """The destination operand on the four-dword tiling.

        Same rendering as DstOp; it exists separately only because a 64-bit
        immediate forces the instruction onto a tiling DstOp's fields do not
        sit in.
        """
        e = self.enc
        unit = SUBREG_UNIT[self.fam]
        self.w("attach names [ b_dstreg_grf ] [")
        self.w(self.wrap([f'"{n}"' for n in e["grfnames"]]))
        self.w("];")
        self.w("attach names [ b_dstreg_arf ] [")
        self.w(self.wrap([f'"{arf_name(n)}"' for n in e["arfnames"]]))
        self.w("];")
        self.w("attach variables [ b_dstreg_v ] [")
        self.w(self.wrap([f"r{i % 128}" for i in range(256)]))
        self.w("];")
        self.w("attach variables [ b_dstreg_arfv ] [")
        self.w(self.wrap(self.arf_varnodes()))
        self.w("];")
        self.w("attach names b_dsths [ " + " ".join(f'"{s}"' for s in e["dsthstride"]) + " ];")
        for sz in (1, 2, 4, 8):
            self.w(f"attach names b_dsub{sz} [ " + " ".join(f'".{(k * unit) // sz}"' for k in range(32)) + " ];")
        if "dst" in SUBREG_ODDBIT.get(self.fam, {}):
            self.w("attach names b_dsub1odd [ " + " ".join(f'".{k * unit + 1}"' for k in range(32)) + " ];")
        self.w(
            "attach names b_dsttype [ "
            + " ".join(f'":{TYPES[v][0] if v in TYPES else "???"}"' for v in range(16))
            + " ];"
        )
        self.w('B64Sat: "" is b_sat=0 { }')
        self.w('B64Sat: "(sat)" is b_sat=1 { }')
        nosub = orset("b_dstreg_hi", ARF_NOSUB)
        withsub = orset("b_dstreg_hi", [n for n in range(16) if n not in ARF_NOSUB])
        odd = SUBREG_ODDBIT.get(self.fam, {})
        for sz in (1, 2, 4, 8):
            tc = orset("b_dstty", SIZE_CLASS[sz])
            variants = (
                [(f"b_dsub{sz}", "")]
                if (sz != 1 or "dst" not in odd)
                else [("b_dsub1", " & b_dsublo=0"), ("b_dsub1odd", " & b_dsublo=1")]
            )
            for fld, guard in variants:
                self.w(
                    f"Dst64: B64Sat^b_dstreg_grf^{fld}^b_dsths^b_dsttype is "
                    f"B64Sat & b_dstrf=1 & b_dstreg_grf & {fld} & {tc}"
                    f"{guard} & b_dsths & b_dsttype & b_dstreg_v "
                    f"{{ export b_dstreg_v; }}"
                )
                self.w(
                    f"Dst64: B64Sat^b_dstreg_arf^{fld}^b_dsths^b_dsttype is "
                    f"B64Sat & b_dstrf=0 & {withsub} & b_dstreg_arf & "
                    f"{fld} & {tc}{guard} & b_dsths & b_dsttype & "
                    f"b_dstreg_arfv {{ export b_dstreg_arfv; }}"
                )
            self.w(
                f"Dst64: B64Sat^b_dstreg_arf^b_dsths^b_dsttype is B64Sat & "
                f"b_dstrf=0 & {nosub} & b_dstreg_arf & {tc} & b_dsths & "
                f"b_dsttype & b_dstreg_arfv {{ export b_dstreg_arfv; }}"
            )
        self.w()

    # --------------------------------------------------------------- opcodes
    def opmap(self):
        m = dict(OPCODES)
        m.update(PLATFORM_EXTRA.get(self.plat, {}))
        return m

    def opset(self, shape):
        ops = [o for o, (_n, s) in sorted(self.opmap().items()) if s == shape]
        return orset("opcode", [f"0x{o:02x}" for o in ops])

    def ops_of(self, shape):
        ops = [(o, n) for o, (n, s) in sorted(self.opmap().items()) if s == shape]
        lim = os.environ.get("GEN_OPLIMIT")
        return ops[: int(lim)] if lim else ops

    def cond_variants(self, op, cn, cs):
        """The (condmod constraint, renders a code) variants this opcode needs."""
        if opmod_kind(self.plat, "condmod", op) == "Z":
            return ((orset("condmod", list(range(16))), False),)
        return ((cn, False), (cs, True))

    def ccond(self, op):
        """The conditional-modifier sub-table this opcode reads that index with."""
        return "CCondZ" if opmod_kind(self.plat, "condmod", op) == "Z" else "CCond"

    def smod(self, op, which, compact=False):
        """The source-modifier sub-table this opcode reads that field with."""
        k = opmod_kind(self.plat, which + "mod", op)
        return ("C" if compact else "") + which.capitalize() + "Mod" + k

    # ---------------------------------------------------------- instructions
    def instructions(self):
        cn, cs = orset("condmod", COND_NONE), orset("condmod", COND_SOME)
        imm_groups = {}
        for v, (alias, _t) in IMM_ALIAS.items():
            if v in IMM_UNDECODED:
                continue
            imm_groups.setdefault(alias, []).append(v)
        self.w("# One- and two-source basic forms.  There are two constructors")
        self.w("# per opcode because of the conditional modifier: iga64 prints")
        self.w("# the flag register it writes only when one is set, and the flag")
        self.w("# register and the modifier are encoded in different tokens, so")
        self.w("# a sub-table cannot decide between them.  An opcode that reads")
        self.w("# the field as something other than a conditional modifier --")
        self.w("# iga64 prints nothing for any of its sixteen values -- gets one")
        self.w("# constructor covering all of them instead.")
        for op, mn in self.ops_of("b1"):
            s0m = self.smod(op, "src0")
            for cmset, cmpat in self.cond_variants(op, cn, cs):
                cd = " CondCode^FlagSel" if cmpat else ""
                self.w(
                    f':"{mn}" PredPfx ExecInfo{cd} DstOp, {s0m}^Src0Op is '
                    f"opcode=0x{op:02x} & PredPfx & ExecInfo & cmptctrl=0" + (" & FlagSel" if cmpat else "") + " ; "
                    f"DstOp & {s0m} & Src0Op & src0immrf=0 ; "
                    f"{cmset}"
                    + (" & CondCode" if cmpat else "")
                    + " & t2_any "  # noqa: F541  -- implicitly concatenated with the braces-only f-string below
                    f"{{ DstOp = Src0Op; }}"
                )
                # The immediate sits in the src1 slot of the word but iga64
                # prints it with src0's type, which lives in a different token,
                # so the field alias has to be picked in the parent.
                for alias, tvals in sorted(imm_groups.items()):
                    self.w(
                        f':"{mn}" PredPfx ExecInfo{cd} DstOp, {alias}^Src0Type is '
                        f"opcode=0x{op:02x} & PredPfx & ExecInfo & cmptctrl=0" + (" & FlagSel" if cmpat else "") + " ; "
                        f"DstOp & src0immrf=1 & {orset('src0type', tvals)} "
                        f"& Src0Type ; "
                        f"{cmset}" + (" & CondCode" if cmpat else "") + f" & {alias} & immval "
                        f"{{ local v:4 = immval; DstOp = v; }}"
                    )
        for op, mn in self.ops_of("b2"):
            s0m, s1m = self.smod(op, "src0"), self.smod(op, "src1")
            for cmset, cmpat in self.cond_variants(op, cn, cs):
                cd = " CondCode^FlagSel" if cmpat else ""
                self.w(
                    f':"{mn}" PredPfx ExecInfo{cd} DstOp, {s0m}^Src0Op, {s1m}^Src1Op is '
                    f"opcode=0x{op:02x} & PredPfx & ExecInfo & cmptctrl=0" + (" & FlagSel" if cmpat else "") + " ; "
                    f"DstOp & {s0m} & Src0Op & src0immrf=0 & src1immrf=0 ; "
                    f"{cmset}" + (" & CondCode" if cmpat else "") + f" & {s1m} & Src1Op "
                    f"{{ DstOp = EuAlu2(Src0Op, Src1Op); }}"
                )
                # The type has to be constrained HERE, not left to Src1Imm.
                # Src1Imm has no constructor for the 64-bit types, and SLEIGH
                # does not backtrack: a head that matches and then fails to
                # resolve an operand halts the decode of the rest of the
                # section.  Fuzzing the shipped grammar with random words hit
                # this on every two-source opcode.
                self.w(
                    f':"{mn}" PredPfx ExecInfo{cd} DstOp, {s0m}^Src0Op, Src1Imm is '
                    f"opcode=0x{op:02x} & PredPfx & ExecInfo & cmptctrl=0" + (" & FlagSel" if cmpat else "") + " ; "
                    f"DstOp & {s0m} & Src0Op & src0immrf=0 & src1immrf=1 ; "
                    f"{cmset}" + (" & CondCode" if cmpat else "") + f" & {orset('src1type', S1IMM_TYPES)} & Src1Imm "
                    f"{{ DstOp = EuAlu2(Src0Op, Src1Imm); }}"
                )
        self.w()
        self.w("# 64-bit immediates.  The literal is the last two dwords, with")
        self.w("# the HIGH half first -- the same order the branch forms put")
        self.w("# their targets in -- so no token of this tiling holds it and")
        self.w("# it is reassembled in the disassembly action.  Only the types")
        self.w("# iga64 prints in hex are covered: a :q immediate it prints in")
        self.w("# signed decimal, and the reassembled value has no signedness")
        self.w("# to carry that, so :q is left to the catch-all.")
        self.dst64()
        for op, mn in self.ops_of("b1"):
            for tv in sorted(IMM64_TYPES):
                t = TYPES[tv][0]
                self.w(
                    f':"{mn}" PredPfx ExecInfo Dst64, imm64^":{t}" is '
                    f"opcode=0x{op:02x} & PredPfx & ExecInfo & cmptctrl=0 ; "
                    f"Dst64 & b_src0immrf=1 & b_src0type={tv} ; i64hi ; "
                    f"i64lo [ imm64 = (i64hi << 32) + i64lo; ] "
                    f"{{ local v:8 = imm64; Dst64 = v:4; }}"
                )
        self.w()
        self.w("# Branches.  The target is an offset from the start of the")
        self.w("# instruction; Ghidra prints the resolved address where iga64")
        self.w("# prints a label naming the same offset.")
        self.w('BrCtl: "" is brctl=0 { }')
        self.w('BrCtl: ".b" is brctl=1 { }')
        self.w("Jip: reloc is jip [ reloc = inst_start + jip; ] " "{ export *:8 reloc; }")
        self.w("Uip: reloc is uip [ reloc = inst_start + uip; ] " "{ export *:8 reloc; }")
        for op, mn in sorted(BRANCH2.items()):
            self.w(
                f':"{mn}"^BrCtl PredPfx ExecInfo Jip, Uip is opcode=0x{op:02x} & '
                f"cmptctrl=0 & PredPfx & ExecInfo ; BrCtl ; Uip ; Jip "
                f"{{ local taken:1 = EuBranchTaken(); if (taken) goto Jip; }}"
            )
        for op, mn in sorted(BRANCH1.items()):
            self.w(
                f':"{mn}" PredPfx ExecInfo Jip is opcode=0x{op:02x} & '
                f"cmptctrl=0 & PredPfx & ExecInfo ; tb1_any ; tb2_any ; Jip "
                f"{{ local taken:1 = EuBranchTaken(); if (taken) goto Jip; }}"
            )
        for op, mn in sorted(BRANCH_NOEXEC.items()):
            self.w(
                f':"{mn}" PredPfx Jip is opcode=0x{op:02x} & '
                f"cmptctrl=0 & PredPfx ; tb1_any ; tb2_any ; Jip "
                f"{{ local taken:1 = EuBranchTaken(); if (taken) goto Jip; }}"
            )
        self.w()
        self.w("# Extended-math pipe.  Same shape as the basic form, with the")
        self.w("# sub-function in the conditional-modifier field.")
        m0, m1 = self.smod(0x38, "src0"), self.smod(0x38, "src1")
        for fn, mn in sorted(MATH1.items()):
            for c0 in (1, 2, 4, 8):
                t0 = orset("src0type", SIZE_CLASS[c0])
                self.w(
                    f':"math.{mn}" PredPfx ExecInfo DstOp, {m0}^Src0Op is '
                    f"opcode=0x38 & PredPfx & ExecInfo & cmptctrl=0 ; "
                    f"DstOp & {m0} & Src0Op & src0immrf=0 & {t0} ; "
                    f"condmod={fn} & t2_any {{ DstOp = MathOp(Src0Op); }}"
                )
        for fn, mn in sorted(MATH2.items()):
            self.w(
                f':"math.{mn}" PredPfx ExecInfo DstOp, {m0}^Src0Op, {m1}^Src1Op is '
                f"opcode=0x38 & PredPfx & ExecInfo & cmptctrl=0 ; "
                f"DstOp & {m0} & Src0Op & src0immrf=0 & src1immrf=0 ; "
                f"condmod={fn} & {m1} & Src1Op {{ DstOp = MathOp(Src0Op, Src1Op); }}"
            )
        self.w()
        self.w("# sync.  iga64 prints no execution size for it, and its single")
        self.w("# operand is a bare register name with no region or type.")
        self.w("Src0Bare: src0reg_grf is src0rf=1 & src0reg_grf { }")
        self.w("Src0Bare: src0reg_arf is src0rf=0 & src0reg_arf { }")
        self.w(
            f':"sync.nop" PredPfx Src0Bare is opcode=0x01 & cmptctrl=0 & '
            f"PredPfx ; Src0Bare & src0immrf=0 ; condmod={SYNC_NOP} & t2_any "
            f"{{ }}"
        )
        self.w(
            f':"sync.bar" PredPfx i32h is opcode=0x01 & cmptctrl=0 & PredPfx ; '
            f"src0immrf=1 ; condmod={SYNC_BAR} & i32h "
            f"{{ local b:4 = i32h; SyncBarrier(b); }}"
        )
        self.w(
            f':"sync.bar" PredPfx Src0Bare is opcode=0x01 & cmptctrl=0 & '
            f"PredPfx ; Src0Bare & src0immrf=0 ; condmod={SYNC_BAR} & t2_any "
            f"{{ SyncBarrier(0:4); }}"
        )
        self.w()
        self.w("# Operand-less forms.")
        for op, mn in self.ops_of("nullary"):
            body = "{ EuIllegal(); }" if mn == "illegal" else "{ }"
            self.w(f':"{mn}" is opcode=0x{op:02x} & cmptctrl=0 ; t1_any ; ' f"t2_any {body}")
        self.w()
        self.w("# Catch-all.  Anything this grammar cannot yet render lands here")
        self.w("# with the right *length*, so the linear decode of the rest of")
        self.w("# the section stays in step instead of silently desynchronising,")
        self.w("# and the reader is told the operands are not shown rather than")
        self.w("# shown something wrong.")
        self.w(':"(undecoded.128)" is cmptctrl=0 & t0_any ; t1_any ; t2_any ' "{ EuUndecoded(); }")
        self.w(':"(undecoded.64)" is c_cmpt=1 & c_any { EuUndecoded(); }')
        self.w()

    # ------------------------------------------------- three-source form
    def three_tokens(self):
        """Tokens u1 and u2, the retiling the three-source form needs.

        The two-source tiling (t0 / t1 / t2) splits the word after byte 10,
        which lands in the middle of source 1: its type is in one token and its
        register in the next, and a SLEIGH sub-table cannot span a token
        boundary.  Bits 32..79 and 80..127 keep each of the four operands
        whole.  The one thing that does not fit is the shared type-selector bit
        [39]: sources 1 and 2 keep their three type bits in u2 while the
        selector is in u1, so the selector is decided in the parent constructor
        and those two operands have one sub-table per value of it.
        """
        F = THREE_F

        def emit(tokname, base, names, extra=()):
            self.w(f"define token {tokname} (48)")
            for n in names:
                lo, hi = F[n]
                self.w(f"    {'u3_' + n:<14}= ({lo - base},{hi - base})")
            for line in extra:
                self.w(line)
            self.w(f"    {tokname}_any      = (0,47)")
            self.w(";")
            self.w()

        lo, hi = F["dsub"]
        dsub = [f"    {'u3_dsub%d' % sz:<14}= ({lo-32},{hi-32})" for sz in (1, 2, 4, 8)]
        lo, hi = F["s0sub"]
        s0sub = [f"    {'u3_s0sub%d' % sz:<14}= ({lo-32},{hi-32})" for sz in (1, 2, 4, 8)]
        lo, hi = F["dreg"]
        dreg = [f"    {'u3_dreg' + a:<14}= ({lo-32},{hi-32})" for a in ("_grf", "_arf", "_v", "_arfv")]
        dreg.append(f"    {'u3_dreg_hi':<14}= ({lo-32+4},{hi-32})")
        lo, hi = F["s0reg"]
        s0reg = [f"    {'u3_s0reg' + a:<14}= ({lo-32},{hi-32})" for a in ("_grf", "_arf", "_v", "_arfv")]
        s0reg.append(f"    {'u3_s0reg_hi':<14}= ({lo-32+4},{hi-32})")
        lo, hi = F["imm0"]
        imm0 = [
            f"    u3_i0h16      = ({lo-32},{hi-32})",
            f"    u3_i0d16      = ({lo-32},{hi-32}) signed dec",
            f"    u3_i0h8       = ({lo-32},{lo-32+7})",
        ]
        lo, hi = F["s0hs"]
        dlo, dhi = F["dty"]
        slo, shi = F["s0ty"]
        emit(
            "u1",
            32,
            [
                "sat",
                "s0vlo",
                "dty",
                "tsel",
                "s0ty",
                "s0t3",
                "s0vhi",
                "s0mod",
                "s0imm",
                "s2imm",
                "dhs",
                "drf",
                "s0hs",
                "s0rf",
            ],
            dsub
            + s0sub
            + dreg
            + s0reg
            + imm0
            + [
                "    u3_dhs_n      = (16,16)",
                f"    u3_s0hs_n     = ({lo-32},{hi-32})",
                f"    u3_dtyn       = ({dlo-32},{dhi-32})",
                f"    u3_s0tyn      = ({slo-32},{shi-32})",
            ],
        )

        lo, hi = F["s1sub"]
        s1sub = [f"    {'u3_s1sub%d' % sz:<14}= ({lo-80},{hi-80})" for sz in (1, 2, 4, 8)]
        lo, hi = F["s2sub"]
        s2sub = [f"    {'u3_s2sub%d' % sz:<14}= ({lo-80},{hi-80})" for sz in (1, 2, 4, 8)]
        extra = s1sub + s2sub
        for who in ("s1", "s2"):
            lo, hi = F[who + "reg"]
            for a in ("_grf", "_arf", "_v", "_arfv"):
                extra.append(f"    {'u3_' + who + 'reg' + a:<14}= ({lo-80},{hi-80})")
            extra.append(f"    {'u3_%sreg_hi' % who:<14}= ({lo-80+4},{hi-80})")
        lo, hi = F["imm2"]
        extra += [
            f"    u3_i2h16      = ({lo-80},{hi-80})",
            f"    u3_i2d16      = ({lo-80},{hi-80}) signed dec",
            f"    u3_i2h8       = ({lo-80},{lo-80+7})",
        ]
        for who in ("s1", "s2"):
            lo, hi = F[who + "t3"]
            extra.append(f"    {'u3_%st3i' % who:<14}= ({lo-80},{hi-80})")
            extra.append(f"    {'u3_%st3f' % who:<14}= ({lo-80},{hi-80})")
            lo, hi = F[who + "hs"]
            extra.append(f"    {'u3_%shs_n' % who:<14}= ({lo-80},{hi-80})")
        extra.append("    u3_s2hs_r     = (32,33)")
        emit(
            "u2",
            80,
            [
                "s2t3",
                "s1vlo",
                "s2mod",
                "bfnlo",
                "s1mod",
                "s1t3",
                "s1vhi",
                "cond",
                "bfnhi",
                "s1hs",
                "s1rf",
                "s2hs",
                "s2rf",
            ],
            extra,
        )
        self.w()

    def three_types(self):
        return T3_TYPES[self.fam]

    def t3_name(self, code):
        t = self.three_types().get(code)
        return t[0] if t else "???"

    def t3_size(self, code):
        t = self.three_types().get(code)
        return t[1] if t else 1

    def t3_sizeclass(self):
        out = {1: [], 2: [], 4: [], 8: []}
        for v in range(16):
            out[self.t3_size(v)].append(v)
        return out

    def t3_subbytes(self, who, k):
        """Byte offset the sub-register field value k selects."""
        if who == "dst" and self.plat == "12p1":
            # Gen12's three-source destination uses only the top two bits of
            # the field, in 8-byte units.  Measured, not assumed: for :ub the
            # printed offset steps 0, 8, 16, 24 in blocks of eight field
            # values, where every other operand steps one byte at a time.
            return (k >> 3) * 8
        return k * SUBREG_UNIT[self.fam]

    def three_attach(self):
        e = self.enc
        self.w("# " + "-" * 70)
        self.w("# Three-source form (mad / add3 / bfn / csel).")
        self.w("# " + "-" * 70)
        self.w("attach names [ u3_dreg_grf u3_s0reg_grf u3_s1reg_grf " "u3_s2reg_grf ] [")
        self.w(self.wrap([f'"{n}"' for n in e["grfnames"]]))
        self.w("];")
        self.w("attach names [ u3_dreg_arf u3_s0reg_arf u3_s1reg_arf " "u3_s2reg_arf ] [")
        self.w(self.wrap([f'"{arf_name(n)}"' for n in e["arfnames"]]))
        self.w("];")
        self.w("attach variables [ u3_dreg_v u3_s0reg_v u3_s1reg_v " "u3_s2reg_v ] [")
        self.w(self.wrap([f"r{i % 128}" for i in range(256)]))
        self.w("];")
        self.w("attach variables [ u3_dreg_arfv u3_s0reg_arfv u3_s1reg_arfv " "u3_s2reg_arfv ] [")
        self.w(self.wrap(self.arf_varnodes()))
        self.w("];")
        self.w()
        self.w("# The destination type is the shared selector bit [39] and the")
        self.w("# destination's own three bits, adjacent and in that order, so")
        self.w("# the four-bit field IS the type code.  Source 0 has the same")
        self.w("# two pieces the other way round, hence the permuted table.")
        self.w("attach names u3_dtyn [ " + " ".join(f'":{self.t3_name(v)}"' for v in range(16)) + " ];")
        self.w(
            "attach names u3_s0tyn [ "
            + " ".join(f'":{self.t3_name(((v & 1) << 3) | (v >> 1))}"' for v in range(16))
            + " ];"
        )
        self.w("# Sources 1 and 2 keep their three type bits in the other")
        self.w("# token from the selector, so each has an integer and a float")
        self.w("# table and the parent constructor picks between them.")
        for who in ("s1", "s2"):
            self.w(f"attach names u3_{who}t3i [ " + " ".join(f'":{self.t3_name(v)}"' for v in range(8)) + " ];")
            self.w(f"attach names u3_{who}t3f [ " + " ".join(f'":{self.t3_name(8 + v)}"' for v in range(8)) + " ];")
        self.w()
        self.w('attach names u3_dhs_n [ "<1>" "<2>" ];')
        for who in ("s0", "s1", "s2"):
            self.w(f"attach names u3_{who}hs_n [ " + " ".join(f'"{h}"' for h in T3_HSTRIDE) + " ];")
        self.w("attach names u3_s2hs_r [ " + " ".join(f'"<{h}>"' for h in T3_HSTRIDE) + " ];")
        self.w()
        self.w("# Sub-register offsets, in units of the operand type.")
        for who, pfx in (("dst", "d"), ("src0", "s0"), ("src1", "s1"), ("src2", "s2")):
            for sz in (1, 2, 4, 8):
                self.w(
                    f"attach names u3_{pfx}sub{sz} [ "
                    + " ".join(f'".{self.t3_subbytes(who, k) // sz}"' for k in range(32))
                    + " ];"
                )
        self.w()

    def three_subtables(self):
        self.w('U3Sat: "" is u3_sat=0 { }')
        self.w('U3Sat: "(sat)" is u3_sat=1 { }')
        self.w()
        self.w("# Vertical stride: a two-bit field split across the word.")
        for who in ("s0", "s1"):
            for hi in range(2):
                for lo in range(2):
                    self.w(
                        f'U3{who.capitalize()}Vs: "{T3_VSTRIDE[lo | (hi << 1)]}"'
                        f" is u3_{who}vlo={lo} & u3_{who}vhi={hi} {{ }}"
                    )
        self.w()
        for who in ("s0", "s1"):
            W = who.capitalize()
            self.w(f'U3{W}Rgn: "<"^U3{W}Vs^";"^u3_{who}hs_n^">" is U3{W}Vs & ' f"u3_{who}hs_n & u3_{who}hs {{ }}")
        self.w()
        for who in ("s0", "s1", "s2"):
            for k, disp in enumerate(self.enc["srcmod"]):
                self.w(f'U3{who.capitalize()}Mod: "{disp}" is ' f"u3_{who}mod={k} {{ }}")
        self.w()
        self.w("# Conditional modifier of the three-source form.  Same values")
        self.w("# as the two-source form, different bits of the word.")
        for cm in range(16):
            s = self.enc["condmod"]["0,%d" % cm]
            code = s.split(")")[0] + ")" if s else ""
            self.w(f'U3Cond: "{code}" is u3_cond={cm} {{ }}')
        self.w()
        self.w("# bfn's boolean function occupies the conditional-modifier and")
        self.w("# source-modifier bits.  All 256 renderings were read back from")
        self.w("# iga64 and agree on every platform that has the instruction.")
        for v in range(256):
            self.w(
                f'U3Bfn: "{BFN_TABLE[v].split(".", 1)[1]}" is ' f"u3_bfnhi={(v >> 4) & 15} & u3_bfnlo={v & 15} {{ }}"
            )
        self.w()
        sc = self.t3_sizeclass()
        self.w("# Operand bodies: register and sub-register only.  The")
        self.w("# modifier, region and type are concatenated by the parent, so")
        self.w("# bfn -- which has no source modifiers, its bits being the")
        self.w("# function -- reuses the same bodies.")
        for who, pfx, tyfld, tysets in (
            ("dst", "d", "u3_dty", {sz: sc[sz] for sz in (1, 2, 4, 8)}),
            ("src0", "s0", "u3_s0ty", {sz: [((v & 8) >> 3) | ((v & 7) << 1) for v in sc[sz]] for sz in (1, 2, 4, 8)}),
        ):
            tbl = "U3DstBody" if who == "dst" else "U3Src0Body"
            fld = "u3_dreg" if who == "dst" else "u3_s0reg"
            rf = "u3_drf" if who == "dst" else "u3_s0rf"
            ns = orset(f"{fld}_hi", ARF_NOSUB)
            ws = orset(f"{fld}_hi", [n for n in range(16) if n not in ARF_NOSUB])
            for sz in (1, 2, 4, 8):
                tc = orset(tyfld, tysets[sz])
                self.w(
                    f"{tbl}: {fld}_grf^u3_{pfx}sub{sz} is {tc} & {rf}=1 & "
                    f"{fld}_grf & u3_{pfx}sub{sz} & {fld}_v "
                    f"{{ export {fld}_v; }}"
                )
                self.w(
                    f"{tbl}: {fld}_arf^u3_{pfx}sub{sz} is {tc} & {rf}=0 & "
                    f"{ws} & {fld}_arf & u3_{pfx}sub{sz} & {fld}_arfv "
                    f"{{ export {fld}_arfv; }}"
                )
                self.w(
                    f"{tbl}: {fld}_arf is {tc} & {rf}=0 & {ns} & " f"{fld}_arf & {fld}_arfv {{ export {fld}_arfv; }}"
                )
        for who, pfx in (("s1", "s1"), ("s2", "s2")):
            fld = f"u3_{who}reg"
            rf = f"u3_{who}rf"
            ns = orset(f"{fld}_hi", ARF_NOSUB)
            ws = orset(f"{fld}_hi", [n for n in range(16) if n not in ARF_NOSUB])
            for sel, suffix in ((0, "I"), (1, "F")):
                tbl = f"U3{who.capitalize()}Body{suffix}"
                for sz in (1, 2, 4, 8):
                    vals = [v for v in range(8) if self.t3_size((sel << 3) | v) == sz]
                    if not vals:
                        continue
                    tc = orset(f"u3_{who}t3", vals)
                    self.w(
                        f"{tbl}: {fld}_grf^u3_{pfx}sub{sz} is {tc} & {rf}=1 "
                        f"& {fld}_grf & u3_{pfx}sub{sz} & {fld}_v "
                        f"{{ export {fld}_v; }}"
                    )
                    self.w(
                        f"{tbl}: {fld}_arf^u3_{pfx}sub{sz} is {tc} & {rf}=0 "
                        f"& {ws} & {fld}_arf & u3_{pfx}sub{sz} & {fld}_arfv "
                        f"{{ export {fld}_arfv; }}"
                    )
                    self.w(
                        f"{tbl}: {fld}_arf is {tc} & {rf}=0 & {ns} & "
                        f"{fld}_arf & {fld}_arfv {{ export {fld}_arfv; }}"
                    )
        self.w()
        self.w("# The 16-bit immediate.  Only the renderings iga64 was seen to")
        self.w("# produce are covered; :b (which iga64 prints as a raw")
        self.w("# character rather than a number) and every code that names no")
        self.w("# type are excluded in the parent pattern instead of guessed.")
        ALIAS = {"h8": "u3_i0h8", "h16": "u3_i0h16", "d16": "u3_i0d16"}
        for v, fmt in sorted(T3_IMMFMT.items()):
            if v not in self.three_types():
                continue
            a = ALIAS[fmt]
            code = ((v & 8) >> 3) | ((v & 7) << 1)
            self.w(f"U3Imm0: {a}^u3_s0tyn is u3_s0ty={code} & {a} & u3_s0tyn " f"{{ export *[const]:4 {a}; }}")
        for sel, suffix in ((0, "I"), (1, "F")):
            ALIAS2 = {"h8": "u3_i2h8", "h16": "u3_i2h16", "d16": "u3_i2d16"}
            for v, fmt in sorted(T3_IMMFMT.items()):
                if (v >> 3) != sel or v not in self.three_types():
                    continue
                a = ALIAS2[fmt]
                t3 = v & 7
                nm = "u3_s2t3i" if sel == 0 else "u3_s2t3f"
                self.w(f"U3Imm2{suffix}: {a}^{nm} is u3_s2t3={t3} & {a} & {nm} " f"{{ export *[const]:4 {a}; }}")
        self.w()

    def three_instructions(self):
        ops = THREE_BY_PLATFORM[self.plat]
        cn, cs = orset("u3_cond", COND_NONE), orset("u3_cond", COND_SOME)
        imm0ok = [v for v in sorted(T3_IMMFMT) if v in self.three_types()]
        self.w("# Three-source constructors.  Two per opcode per selector")
        self.w("# because the conditional modifier and the flag register it")
        self.w("# names sit in different tokens, exactly as in the two-source")
        self.w("# form; three more because an immediate can take the source-0")
        self.w("# or the source-2 slot.")
        for op in ops:
            mn = THREE_OPS[op]
            isbfn = mn == "bfn"
            for sel in (0, 1):
                S = "I" if sel == 0 else "F"
                t1n = "u3_s1t3i" if sel == 0 else "u3_s1t3f"
                t2n = "u3_s2t3i" if sel == 0 else "u3_s2t3f"
                dst = "U3Sat^U3DstBody^u3_dhs_n^u3_dtyn"
                dstp = "U3Sat & U3DstBody & u3_dhs_n & u3_dtyn"
                s0 = "U3Src0Body^U3S0Rgn^u3_s0tyn"
                s0p = "U3Src0Body & U3S0Rgn & u3_s0tyn"
                s1 = f"U3S1Body{S}^U3S1Rgn^{t1n}"
                s1p = f"U3S1Body{S} & U3S1Rgn & {t1n}"
                s2 = f"U3S2Body{S}^u3_s2hs_r^{t2n}"
                s2p = f"U3S2Body{S} & u3_s2hs_r & {t2n}"
                if not isbfn:
                    s0 = "U3S0Mod^" + s0
                    s0p = "U3S0Mod & " + s0p
                    s1 = "U3S1Mod^" + s1
                    s1p = "U3S1Mod & " + s1p
                    s2 = "U3S2Mod^" + s2
                    s2p = "U3S2Mod & " + s2p
                # bfn's boolean function occupies the conditional-modifier
                # bits, so it has one head where the others have two.  A
                # SLEIGH mnemonic has to start with a literal, hence
                # "bfn."^U3Bfn rather than the table on its own.
                if isbfn:
                    heads = [
                        (
                            '"bfn."^U3Bfn PredPfx ExecInfo',
                            "opcode=0x%02x & cmptctrl=0 & PredPfx & ExecInfo" % op,
                            "U3Bfn",
                        )
                    ]
                else:
                    heads = [
                        (f'"{mn}" PredPfx ExecInfo', "opcode=0x%02x & cmptctrl=0 & PredPfx & ExecInfo" % op, cn),
                        (
                            f'"{mn}" PredPfx ExecInfo U3Cond^FlagSel',
                            "opcode=0x%02x & cmptctrl=0 & PredPfx & ExecInfo & " "FlagSel" % op,
                            cs + " & U3Cond",
                        ),
                    ]
                # Type codes whose immediate rendering is established, split by
                # which half of the type table this selector selects.
                imm = [v & 7 for v in imm0ok if (v >> 3) == sel]
                for disp, head, condpat in heads:
                    self.w(
                        f":{disp} {dst}, {s0}, {s1}, {s2} is {head} ; "
                        f"u3_tsel={sel} & u3_s0imm=0 & u3_s2imm=0 & "
                        f"{dstp} & {s0p} ; {condpat} & {s1p} & {s2p} "
                        f"{{ U3DstBody = EuAlu3(U3Src0Body, U3S1Body{S}, "
                        f"U3S2Body{S}); }}"
                    )
                    if not imm:
                        continue
                    self.w(
                        f":{disp} {dst}, U3Imm0, {s1}, {s2} is {head} ; "
                        f"u3_tsel={sel} & u3_s0imm=1 & u3_s2imm=0 & "
                        f"{orset('u3_s0t3', imm)} & {dstp} & U3Imm0 ; "
                        f"{condpat} & {s1p} & {s2p} "
                        f"{{ U3DstBody = EuAlu3(U3Imm0, U3S1Body{S}, "
                        f"U3S2Body{S}); }}"
                    )
                    self.w(
                        f":{disp} {dst}, {s0}, {s1}, U3Imm2{S} is {head} ; "
                        f"u3_tsel={sel} & u3_s0imm=0 & u3_s2imm=1 & "
                        f"{dstp} & {s0p} ; {condpat} & {s1p} & "
                        f"{orset('u3_s2t3', imm)} & U3Imm2{S} "
                        f"{{ U3DstBody = EuAlu3(U3Src0Body, U3S1Body{S}, "
                        f"U3Imm2{S}); }}"
                    )
        self.w()

    # -------------------------------------- compacted three-source form
    def three_compact(self):
        """The 64-bit compacted three-source form.

        Same shape on both families once the fields are named correctly: a
        five-bit control index that carries the option prefix, execution size
        and offset, saturation, the destination's region and register file and
        the printed type of all four operands; a five-bit source index that
        carries each source's modifier, region and register file; a five-bit
        sub-register index that expands to a byte offset per operand; and four
        eight-bit register numbers.  Every entry of every table was read back
        from iga64 -- see data/encoding/compact3.json.
        """
        c3 = self.cmp3
        if not c3:
            self.w("# No compacted three-source tables derived for this variant.")
            self.w()
            return
        F = c3["fields"]
        e = self.enc
        ops = [o for o in THREE_COMPACT_OPS if o in THREE_BY_PLATFORM[self.plat]]
        self.w("# " + "-" * 70)
        self.w("# Compacted (64-bit) three-source form.")
        self.w("# " + "-" * 70)
        self.w("define token uc (64)")
        lo, hi = F["ctrl"]
        self.w(f"    uc_ctrl       = ({lo},{hi})")
        lo, hi = F["srcidx"]
        self.w(f"    uc_srcidx     = ({lo},{hi})")
        for i, b in enumerate(F["sub"]):
            self.w(f"    uc_sub{i}        = ({b},{b})")
        self.w("    uc_cmpt       = (29,29)")
        self.w("    uc_opcode     = (0,6)")
        for who, pfx in (("dst", "d"), ("src0", "s0"), ("src1", "s1"), ("src2", "s2")):
            lo, hi = F[who + "reg"]
            for a in ("_grf", "_arf", "_v", "_arfv"):
                self.w(f"    {'uc_' + pfx + a:<14}= ({lo},{hi})")
            self.w(f"    {'uc_' + pfx + '_hi':<14}= ({lo+4},{hi})")
        self.w("    uc_any        = (0,63)")
        self.w(";")
        self.w()
        self.w("attach names [ uc_d_grf uc_s0_grf uc_s1_grf uc_s2_grf ] [")
        self.w(self.wrap([f'"{n}"' for n in e["grfnames"]]))
        self.w("];")
        self.w("attach names [ uc_d_arf uc_s0_arf uc_s1_arf uc_s2_arf ] [")
        self.w(self.wrap([f'"{arf_name(n)}"' for n in e["arfnames"]]))
        self.w("];")
        self.w("attach variables [ uc_d_v uc_s0_v uc_s1_v uc_s2_v ] [")
        self.w(self.wrap([f"r{i % 128}" for i in range(256)]))
        self.w("];")
        self.w("attach variables [ uc_d_arfv uc_s0_arfv uc_s1_arfv " "uc_s2_arfv ] [")
        self.w(self.wrap(self.arf_varnodes()))
        self.w("];")
        self.w()
        ctrl, sidx, sub = c3["ctrl"], c3["srcidx"], c3["sub"]
        cl, ch = F["ctrl"]
        sl, sh = F["srcidx"]

        def consistent(ci, si):
            """Do the control and source indices agree where they overlap?

            On Xe-HPC and Xe2 the two share bits [22:21]: the source index is
            [25:21] and the control index [22:18].  A constructor naming a pair
            that disagrees there is an impossible pattern, which the SLEIGH
            compiler rejects outright.
            """
            olo, ohi = max(cl, sl), min(ch, sh)
            if olo > ohi:
                return True
            m = (1 << (ohi - olo + 1)) - 1
            return ((ci >> (olo - cl)) & m) == ((si >> (olo - sl)) & m)

        # Only the (operand, register file, type size) combinations some
        # constructor actually names are emitted; the rest would be tables
        # nothing reaches.
        used = set()
        for ci, r in enumerate(ctrl):
            if r is None:
                continue
            for si, sr in enumerate(sidx):
                if sr is None or not consistent(ci, si):
                    continue
                for i in range(4):
                    grf = r["dstgrf"] if i == 0 else sr["grf"][i - 1]
                    used.add((i, grf, TYPESIZE.get(r["ty"][i], 1)))
        sizes = [sorted({sz for (j, _g, sz) in used if j == i}) for i in range(4)]
        self.w("# Sub-register offset, in units of the operand's type.  The")
        self.w("# index is spelled out bit by bit because on Xe-HPC and Xe2 it")
        self.w("# is split around the compaction bit, which no single SLEIGH")
        self.w("# field can span.")
        for i, (who, pfx) in enumerate((("dst", "d"), ("src0", "s0"), ("src1", "s1"), ("src2", "s2"))):
            for sz in sizes[i]:
                for v in range(32):
                    pat = " & ".join(f"uc_sub{b}={(v >> b) & 1}" for b in range(5))
                    self.w(f'UC{pfx.capitalize()}Sub{sz}: ".{sub[v][i] // sz}"' f" is {pat} {{ }}")
        self.w()
        self.w("# Operand bodies.  Which one a constructor names is decided by")
        self.w("# the control and source indices, which are constants in the")
        self.w("# constructor that names it, so the body itself only has to")
        self.w("# choose between the two register files' name tables.")
        for i, (who, pfx) in enumerate((("dst", "d"), ("src0", "s0"), ("src1", "s1"), ("src2", "s2"))):
            ns = orset(f"uc_{pfx}_hi", ARF_NOSUB)
            ws = orset(f"uc_{pfx}_hi", [n for n in range(16) if n not in ARF_NOSUB])
            P = pfx.capitalize()
            for sz in sizes[i]:
                if (i, True, sz) in used:
                    self.w(
                        f"UC{P}Grf{sz}: uc_{pfx}_grf^UC{P}Sub{sz} is "
                        f"uc_{pfx}_grf & UC{P}Sub{sz} & uc_{pfx}_v "
                        f"{{ export uc_{pfx}_v; }}"
                    )
                if (i, False, sz) in used:
                    self.w(
                        f"UC{P}Arf{sz}: uc_{pfx}_arf^UC{P}Sub{sz} is {ws} & "
                        f"uc_{pfx}_arf & UC{P}Sub{sz} & uc_{pfx}_arfv "
                        f"{{ export uc_{pfx}_arfv; }}"
                    )
                    self.w(
                        f"UC{P}Arf{sz}: uc_{pfx}_arf is {ns} & "
                        f"uc_{pfx}_arf & uc_{pfx}_arfv "
                        f"{{ export uc_{pfx}_arfv; }}"
                    )
        self.w()
        self.w("# One constructor per opcode and per (control, source) index")
        self.w("# pair.  Everything except the four register numbers and the")
        self.w("# four sub-register offsets is a constant of that pair, so it")
        self.w("# is written out literally rather than being looked up again")
        self.w("# through a sub-table.")
        for op in ops:
            mn = THREE_OPS[op]
            for ci in range(32):
                r = ctrl[ci]
                if r is None:
                    continue
                for si in range(32):
                    sr = sidx[si]
                    if sr is None or not consistent(ci, si):
                        continue
                    disp = [f'"{mn}"']
                    if r["pfx"]:
                        disp.append(f'"{r["pfx"]}"')
                    if r["ex"]:
                        disp.append(f'"{r["ex"]}"')
                    if r["cond"]:
                        disp.append(f'"{r["cond"]}"')
                    parts, pat, sem = [], [], []
                    for i, pfx in enumerate(("d", "s0", "s1", "s2")):
                        P = pfx.capitalize()
                        ty = r["ty"][i] or "???"
                        sz = TYPESIZE.get(r["ty"][i], 1)
                        grf = r["dstgrf"] if i == 0 else sr["grf"][i - 1]
                        tbl = f"UC{P}{'Grf' if grf else 'Arf'}{sz}"
                        rgn = r["dstrgn"] if i == 0 else sr["rgn"][i - 1]
                        mod = "" if i == 0 else sr["mod"][i - 1]
                        head = '"(sat)"^' if (i == 0 and r["sat"]) else (f'"{mod}"^' if mod else "")
                        parts.append(f'{head}{tbl}^"<{rgn}>:{ty}"')
                        pat.append(tbl)
                        sem.append(tbl)
                    body = f"{{ {sem[0]} = EuAlu3({sem[1]}, {sem[2]}, " f"{sem[3]}); }}"
                    self.w(
                        f":{' '.join(disp)} {', '.join(parts)} is "
                        f"uc_opcode=0x{op:02x} & uc_cmpt=1 & uc_ctrl={ci} "
                        f"& uc_srcidx={si} & " + " & ".join(pat) + f" {body}"
                    )
        self.w()

    # ------------------------------------------------------------ send
    def send_fields(self, tok, base, names):
        F = self.snd["fields"]
        for n in names:
            v = F[n]
            lo, hi = (v, v) if isinstance(v, int) else v
            self.w(f"    {'s_' + n:<14}= ({lo - base},{hi - base})")

    def send_tokens(self):
        """Extra fields on the u1 / u2 tiling, for send.

        The two descriptors are assembled from fragments scattered across the
        word: no tiling can put every four-bit slice of the printed hex number
        into one token -- desc[24] is in byte 6 and desc[29:25] in byte 8, while
        desc[31:28] needs bytes 8 and 15, and a token cannot span ten bytes.
        They are therefore computed in the constructor's disassembly action and
        printed as a single value, which is what that mechanism is for.
        """
        s = self.snd
        D = {int(k): v for k, v in s["desc_map"].items()}
        E = {int(k): v for k, v in s[self.plat]["exdesc_map"].items()}
        self.w("# Additional fields on tokens u1 and u2 for send / sendc.")
        self.w("define token u1x (48)")
        self.send_fields("u1x", 32, ["exbso", "a0sub", "descreg", "exreg", "dstrf", "dstreg", "src0rf", "src0reg"])
        for nm, lo, hi in self.send_runs(D, 32, 79, "d"):
            self.w(f"    {nm:<14}= ({lo - 32},{hi - 32})")
        for nm, lo, hi in self.send_runs(E, 32, 79, "e"):
            self.w(f"    {nm:<14}= ({lo - 32},{hi - 32})")
        # exdesc[14:11] and exdesc[23:19] as their own fields: with a register
        # extended descriptor the four bits between them name the a0
        # sub-register instead, so the run they belong to has to be split.
        self.w("    s_exlo4       = (3,6)")
        self.w("    s_exhi        = (11,15)")
        for a in ("_grf", "_arf", "_v", "_arfv"):
            self.w(f"    {'s_dstreg' + a:<14}= (24,31)")
            self.w(f"    {'s_src0reg' + a:<14}= (40,47)")
        self.w("    u1x_any       = (0,47)")
        self.w(";")
        self.w()
        self.w("define token u2x (48)")
        self.send_fields("u2x", 80, ["sfid", "len", "src1rf", "src1reg"])
        self.w("    s_len_n       = (19,23)")
        self.w("    s_sfid_n      = (12,15)")
        for nm, lo, hi in self.send_runs(D, 80, 127, "d"):
            self.w(f"    {nm:<14}= ({lo - 80},{hi - 80})")
        for nm, lo, hi in self.send_runs(E, 80, 127, "e"):
            self.w(f"    {nm:<14}= ({lo - 80},{hi - 80})")
        for a in ("_grf", "_arf", "_v", "_arfv"):
            self.w(f"    {'s_src1reg' + a:<14}= (24,31)")
        self.w("    u2x_any       = (0,47)")
        self.w(";")
        self.w()

    @staticmethod
    def send_runs(m, lo, hi, tag):
        """Contiguous word-bit runs of a descriptor map, inside one token.

        Each run feeds a contiguous run of descriptor bits, so the disassembly
        action can shift one field into place instead of one bit at a time.
        """
        bits = sorted(b for b in m if lo <= b <= hi)
        out, i = [], 0
        while i < len(bits):
            j = i
            while j + 1 < len(bits) and bits[j + 1] == bits[j] + 1 and m[bits[j + 1]] == m[bits[j]] + 1:
                j += 1
            out.append((f"s_{tag}{m[bits[i]]}", bits[i], bits[j]))
            i = j + 1
        return out

    def send(self):
        s = self.snd
        if not s or self.plat not in s:
            self.w("# No send tables derived for this variant.")
            self.w()
            return
        p = s[self.plat]
        e = self.enc
        D = {int(k): v for k, v in s["desc_map"].items()}
        E = {int(k): v for k, v in p["exdesc_map"].items()}
        self.w("# " + "-" * 70)
        self.w("# send / sendc.")
        self.w("# " + "-" * 70)
        self.send_tokens()
        self.w("attach names [ s_dstreg_grf s_src0reg_grf s_src1reg_grf ] [")
        self.w(self.wrap([f'"{n}"' for n in e["grfnames"]]))
        self.w("];")
        self.w("# Architecture-register names as the send form prints them:")
        self.w("# bare, with no sub-register.  Values iga64 rejects render")
        self.w('# "???" rather than a plausible-looking name.')
        self.w("attach names [ s_dstreg_arf s_src0reg_arf s_src1reg_arf ] [")
        self.w(self.wrap([f'"{n or "???"}"' for n in p["arf"]]))
        self.w("];")
        self.w("attach variables [ s_dstreg_v s_src0reg_v s_src1reg_v ] [")
        self.w(self.wrap([f"r{i % 128}" for i in range(256)]))
        self.w("];")
        self.w("attach variables [ s_dstreg_arfv s_src0reg_arfv " "s_src1reg_arfv ] [")
        self.w(self.wrap(self.arf_varnodes()))
        self.w("];")
        self.w("attach names s_sfid_n [ " + " ".join(f'"{n or "???"}"' for n in p["sfid"]) + " ];")
        self.w("attach names s_len_n [ " + " ".join(f'"{i}"' for i in range(32)) + " ];")
        self.w("attach names s_a0sub [ " + " ".join(f'"{i}"' for i in range(8)) + " ];")
        self.w()
        self.w("SndDst: s_dstreg_grf is s_dstrf=1 & s_dstreg_grf & " "s_dstreg_v { export s_dstreg_v; }")
        self.w("SndDst: s_dstreg_arf is s_dstrf=0 & s_dstreg_arf & " "s_dstreg_arfv { export s_dstreg_arfv; }")
        self.w("# Source 0 of a send is always a general register: iga64")
        self.w("# rejects the word when the register-file bit says otherwise,")
        self.w("# on every platform, so the other value is left to the")
        self.w("# catch-all rather than rendered.")
        self.w("SndSrc0: s_src0reg_grf is s_src0rf=1 & s_src0reg_grf & " "s_src0reg_v { export s_src0reg_v; }")
        self.w("SndSrc1: s_src1reg_grf is s_src1rf=1 & s_src1reg_grf & " "s_src1reg_v { export s_src1reg_v; }")
        self.w("SndSrc1: s_src1reg_arf is s_src1rf=0 & s_src1reg_arf & " "s_src1reg_arfv { export s_src1reg_arfv; }")
        self.w(
            'SndSrc1L: s_src1reg_grf^":"^s_len_n is s_src1rf=1 & '
            "s_src1reg_grf & s_len_n & s_src1reg_v "
            "{ export s_src1reg_v; }"
        )
        self.w(
            'SndSrc1L: s_src1reg_arf^":"^s_len_n is s_src1rf=0 & '
            "s_src1reg_arf & s_len_n & s_src1reg_arfv "
            "{ export s_src1reg_arfv; }"
        )
        self.w()

        d1 = self.send_runs(D, 32, 79, "d")
        d2 = self.send_runs(D, 80, 127, "d")
        e1 = self.send_runs(E, 32, 79, "e")
        e2 = self.send_runs(E, 80, 127, "e")
        descexpr = " + ".join((nm if D[a] == 0 else f"({nm} << {D[a]})") for nm, a, _b in d1 + d2)
        exexpr = " + ".join((nm if E[a] == 0 else f"({nm} << {E[a]})") for nm, a, _b in e1 + e2)
        dpat1 = " & ".join(nm for nm, _a, _b in d1)
        dpat2 = " & ".join(nm for nm, _a, _b in d2)
        epat1 = " & ".join(nm for nm, _a, _b in e1)
        epat2 = " & ".join(nm for nm, _a, _b in e2)
        # Fields used only when the extended descriptor is a register, where
        # bits [42:40] name the a0 sub-register rather than exdesc[18:16] and
        # so must be left out of the immediate part.
        exr = [("s_exlo4", 11), ("s_exhi", 19)] + [(nm, E[a]) for nm, a, _b in e1 + e2 if a >= 64]
        zpat1 = " & ".join(["s_exlo4=0", "s_exhi=0"] + [f"{nm}=0" for nm, a, _b in e1 if a >= 64])
        zpat2 = " & ".join(f"{nm}=0" for nm, _a, _b in e2)
        show = p["showlen"]
        for opv, mn in sorted(s["opcodes"].items()):
            op = int(opv, 16)
            head = f"opcode=0x{op:02x} & cmptctrl=0 & PredPfx & ExecInfo"
            for descreg in (0, 1):
                dsp = '"a0.0"' if descreg else "descv"
                dp1 = "" if descreg else f" & {dpat1}"
                dp2 = "" if descreg else f" & {dpat2}"
                dact = "" if descreg else f"descv = {descexpr}; "
                cases = []
                # immediate extended descriptor
                cases.append((0, show != "never", f" & {epat1}", f" & {epat2}", "exdescv", f"exdescv = {exexpr}; "))
                # register extended descriptor
                if not p["exreg_imm"]:
                    if show == "unless_exreg_noexbso":
                        cases.append((1, True, " & s_a0sub & s_exbso=1", "", '"a0."^s_a0sub', ""))
                        cases.append((1, False, " & s_a0sub & s_exbso=0", "", '"a0."^s_a0sub', ""))
                    else:
                        cases.append((1, show == "always", " & s_a0sub", "", '"a0."^s_a0sub', ""))
                else:
                    # Xe2 prints the immediate part of a register extended
                    # descriptor when it is not zero, and counts ExBSO towards
                    # it only for message type 15 (ugm).  One constructor per
                    # message type, plus a strictly more constrained one for
                    # the all-zero case, which SLEIGH prefers where both match.
                    for v in range(16):
                        ex = " + ".join(
                            (nm if sh == 0 else f"({nm} << {sh})")
                            for nm, sh in exr + ([("s_exbso", 15)] if v == 15 else [])
                        )
                        z = zpat1 + (" & s_exbso=0" if v == 15 else "")
                        cases.append((1, True, f" & s_a0sub & {z}", f" & s_sfid={v} & {zpat2}", '"a0."^s_a0sub', ""))
                        rp1 = " & ".join(
                            ["s_exlo4", "s_exhi"]
                            + [nm for nm, a, _b in e1 if a >= 64]
                            + (["s_exbso"] if v == 15 else [])
                        )
                        rp2 = " & ".join(nm for nm, _a, _b in e2)
                        cases.append(
                            (
                                1,
                                True,
                                f" & s_a0sub & {rp1}",
                                f" & s_sfid={v} & {rp2}",
                                'exdescv^":a0."^s_a0sub',
                                f"exdescv = {ex}; ",
                            )
                        )
                for exreg, lenshown, x1, x2, exdisp, exact in cases:
                    if show == "never":
                        lenshown = False
                    src1 = "SndSrc1L" if lenshown else "SndSrc1"
                    acts = dact + exact
                    dis = f" [ {acts}]" if acts.strip() else ""
                    self.w(
                        f':"{mn}."^s_sfid_n PredPfx ExecInfo SndDst, SndSrc0, '
                        f"{src1}, {exdisp}, {dsp} is {head} ; "
                        f"s_descreg={descreg} & s_exreg={exreg} & SndDst & "
                        f"SndSrc0{dp1}{x1} ; s_sfid_n & {src1}{dp2}{x2}"
                        f"{dis} {{ SndDst = SendMsg(SndSrc0, {src1}); }}"
                    )
        self.w()

    # ------------------------------------------- scoreboard-mask operands
    @staticmethod
    def sbmask_names(base, n):
        """Name table for one byte of a scoreboard mask, plain and with a
        leading comma.  Bit k of the byte means scoreboard $(base+k)."""
        plain, lead = [], []
        for v in range(1 << n):
            ids = ["$%d" % (base + k) for k in range(n) if (v >> k) & 1]
            plain.append(",".join(ids))
            lead.append(("," + ",".join(ids)) if ids else "")
        return plain, lead

    def sbmask(self):
        """The `sync.allrd` / `sync.allwr` scoreboard mask.

        iga64 prints the set bits of a 32-bit mask as one comma-separated list,
        which no single table can hold.  It is split into four bytes, each with
        its own 256-entry name table; the comma that joins two groups belongs
        to the second, so the constructor that renders the FIRST non-empty
        group uses the comma-less table.  The five constructors are strictly
        nested, so SLEIGH picks the most constrained one that matches -- the
        same resolution the catch-all relies on.
        """
        self.w("# 32-bit scoreboard mask of sync.allrd / sync.allwr, at")
        self.w("# [127:96]: bit k means scoreboard $k.")
        for i in range(4):
            plain, lead = self.sbmask_names(8 * i, 8)
            self.w(f"attach names sbm{i}p [")
            self.w(self.wrap([f'"{s}"' for s in plain], 8))
            self.w("];")
            if i:
                self.w(f"attach names sbm{i}l [")
                self.w(self.wrap([f'"{s}"' for s in lead], 8))
                self.w("];")
        self.w('SbMask: "()" is sbm0=0 & sbm1=0 & sbm2=0 & sbm3=0 { }')
        self.w('SbMask: "("^sbm3p^")" is sbm0=0 & sbm1=0 & sbm2=0 & sbm3p { }')
        self.w('SbMask: "("^sbm2p^sbm3l^")" is sbm0=0 & sbm1=0 & sbm2p & ' "sbm3l { }")
        self.w('SbMask: "("^sbm1p^sbm2l^sbm3l^")" is sbm0=0 & sbm1p & sbm2l & ' "sbm3l { }")
        self.w('SbMask: "("^sbm0p^sbm1l^sbm2l^sbm3l^")" is sbm0p & sbm1l & ' "sbm2l & sbm3l { }")
        self.w()
        self.w("# sync.allrd / sync.allwr.  The mask is printed when the")
        self.w("# source-0 immediate bit is set and the source-0 register")
        self.w("# otherwise -- measured both ways on all four platforms.")
        for cm, mn in ((SYNC_ALLRD, "sync.allrd"), (SYNC_ALLWR, "sync.allwr")):
            self.w(
                f':"{mn}" PredPfx SbMask is opcode=0x01 & cmptctrl=0 & '
                f"PredPfx ; src0immrf=1 ; condmod={cm} & SbMask "
                f"{{ WaitReg(); }}"
            )
            self.w(
                f':"{mn}" PredPfx Src0Bare is opcode=0x01 & cmptctrl=0 & '
                f"PredPfx ; Src0Bare & src0immrf=0 ; condmod={cm} & t2_any "
                f"{{ WaitReg(); }}"
            )
        self.w()

    def compact_sync_mask(self):
        """`sync.allrd` / `sync.allwr` / `sync.bar` in the compacted form.

        The twelve-bit compacted immediate field is the scoreboard mask (of
        $0..$11) for the two wait forms and a plain hex immediate for the
        barrier.  Which the control index means comes from the same
        enumeration that gave `sync.nop`; only Xe-HPC and Xe2 have entries for
        these -- iga64 rejects the corresponding Gen12 and Xe-HPG words, so
        those are left to the catch-all rather than guessed at.
        """
        if not self.sync or not self.cmp or self.fam != "B":
            # Only Xe-HPC and Xe2 are covered.  The Gen12 / Xe-HPG compaction
            # table does name `sync.allrd` and `sync.allwr` control indices,
            # but iga64 rejects every compacted word this survey built for
            # them, so where the mask sits in that form is not established and
            # is left to the catch-all rather than assumed to match Xe-HPC.
            return
        groups = {}
        for i, t in enumerate(self.sync):
            base = re.sub(r"^\([^)]*\)\s*", "", t)
            for key in ("sync.allrd", "sync.allwr", "sync.bar"):
                if base.startswith(key):
                    groups.setdefault(key, []).append(i)
        if not groups:
            return
        if "sync.allrd" in groups or "sync.allwr" in groups:
            for i, n, base in ((0, 6, 0), (1, 6, 6)):
                plain, lead = self.sbmask_names(base, n)
                self.w(f"attach names csbm{i}p [ " + " ".join(f'"{s}"' for s in plain) + " ];")
                if i:
                    self.w(f"attach names csbm{i}l [ " + " ".join(f'"{s}"' for s in lead) + " ];")
            self.w('CSbMask: "()" is csbm0=0 & csbm1=0 { }')
            self.w('CSbMask: "("^csbm1p^")" is csbm0=0 & csbm1p { }')
            self.w('CSbMask: "("^csbm0p^csbm1l^")" is csbm0p & csbm1l { }')
        for key, idxs in sorted(groups.items()):
            for i in idxs:
                if key == "sync.bar":
                    self.w(
                        f':"{key}" CPfx c_immu is c_opcode=0x01 & '
                        f"c_cmpt=1 & c_ctrl={i} & CPfx & c_immu "
                        f"{{ local b:4 = c_immu; SyncBarrier(b); }}"
                    )
                else:
                    self.w(
                        f':"{key}" CPfx CSbMask is c_opcode=0x01 & '
                        f"c_cmpt=1 & c_ctrl={i} & CPfx & CSbMask "
                        f"{{ WaitReg(); }}"
                    )
        self.w()

    def build(self):
        self.tokens()
        self.three_tokens()
        self.attach()
        self.three_attach()
        self.subtables()
        self.three_subtables()
        self.compact()
        self.instructions()
        self.three_instructions()
        self.three_compact()
        self.send()
        self.sbmask()
        self.compact_instructions()
        self.compact_sync_mask()
        return "\n".join(self.out) + "\n"


def undecoded_only(stem, desc):
    """A variant whose encoding has not been derived.

    It still has to walk the instruction stream correctly -- compaction bit 29
    selects an 8- or 16-byte instruction on every generation measured -- so the
    lengths are decoded and the contents are not claimed.
    """
    return f"""# {'=' * 74}
# Intel GPU EU instruction encoding -- {desc}
#
# GENERATED by scripts/gen_sleigh.py.
#
# No encoding tables have been derived for this variant, so nothing is decoded.
# Instruction *lengths* are, because the compaction bit is in the same place on
# every generation measured, which keeps a linear sweep of a section in step.
# {'=' * 74}

define token t0 (32)
    opcode        = (0,6)
    cmptctrl      = (29,29)
    t0_any        = (0,31)
;

define token t1 (56)
    t1_any        = (0,55)
;

define token t2 (40)
    t2_any        = (0,39)
;

define token tc (32)
    c_any         = (0,31)
;

:"(undecoded.128)" is cmptctrl=0 & t0_any ; t1_any ; t2_any {{ EuUndecoded(); }}
:"(undecoded.64)"  is cmptctrl=1 & t0_any ; c_any {{ EuUndecoded(); }}
"""


def main():
    enc = json.load(open(os.path.join(ENC, "encoding.json")))
    rgn = json.load(open(os.path.join(ENC, "regions.json")))
    cmp = json.load(open(os.path.join(ENC, "compact.json")))
    cmp.update(json.load(open(os.path.join(ENC, "compactB.json"))))
    sync = json.load(open(os.path.join(ENC, "sync.json")))
    cmp3 = json.load(open(os.path.join(ENC, "compact3.json")))
    snd = json.load(open(os.path.join(ENC, "send.json")))
    for stem, plat, fam, desc in VARIANTS:
        if plat is None:
            path = os.path.join(LANG, f"intelgpu_{stem}_isa.sinc")
            open(path, "w").write(undecoded_only(stem, desc).rstrip("\n") + "\n")
            print("wrote", path, os.path.getsize(path), "bytes")
            continue
        if plat not in enc:
            print(f"skip {stem}: no derived tables for -p={plat}", file=sys.stderr)
            continue
        g = Gen(stem, plat, fam, desc, enc[plat], rgn[plat], cmp.get(plat), sync.get(plat), cmp3.get(plat), snd)
        path = os.path.join(LANG, f"intelgpu_{stem}_isa.sinc")
        open(path, "w").write(g.build().rstrip("\n") + "\n")
        print("wrote", path, os.path.getsize(path), "bytes")


if __name__ == "__main__":
    main()
