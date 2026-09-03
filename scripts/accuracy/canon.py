#!/usr/bin/env python3
"""Canonical form of one decoded instruction, used for both sides of the diff.

Both the vendor tool and the grammar are reduced to

    mnemonic | option-prefix | exec size/offset | conditional modifier | operands

so that the only rendering conventions normalised away are (a) where the
option prefix is printed -- iga64 puts it before the mnemonic, Ghidra cannot --
and (b) the operand separator, which is whitespace in iga64 and a comma in
Ghidra.  Nothing an operand encodes is dropped: register number, sub-register,
region, type, immediate, source modifier, saturation, predicate, execution
size and offset and conditional modifier are all compared as rendered.

Also normalised out of both sides:
  * iga64's trailing "// ..." decode-aid comment;
  * iga64's trailing "{...}" block, which carries the software-scoreboard
    dependency annotation and instruction options (Compacted, Atomic,
    Breakpoint, AccWrEn, ...).  This grammar does not render it.  It is real
    encoded state, so it is reported separately rather than quietly forgotten;
  * branch target spelling: iga64 prints a label, Ghidra an address.
"""
import re

EXEC = re.compile(r"^\((\d+|ExecSize::\S+)\|(M\d+)\)$")
COND = re.compile(r"^\(\w+\)(f\d+\.\d+)?$")
PAREN = re.compile(r"^\([^()]*\)$")
# iga64 names a branch target with a label whose number is the target's byte
# offset in the section; Ghidra prints the resolved address.  Rewriting the
# label to that number makes the two directly comparable -- the target is still
# compared, not waved through.
LABEL = re.compile(r"\bL(\d+)\b")


def strip_iga(t):
    t = t.split("//")[0].strip()
    while True:
        n = re.sub(r"\{[^{}]*\}\s*$", "", t).strip()
        if n == t:
            return t
        t = n


def split_ops(rest):
    """Split Ghidra's comma-separated operands, respecting <> and [].

    A region is spelled "<4;4,0>" and an indirect address "r[a0.0,-327]", so a
    plain split on commas cuts operands in half.  The joined canonical form
    comes out the same either way -- the pieces are rejoined with the same
    comma -- which is why this went unnoticed; anything that compares operands
    one at a time sees two shredded operands instead of one, and cannot say
    which one differs.
    """
    ops, buf, depth = [], [], 0
    for ch in rest:
        if ch in "<[":
            depth += 1
        elif ch in ">]":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            ops.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    ops.append("".join(buf).strip())
    return [o for o in ops if o]


def fields(text, sep_commas):
    """(mnemonic, prefix, exec, cond, [operands]) from a rendered instruction."""
    text = re.sub(r"\s+", " ", text.strip())
    toks = text.split(" ")
    pfx = ex = cond = ""
    i = 0
    # iga64 prints the option prefix before the mnemonic; Ghidra cannot, so it
    # prints it just after.  Accept it in either position.
    if i < len(toks) and PAREN.match(toks[i]) and not EXEC.match(toks[i]) and not toks[i].startswith("(undecoded"):
        pfx = toks[i]
        i += 1
    mnem = toks[i] if i < len(toks) else ""
    i += 1
    while i < len(toks):
        t = toks[i]
        if EXEC.match(t):
            ex = t
            i += 1
        elif not pfx and PAREN.match(t) and re.match(r"^\((w|~?f\d|w&)", t.lower()):
            pfx = t
            i += 1
        elif COND.match(t) and not PAREN.match(t):
            cond = t
            i += 1
        else:
            break
    rest = " ".join(toks[i:])
    ops = split_ops(rest) if sep_commas else rest.split()
    return mnem, pfx, ex, cond, ops


NUM = re.compile(r"^(-?)(0x[0-9a-fA-F]+|\d+)(?=$|:)")


def numnorm(o):
    """Render a numeric literal in one radix on both sides.

    Ghidra's SLEIGH runtime always prints an integer operand in hexadecimal --
    ValueSymbol.print has no decimal form -- while iga64 prints signed types in
    decimal and unsigned ones in hex.  The *value* is what the encoding carries;
    the radix is a property of the printer.  Sign and width are preserved, so a
    wrong-width or wrong-sign immediate still counts as a mismatch.
    """
    m = NUM.match(o)
    if not m:
        return o
    v = int(m.group(2), 0)
    if m.group(1) == "-":
        v = -v
    return str(v) + o[m.end() :]


def parts(text, sep_commas):
    """The canonical form as its five fields, operands still a list.

    canon() is this joined with "|".  Anything that needs to say *which* field
    differs has to come through here rather than splitting the joined string:
    the execution field is itself spelled "(16|M0)", so the join is not
    reversible by splitting on the separator.
    """
    m, p, e, c, ops = fields(text, sep_commas)
    ops = [numnorm(LABEL.sub(r"\1", o)).lower() for o in ops]
    return m.lower(), p.lower(), e.lower(), c.lower(), ops


def canon(text, sep_commas):
    m, p, e, c, ops = parts(text, sep_commas)
    return "|".join([m, p, e, c, ",".join(ops)])


def canon_iga(t):
    return canon(strip_iga(t), sep_commas=False)


def canon_ghidra(t):
    return canon(t, sep_commas=True)


def mnem_of(text, sep_commas):
    return fields(text, sep_commas)[0].lower()
