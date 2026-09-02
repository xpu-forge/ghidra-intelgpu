#!/usr/bin/env python3
"""Corpus-wide operand-level agreement between the grammar and iga64."""
import collections
import json
import os
import re

import canon
from iga_parse import parse as iga_parse

FAMILY = [
    (r"^(mov|movi|sel|csel|cmp|cmpn)$", "move/compare"),
    (r"^(add|mul|mad|mach|macl|mac|add3|addc|subb|avg|dp4a|dp2|dp3|dp4|dph|lrp|line|pln|madm)$", "arith"),
    (r"^(and|or|xor|not|shl|shr|asr|ror|rol|bfn|bfe|bfi1|bfi2|bfrev|lzd|fbh|fbl|cbit)$", "bitwise"),
    (r"^(send|sends|sendc|sendsc)", "memory/send"),
    (r"^(sync)", "sync"),
    (r"^(if|else|endif|while|break|cont|goto|join|jmpi|brd|brc|call|calla|ret|halt)$", "control"),
    (r"^(math)", "math"),
    (r"^(dpas|dpasw)$", "matrix"),
    (r"^(nop)$", "nop"),
    (r"^(illegal)$", "illegal/padding"),
    (r"^(f16to32|f32to16|frc|rndu|rndd|rnde|rndz|srnd)$", "convert/round"),
]


def family(m):
    b = m.split(".")[0]
    for pat, fam in FAMILY:
        if re.match(pat, b):
            return fam
    return "other:" + b


def load_gh(path):
    rows = {}
    for ln in open(path):
        p = ln.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        rows[int(p[0], 16)] = (int(p[1]), p[2], p[3])
    return rows


def run(sections, igadir, ghdir, outfile="agreement.json", show=False):
    man = json.load(open(os.path.join(sections, "manifest.json")))
    tot = collections.Counter()
    perfam = collections.defaultdict(collections.Counter)
    perplat = collections.defaultdict(collections.Counter)
    mism = collections.Counter()
    ex = collections.defaultdict(list)
    nsec = 0
    for m in man:
        k = m["key"]
        gp = os.path.join(ghdir, k + ".txt")
        ip = os.path.join(igadir, k + ".asm")
        if not os.path.exists(gp) or not os.path.exists(ip):
            continue
        gh = load_gh(gp)
        nsec += 1
        for pc, raw, text in iga_parse(ip):
            g = gh.get(pc)
            ic = canon.canon_iga(text)
            im = ic.split("|")[0]
            fam = family(im)
            if g is None:
                v = "NOTDUMPED"
            elif g[2].startswith("<<UNDECODED>>"):
                v = "UNDECODED"
            elif g[0] * 2 != len(raw):
                v = "LENGTH"
            elif g[1].lower() != raw.lower():
                v = "BYTES"
            else:
                gc = canon.canon_ghidra(g[2])
                if gc == ic:
                    v = "EXACT"
                elif gc.split("|")[0].startswith("(undecoded"):
                    v = "UNDECODED"
                elif gc.split("|")[0] == im:
                    v = "OPERANDS"
                else:
                    v = "MNEMONIC"
                if v != "EXACT":
                    mism[(im, gc.split("|")[0])] += 1
                    if len(ex[fam]) < 6:
                        ex[fam].append([raw, ic, gc])
            tot[v] += 1
            perfam[fam][v] += 1
            perplat[m["platform"]][v] += 1
    n = sum(tot.values())
    print(f"CORPUS: {nsec} .text sections, {n} instructions")
    print("OVERALL %s  EXACT = %.2f%%" % (dict(tot), 100 * tot["EXACT"] / n))
    print("\nBY PLATFORM")
    for p, s in sorted(perplat.items()):
        t = sum(s.values())
        print(
            "  %-8s n=%-6d exact=%6.2f%%  %s"
            % (p, t, 100 * s["EXACT"] / t, {k: v for k, v in s.items() if k != "EXACT"})
        )
    print("\nBY FAMILY")
    for f, s in sorted(perfam.items(), key=lambda kv: -sum(kv[1].values())):
        t = sum(s.values())
        print(
            "  %-18s n=%-6d exact=%6.2f%%  %s"
            % (f, t, 100 * s["EXACT"] / t, {k: v for k, v in s.items() if k != "EXACT"})
        )
    print("\nTOP MISMATCHES (iga mnemonic -> ghidra mnemonic)")
    for (a, b), c in mism.most_common(20):
        print("  %6d  %-14s -> %s" % (c, a, b))
    if show:
        print("\nEXAMPLES")
        for f, e in sorted(ex.items()):
            print(" ", f)
            for raw, i, g in e[:4]:
                print("    iga: %s\n    gh : %s" % (i, g))
    json.dump(
        dict(
            total=dict(tot),
            perfam={k: dict(v) for k, v in perfam.items()},
            perplat={k: dict(v) for k, v in perplat.items()},
            mismatches=[[list(k), v] for k, v in mism.most_common(80)],
            examples={k: v for k, v in ex.items()},
        ),
        open(outfile, "w"),
        indent=1,
    )


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Operand-level agreement between this grammar and iga64.")
    ap.add_argument("sections", help="directory holding manifest.json")
    ap.add_argument("iga", help="directory of iga64 .asm output")
    ap.add_argument("ghidra", help="directory of Ghidra .txt output")
    ap.add_argument("-o", "--out", default="agreement.json")
    ap.add_argument("-x", "--examples", action="store_true")
    a = ap.parse_args()
    run(a.sections, a.iga, a.ghidra, a.out, a.examples)
