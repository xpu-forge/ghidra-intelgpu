#!/usr/bin/env python3
"""Word-for-word agreement between this grammar and iga64 over the swept space.

report.py measures agreement on instructions a compiler emitted.  totality.sh
measured only that every swept word produced *an* instruction -- which a word
reaching the `(undecoded.N)` catch-all satisfies just as well as a word decoded
correctly, and so does a word decoded confidently and wrongly.  This closes that
gap: every swept word is put to the vendor tool too, and the two are required
to agree, under exactly the normalisations canon.py already applies to the
corpus and no others.

Two obligations, and they are not the same obligation:

* iga64 decoded the word -- the grammar must render it character for character
  the same.  Falling back to `(undecoded.N)` is a gap, not an agreement.
* iga64 refused the word -- the grammar must reach `(undecoded.N)` and name no
  instruction.  Naming one is the failure this module has actually had: it
  decoded Gen9 with the Xe opcode map and produced a confident wrong mnemonic
  for every Gen9 instruction while nothing failed to decode.

Both are counted strictly.  The refusals are additionally broken down by what
iga64 objected to, because that is not visible from the verdict and the reasons
are not equally about this grammar: iga64 rejects a branch whose target leaves
the kernel, which is a property of the surrounding blob rather than of the
encoding, and it rejects fields in the software-scoreboard block, which this
grammar does not render at all.  The breakdown is reported next to the figure;
it is not subtracted from it.
"""
import collections
import glob
import json
import os
import re
import sys

import canon
from iga_parse import parse as iga_parse

# "byte offset 0x18: error: GED reports invalid value for field Src0RegFile"
ERRLINE = re.compile(r"^byte offset (0x[0-9A-Fa-f]+): (error|warning): (.*)$")
# the line iga64 prints under an error, when it got far enough to name the op
ERRMNEM = re.compile(r"^([A-Za-z][A-Za-z0-9_.]*):\s")
UNDEC = re.compile(r"^\(undecoded\.\d+\)")
# an iga64 rejection message with its varying parts blanked, so the reasons
# group.  Which register was invalid is not the interesting part; that a
# register was invalid is.
NUMS = re.compile(r"0x[0-9A-Fa-f%]+|\b\d+\b")
NAMED = re.compile(r"\b(src\d|dst): [^:]+:")


def base(m):
    return m.split(".")[0].strip().lower()


def normerr(msg):
    return NUMS.sub("#", NAMED.sub(r"\1: R:", msg)).strip()


def load_errors(path, off):
    """Offsets iga64 refused, as {absolute pc: (message, op it reached or None)}.

    stderr is the authority rather than the listing: with --output-on-fail a
    refused word sometimes renders as `illegal` with a trailing comment and
    sometimes as a full instruction with question-marked fields, so the listing
    alone cannot be read as accept/reject.
    """
    bad = {}
    if not os.path.exists(path):
        return bad
    lines = open(path, errors="replace").read().splitlines()
    for i, ln in enumerate(lines):
        m = ERRLINE.match(ln)
        if not m or m.group(2) != "error":
            continue
        pc = off + int(m.group(1), 16)
        mn = None
        if i + 1 < len(lines):
            mm = ERRMNEM.match(lines[i + 1])
            if mm:
                mn = base(mm.group(1))
        prev = bad.get(pc)
        bad[pc] = (m.group(3), mn or (prev[1] if prev else None))
    return bad


def load_ghidra(path):
    rows = {}
    for ln in open(path):
        p = ln.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        rows[int(p[0], 16)] = (int(p[1]), p[2].lower(), p[3])
    return rows


def load_oracle(chunkdir, igadir):
    """{variant: ({pc: (raw, text)}, {pc: (error, op)})}, chunks stitched back."""
    man = json.load(open(os.path.join(chunkdir, "manifest.json")))
    dec = collections.defaultdict(dict)
    bad = collections.defaultdict(dict)
    for m in man:
        var, off, key = m["ghidra"], m["off"], m["key"]
        asm = os.path.join(igadir, key + ".asm")
        if os.path.exists(asm):
            rows = iga_parse(asm)
            with open(asm, "rb") as fh:
                if rows and not fh.read().endswith(b"\n"):
                    rows = rows[:-1]  # a line the formatter did not finish
            for pc, raw, text in rows:
                dec[var][off + pc] = (raw, text)
        bad[var].update(load_errors(os.path.join(igadir, key + ".err"), off))
    return dec, bad


def opdiff(itext, gtext):
    """Which field of the canonical form differs, and how, in one line."""
    ip, gp = canon.parts(itext, False), canon.parts(gtext, True)
    out = []
    for nm, a, b in zip(("mnem", "prefix", "exec", "cond"), ip, gp):
        if a != b:
            out.append("%s %s vs %s" % (nm, a or "-", b or "-"))
    xs, ys = ip[4], gp[4]
    if len(xs) != len(ys):
        out.append("%d operands vs %d" % (len(xs), len(ys)))
    for j, (x, y) in enumerate(zip(xs, ys)):
        if x != y:
            out.append("op%d %s vs %s" % (j, x, y))
    return "; ".join(out[:2]) or "?"


def defined_mnemonics(langdir):
    """Base mnemonics the grammar defines, read off its own constructors."""
    head = re.compile(r'^:\s*"([^"]+)"')
    out = set()
    for f in sorted(glob.glob(os.path.join(langdir, "*_isa.sinc"))):
        for ln in open(f):
            m = head.match(ln)
            if m and not m.group(1).startswith("(undecoded"):
                out.add(base(m.group(1)))
    return out


def run(sections, chunkdir, igadir, ghdir, pcdir, langdir, outfile, show=False, recheck=None, suspect=None):
    secman = json.load(open(os.path.join(sections, "manifest.json")))
    oracle, refused = load_oracle(chunkdir, igadir)
    bl = os.path.join(igadir, "blanked.json")
    blanked = collections.defaultdict(set)
    for b in json.load(open(bl)) if os.path.exists(bl) else []:
        blanked[b["variant"]].add(b["pc"])

    # A length disagreement is also the signature of Ghidra serving another
    # word's prototype, so those PCs are written out for a pass that decodes
    # them on their own; totality.sh feeds that pass back in as one more
    # --recheck dump.  Shuffling the list does not reach these: the colliding
    # partner is not one word but a whole class of them, and one member is
    # decoded before this word whichever order the list is in.
    suspects = collections.defaultdict(list)
    tot = collections.Counter()
    pergroup = collections.defaultdict(collections.Counter)
    pervar = collections.defaultdict(collections.Counter)
    over_kind, over_why = collections.Counter(), collections.Counter()
    gap_by, opnd_by = collections.Counter(), collections.Counter()
    reached, verified = collections.Counter(), collections.Counter()
    ex = collections.defaultdict(list)
    skipped = []
    for m in secman:
        var = m["ghidra"]
        if var not in oracle:
            skipped.append(var)
            continue
        gh = load_ghidra(os.path.join(ghdir, m["key"] + ".txt"))
        rcs = [
            load_ghidra(os.path.join(d, m["key"] + ".txt"))
            for d in (recheck or "").split(",")
            if d and os.path.exists(os.path.join(d, m["key"] + ".txt"))
        ]
        want = [int(x, 16) for x in open(os.path.join(pcdir, m["key"] + ".txt"))]
        swept = m.get("swept", len(want))
        dec, bad, gone = oracle[var], refused[var], blanked[var]
        for idx, pc in enumerate(want):
            group = "opcode sweep" if idx < swept else "branch-target supplement"
            if any(pc in r and r[pc] != gh.get(pc) for r in rcs):
                # decoding this word gave two answers depending on what else
                # was decoded first: Ghidra's per-language prototype cache, not
                # this grammar.  It measures nothing, so it is not scored.
                v = "GHIDRA_UNSTABLE"
                tot[v] += 1
                pergroup[group][v] += 1
                pervar[var][v] += 1
                if len(ex["ghidra_unstable"]) < 12:
                    ex["ghidra_unstable"].append([var, "0x%x" % pc, str(gh.get(pc))] + [str(r.get(pc)) for r in rcs])
                continue
            if pc in gone:
                # the word iga64's formatter died on: it was blanked so the
                # rest of its chunk could be listed, so there is no answer here
                v = "IGA_CRASH"
                tot[v] += 1
                pergroup[group][v] += 1
                pervar[var][v] += 1
                continue
            i = dec.get(pc)
            if i is None:
                # No oracle answer at all: iga64's walk did not land where
                # the words were written.  Reported, never absorbed.
                v = "IGA_NO_ANSWER"
                tot[v] += 1
                pergroup[group][v] += 1
                pervar[var][v] += 1
                continue
            raw, itext = i
            g = gh.get(pc)
            if g is None:
                v = "NOTDUMPED"
            elif g[0] * 2 != len(raw):
                v = "LENGTH"
            elif g[1] != raw.lower():
                v = "BYTES"
            else:
                gtext = g[2]
                gundec = bool(UNDEC.match(gtext.strip()))
                gm = base(canon.mnem_of(gtext, sep_commas=True))
                if not gundec:
                    reached[gm] += 1
                if pc in bad:
                    if gundec:
                        v = "REJECT_OK"
                    else:
                        v = "OVERDECODE"
                        over_kind["op named by both" if bad[pc][1] == gm else "op not reached by iga64"] += 1
                        over_why[normerr(bad[pc][0])] += 1
                        if len(ex["overdecode"]) < 12:
                            ex["overdecode"].append([var, raw, bad[pc][0], gtext])
                else:
                    ic = canon.canon_iga(itext)
                    im = base(ic.split("|")[0])
                    gc = canon.canon_ghidra(gtext)
                    if gundec:
                        v = "GAP"
                        gap_by[im] += 1
                        if len(ex["gap"]) < 12:
                            ex["gap"].append([var, raw, itext.strip(), gtext])
                    elif gc == ic:
                        v = "EXACT"
                        verified[gm] += 1
                    else:
                        v = "OPERANDS" if gm == im else "MNEMONIC"
                        opnd_by[(im, gm, opdiff(canon.strip_iga(itext), gtext))] += 1
                        if len(ex[v.lower()]) < 12:
                            ex[v.lower()].append([var, raw, ic, gc])
            if v in ("LENGTH", "BYTES", "MNEMONIC"):
                suspects[m["key"]].append(pc)
            tot[v] += 1
            pergroup[group][v] += 1
            pervar[var][v] += 1

    if suspect:
        os.makedirs(suspect, exist_ok=True)
        for key, pcs in suspects.items():
            with open(os.path.join(suspect, key + ".txt"), "w") as fh:
                for pc in pcs:
                    fh.write("%x\n" % pc)
        print("wrote %d suspect offsets to %s" % (sum(len(v) for v in suspects.values()), suspect), file=sys.stderr)

    # Two verdicts are not scored either way, because neither tool gave an
    # answer for the word: one where iga64's formatter died and the word had to
    # be blanked to get the rest of its chunk listed, one where Ghidra's
    # prototype cache made the answer depend on what was decoded first.  Both
    # are counted and printed; neither is allowed to flatter or to penalise.
    unscored = tot["IGA_CRASH"] + tot["GHIDRA_UNSTABLE"]
    n = sum(tot.values()) - unscored
    dec_n = tot["EXACT"] + tot["GAP"] + tot["OPERANDS"] + tot["MNEMONIC"]
    rej_n = tot["REJECT_OK"] + tot["OVERDECODE"]
    agree = tot["EXACT"] + tot["REJECT_OK"]
    print(
        f"SWEPT: {n + unscored} words over {len(secman) - len(skipped)} variants "
        f"(no oracle: {', '.join(skipped) or '-'})"
    )
    print("OVERALL %s" % dict(tot))
    if unscored:
        print(
            "  UNSCORED       n=%-7d   %d the vendor tool's formatter died on, "
            "%d whose Ghidra decode depends on what was decoded first"
            % (unscored, tot["IGA_CRASH"], tot["GHIDRA_UNSTABLE"])
        )
    if dec_n:
        print(
            "  iga64 DECODED  n=%-7d agree=%7.3f%%   exact %d | gap %d | operands %d | mnemonic %d"
            % (dec_n, 100 * tot["EXACT"] / dec_n, tot["EXACT"], tot["GAP"], tot["OPERANDS"], tot["MNEMONIC"])
        )
    if rej_n:
        print(
            "  iga64 REFUSED  n=%-7d agree=%7.3f%%   undecoded as required %d | overdecoded %d"
            % (rej_n, 100 * tot["REJECT_OK"] / rej_n, tot["REJECT_OK"], tot["OVERDECODE"])
        )
    print("  COMBINED       n=%-7d agree=%7.3f%%" % (n, 100 * agree / n if n else 0))
    print("\nBY GROUP")
    for grp, sc in sorted(pergroup.items()):
        t = sum(sc.values()) - sc["IGA_CRASH"] - sc["GHIDRA_UNSTABLE"]
        a = sc["EXACT"] + sc["REJECT_OK"]
        d = sc["EXACT"] + sc["GAP"] + sc["OPERANDS"] + sc["MNEMONIC"]
        print(
            "  %-26s n=%-7d agree=%7.3f%%   iga64 decoded %d of them, %.2f%% of those exact"
            % (grp, t, 100 * a / t, d, 100 * sc["EXACT"] / d if d else 0)
        )
    print("\nBY VARIANT")
    for var, s in sorted(pervar.items()):
        t = sum(s.values()) - s["IGA_CRASH"] - s["GHIDRA_UNSTABLE"]
        a = s["EXACT"] + s["REJECT_OK"]
        rest = {k: v for k, v in s.items() if k not in ("EXACT", "REJECT_OK")}
        print("  %-6s n=%-7d agree=%7.3f%%  %s" % (var, t, 100 * a / t, rest))
    print("\nOVERDECODE: iga64 refused, the grammar named an instruction anyway")
    for kind, c in over_kind.most_common():
        print("  %8d  %s" % (c, kind))
    print("\n  ...by what iga64 objected to")
    for why, c in over_why.most_common(25):
        print("    %8d  %s" % (c, why))
    print("\nGAP: iga64 decoded, the grammar reached the catch-all (by iga64 mnemonic)")
    for a, c in gap_by.most_common(25):
        print("  %8d  %s" % (c, a))
    print("\nRENDERED DIFFERENTLY: both decoded the word, the text differs")
    for (a, b, d), c in opnd_by.most_common(25):
        print("  %8d  %-8s -> %-8s %s" % (c, a, b, d))
    defined = defined_mnemonics(langdir)
    print("\nMNEMONIC COVERAGE  (%d defined by the grammar)" % len(defined))
    print("  reached  %3d/%d" % (len(defined & set(reached)), len(defined)))
    print(
        "  verified %3d/%d  (reached, and rendered exactly as iga64 does)"
        % (len(defined & set(verified)), len(defined))
    )
    print("  never reached             : %s" % (", ".join(sorted(defined - set(reached))) or "-"))
    print("  reached but never verified: %s" % (", ".join(sorted((defined & set(reached)) - set(verified))) or "-"))
    if show:
        print("\nEXAMPLES")
        for kind, rows in sorted(ex.items()):
            print(" ", kind)
            for r in rows[:8]:
                print("    " + " | ".join(str(x) for x in r))
    json.dump(
        dict(
            total=dict(tot),
            pervar={k: dict(v) for k, v in pervar.items()},
            pergroup={k: dict(v) for k, v in pergroup.items()},
            overdecode_kind=dict(over_kind),
            overdecode_why=dict(over_why),
            gap_by_mnemonic=dict(gap_by),
            rendered_differently=[[list(k), v] for k, v in opnd_by.most_common(300)],
            defined=sorted(defined),
            reached=dict(reached),
            verified=dict(verified),
            examples={k: v for k, v in ex.items()},
        ),
        open(outfile, "w"),
        indent=1,
    )
    return tot


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Word-for-word agreement with iga64 over the swept space.")
    ap.add_argument("sections", help="directory holding the per-variant manifest.json")
    ap.add_argument("chunks", help="directory holding the chunked oracle manifest.json")
    ap.add_argument("iga", help="directory of iga64 .asm/.err output")
    ap.add_argument("ghidra", help="directory of Ghidra .txt output")
    ap.add_argument("pcs", help="directory of swept-offset lists")
    ap.add_argument("languages", help="data/languages, for the defined mnemonic set")
    ap.add_argument("-o", "--out", default="sweep_agreement.json")
    ap.add_argument("-x", "--examples", action="store_true")
    ap.add_argument("--recheck", help="comma-separated Ghidra dumps of the same words in other orders")
    ap.add_argument("--suspect-out", help="write the offsets that need decoding on their own here")
    a = ap.parse_args()
    t = run(a.sections, a.chunks, a.iga, a.ghidra, a.pcs, a.languages, a.out, a.examples, a.recheck, a.suspect_out)
    scored_bad = sum(v for k, v in t.items() if k not in ("EXACT", "REJECT_OK", "IGA_CRASH", "GHIDRA_UNSTABLE"))
    sys.exit(1 if scored_bad else 0)
