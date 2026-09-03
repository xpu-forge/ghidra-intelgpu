#!/usr/bin/env python3
"""Enumerate the source-modifier and conditional-modifier fields per opcode.

data/encoding/encoding.json carried one source-modifier table and one
conditional-modifier table per platform, applied to every opcode.  The sweep
against iga64 shows that is not how the vendor tool reads them: on `and`, `or`,
`xor` and `not` the source-modifier value 2 is a bitwise complement and prints
`~`, not `-`; and on a dozen opcodes -- `fbh`, `cbit`, `bfi1`, `mach`, `rol`,
... -- neither field is a modifier at all and iga64 prints nothing for any of
its values while still accepting the word.  Rendering one table everywhere put
a modifier or a conditional modifier on ~9,000 of the 480,000 swept words that
the vendor tool does not put there.

So enumerate, the same way every other table in encoding.json was obtained:
hold a real corpus instruction fixed, substitute the opcode, drive the field
over its whole range, and record what iga64 prints -- per opcode, per platform.
Nothing is extrapolated between opcodes or between platforms.

Writes data/encoding/opmod.json.  Needs the container from docs/ENCODING.md.

  python3 scripts/accuracy/probe_modifiers.py <sections-dir> <iga-dir> [image]
"""
import json
import os
import re
import subprocess
import sys
import tempfile

import canon
from iga_parse import parse as iga_parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
ERR = re.compile(r"^byte offset (0x[0-9A-Fa-f]+): error:")
# (field, byte, mask, shift, number of values, which rendered operand it is on)
FIELDS = [
    ("src0mod", 5, 0x30, 4, 4, 1),
    ("src1mod", 15, 0x03, 0, 4, 2),
    ("condmod", 11, 0xF0, 4, 16, None),
]


NBASE = 3
REGOP = re.compile(r"^(-|\(abs\)|-\(abs\)|~)?[a-z]+\d")


def base_words(sections, igadir):
    """Several 128-bit two-source register/register `add`s per platform.

    Both sources have to be registers: a base whose src1 is an immediate has no
    source-1 modifier to render, and the probe would then conclude -- wrongly,
    and for every opcode at once -- that no opcode renders one.  More than one
    base per platform, and the results required to agree, because a conclusion
    that holds for one instruction's other field values is not yet a conclusion
    about the opcode.
    """
    man = json.load(open(os.path.join(sections, "manifest.json")))
    out = {}
    for m in man:
        p = os.path.join(igadir, m["key"] + ".asm")
        if not m.get("iga") or len(out.get(m["iga"], ())) >= NBASE or not os.path.exists(p):
            continue
        for _pc, raw, text in iga_parse(p):
            if len(raw) != 32:
                continue
            mn, _pfx, _ex, _cond, ops = canon.parts(canon.strip_iga(text), False)
            if mn != "add" or len(ops) != 3:
                continue
            if not (REGOP.match(ops[1]) and REGOP.match(ops[2])):
                continue
            got = out.setdefault(m["iga"], [])
            if raw not in got and len(got) < NBASE:
                got.append(raw)
    return out


def build(raw, opcode, byi, mask, shift, value):
    w = bytearray(bytes.fromhex(raw))
    w[0] = (w[0] & 0x80) | opcode
    w[byi] = (w[byi] & ~mask & 0xFF) | (value << shift)
    return bytes(w)


def run(sections, igadir, image):
    bases = base_words(sections, igadir)
    if len(bases) != 4 or any(len(v) < 2 for v in bases.values()):
        have = {k: len(v) for k, v in bases.items()}
        sys.exit("need at least two corpus reg/reg `add`s per platform, found: %s" % have)
    work = tempfile.mkdtemp()
    meta = {}
    for plat, raws in bases.items():
        blob, ms = bytearray(), []
        for b, raw in enumerate(raws):
            for fld, byi, mask, shift, n, _opidx in FIELDS:
                for opcode in range(128):
                    for v in range(n):
                        blob += build(raw, opcode, byi, mask, shift, v)
                        ms.append((b, fld, opcode, v))
        open(os.path.join(work, plat + ".krn"), "wb").write(bytes(blob))
        meta[plat] = ms
    with open(os.path.join(work, "jobs.txt"), "w") as fh:
        for plat in bases:
            fh.write(f"{plat} {plat}\n")
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{work}:/s:ro",
            "-v",
            f"{work}:/o",
            image,
            "bash",
            "-c",
            "while read k p; do iga64 -d -p=$p -Xprint-pc -Xprint-bits -Xprint-hex-floats "
            "--output-on-fail -o /o/$k.asm /s/$k.krn 2>/o/$k.err || true; done < /o/jobs.txt",
        ],
        check=True,
    )
    out = {}
    for plat, ms in meta.items():
        rows = iga_parse(os.path.join(work, plat + ".asm"))
        errs = set()
        for ln in open(os.path.join(work, plat + ".err"), errors="replace"):
            m = ERR.match(ln)
            if m:
                errs.add(int(m.group(1), 16))
        seen = {}
        for (b, fld, opcode, v), (pc, _raw, text) in zip(ms, rows):
            mn, _pfx, _ex, cond, ops = canon.parts(canon.strip_iga(text), False)
            if pc in errs:
                continue  # the word was refused; it says nothing about the field
            if fld == "condmod":
                got = cond
            else:
                o = ops[1 if fld == "src0mod" else 2] if len(ops) > (1 if fld == "src0mod" else 2) else ""
                m = re.match(r"^(-\(abs\)|\(abs\)|~|-)", o)
                got = m.group(1) if m else ""
            seen.setdefault((fld, opcode, v), {})[b] = (mn, got)
        tab = out.setdefault(plat, {})
        for (fld, opcode, v), per in sorted(seen.items()):
            answers = {a for _mn, a in per.values()}
            n = 4 if fld != "condmod" else 16
            rec = tab.setdefault(fld, {}).setdefault(
                "%d" % opcode, dict(mnemonic=sorted(per.values())[0][0], values=[None] * n)
            )
            # one answer from every base that decoded it, or nothing is recorded
            rec["values"][v] = answers.pop() if len(answers) == 1 else None
            if answers:
                rec.setdefault("disputed", []).append(v)
    dest = os.path.join(ROOT, "data", "encoding", "opmod.json")
    json.dump(out, open(dest, "w"), indent=1, sort_keys=True)
    print("wrote", dest)


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "igaoracle:full")
