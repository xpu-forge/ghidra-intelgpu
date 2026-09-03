#!/usr/bin/env python3
"""Generate the pseudo-random instruction-word sweep, shaped so the rest of
this harness consumes it unchanged.

The words are the ones this directory has swept since the totality check was
added: seed 20260901, sixteen random bytes drawn per word, the opcode field
[6:0] driven over its whole range by the word's index, the compaction bit [29]
cleared on every third word and set on the rest, and the variants drawn in that
order from one stream.  Nothing about *which* words are swept changes here.

Two things about where they are put do.

**They are packed at their own lengths.**  A compacted word *is* eight bytes --
bytes 8..15 of the sixteen drawn are not part of it -- so only the bytes the
word occupies are emitted.  The old sixteen-byte slot layout was fine while
Ghidra was the only reader, because Ghidra is handed the offsets to decode at
and cannot drift.  It does not survive a reader that walks the stream: after an
eight-byte compacted word, iga64 decodes bytes 8..15 of the slot as another
instruction, that one is sixteen bytes long about half the time, and the walk
lands inside the next slot and stays out of step from there on.  Packing puts
the vendor tool's walk on exactly the swept words -- verified rather than
assumed: the report checks that the offsets iga64 reports are the ones written
here, and says so if they are not.

**The oracle gets the same words in chunks.**  iga64 renders a handful of words
-- two in 480,000, both reached only by this sweep -- by writing a partial line
and then emitting no more of the listing, while still reporting errors for the
rest of the file.  Whole-file input would lose the listing for every word after
the first such word.  Chunking bounds that to one chunk, which sweep_iga.py
then re-runs with the offending word neutralised.  Ghidra is given the whole
blob, which it has no trouble with, so the two sides still decode identical
bytes at identical offsets.

**A branch-target supplement is appended.**  `iga64` will not decode a branch
whose target leaves the kernel or lands in the middle of an instruction, and a
random 32-bit target in a 1.28 MB blob does neither with probability about
0.0003.  Every `if`, `else`, `endif`, `while`, `break`, `goto`, `join` and
`jmpi` in the opcode sweep is therefore refused for a reason that is about the
surrounding blob rather than about the encoding, and those eight mnemonics can
be reached but never confirmed.  The supplement is drawn exactly like the
sweep -- same stream, opcode over its whole range -- and then has its JIP and
UIP dwords set to the offset of an instruction start picked from the blob.  It
is not a hand-written branch: nothing about the word says it is a branch, the
opcode still comes from the sweep, and the oracle still decides what each word
means.  The two groups are reported separately.

Gen9 is written with no iga64 platform.  Its opcode map was never derived, this
module decodes only its lengths, and there is no Gen9 ground truth here to
compare against; it is swept for totality and excluded from the agreement
figures.
"""
import json
import os
import random
import sys

SEED = 20260901
CHUNK = 1000
# Words appended per variant after the opcode sweep, whose two branch-target
# dwords are made to point at a real instruction start inside the blob.
TARGETED = 20000
# Ghidra language variant -> iga64 -p= platform.  Gen9 has none, on purpose.
VARIANTS = [
    ("Gen9", None),
    ("Gen12", "12p1"),
    ("XeHPG", "12p71"),
    ("XeHPC", "12p72"),
    ("Xe2", "2"),
]
CMPT_BYTE, CMPT_BIT = 3, 0x20  # compaction is bit [29]: byte 3, bit 5


def words(n, seed=SEED, targeted=TARGETED):
    """Yield (variant, iga-platform, [word-bytes], first targeted index)."""
    rnd = random.Random(seed)
    # a stream of its own, so the sweep words stay bit-for-bit the ones this
    # directory has swept since the totality check was added
    trnd = random.Random(seed ^ 0x7A46E7)
    for var, plat in VARIANTS:
        out = []
        for i in range(n):
            w = bytearray(rnd.getrandbits(8) for _ in range(16))
            w[0] = (w[0] & 0x80) | (i % 128)  # sweep the opcode field
            if i % 3 == 0:
                w[CMPT_BYTE] &= ~CMPT_BIT  # 128-bit form
                out.append(bytes(w))
            else:
                w[CMPT_BYTE] |= CMPT_BIT  # compacted form: 8 bytes, not 16
                out.append(bytes(w[:8]))
        # the supplement: 128-bit throughout, because the branch forms that
        # need it have no compacted encoding to carry two targets in
        for i in range(targeted):
            w = bytearray(trnd.getrandbits(8) for _ in range(16))
            w[0] = (w[0] & 0x80) | (i % 128)
            w[CMPT_BYTE] &= ~CMPT_BIT
            out.append(bytes(w))
        yield var, plat, out, n


def main(secdir, pcdir, chunkdir, n, chunk=CHUNK, targeted=TARGETED):
    for d in (secdir, pcdir, chunkdir):
        os.makedirs(d, exist_ok=True)
    secman, chunkman = [], []
    for var, plat, ws, first in words(n, targeted=targeted):
        blob, pcs, off = bytearray(), [], 0
        for w in ws:
            blob += w
            pcs.append(off)
            off += len(w)
        # JIP sits in [127:96] and UIP in [95:64], both byte offsets from the
        # start of the instruction.  Point them at instruction starts, so a
        # word iga64 reads as a branch is refused, if at all, for what it
        # encodes rather than for where it is.
        rnd = random.Random(SEED ^ 0x7A46E7)
        for k in range(first, len(ws)):
            pc = pcs[k]
            for lo in (8, 12):
                blob[pc + lo : pc + lo + 4] = ((rnd.choice(pcs) - pc) & 0xFFFFFFFF).to_bytes(4, "little")
        with open(os.path.join(secdir, var + ".krn"), "wb") as fh:
            fh.write(bytes(blob))
        with open(os.path.join(pcdir, var + ".txt"), "w") as fh:
            for p in pcs:
                fh.write("%x\n" % p)
        secman.append(
            dict(
                key=var,
                platform=var,
                iga=None,
                ghidra=var,
                size=len(blob),
                addr=0,
                swept=first,
                targeted=len(ws) - first,
            )
        )
        if plat is None:
            continue
        for c in range(0, len(ws), chunk):
            lo = pcs[c]
            hi = pcs[c + chunk] if c + chunk < len(ws) else len(blob)
            key = "%s.%03d" % (var, c // chunk)
            with open(os.path.join(chunkdir, key + ".krn"), "wb") as fh:
                fh.write(bytes(blob[lo:hi]))
            chunkman.append(
                dict(key=key, platform=var, iga=plat, ghidra=var, off=lo, size=hi - lo, words=min(chunk, len(ws) - c))
            )
        print(f"{var}: {first} swept + {len(ws) - first} branch-target words, {len(blob)} bytes")
    json.dump(secman, open(os.path.join(secdir, "manifest.json"), "w"), indent=1)
    json.dump(chunkman, open(os.path.join(chunkdir, "manifest.json"), "w"), indent=1)
    print(f"{len(chunkman)} oracle chunks of up to {chunk} words")


if __name__ == "__main__":
    main(
        sys.argv[1],
        sys.argv[2],
        sys.argv[3],
        int(sys.argv[4]) if len(sys.argv) > 4 else 120000,
        targeted=int(sys.argv[5]) if len(sys.argv) > 5 else TARGETED,
    )
