#!/usr/bin/env python3
"""Drive run_iga.sh over the chunked sweep, and get past iga64's own crashes.

iga64 renders a small number of words -- two in the 480,000 swept here, and
only ones this sweep reaches -- by writing a partial line into the listing and
then emitting nothing more of it, while continuing to report errors for the
rest of the file on stderr.  Every word after such a word would otherwise have
no oracle answer at all, and silently comparing against a truncated line is
worse than having no answer.

So: run the chunks, find any chunk whose listing is short, blank the word that
stopped it, and run those chunks again.  A blanked word is recorded by absolute
offset and reported as its own verdict.  It is never scored -- the oracle did
not answer for it, and guessing on its behalf is the mistake this whole harness
exists to catch.
"""
import json
import os
import subprocess
import sys

from iga_parse import parse

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_ROUNDS = 8


def listed(asm):
    """Offsets iga64 listed, dropping a final line it did not finish writing."""
    if not os.path.exists(asm):
        return [], True
    rows = parse(asm)
    with open(asm, "rb") as fh:
        whole = fh.read().endswith(b"\n")
    if rows and not whole:
        rows = rows[:-1]  # the line the formatter died in the middle of
    return [r[0] for r in rows], whole


def short_chunks(chunkdir, igadir):
    """(key, first unlisted local offset) for every chunk with words missing."""
    man = json.load(open(os.path.join(chunkdir, "manifest.json")))
    out = []
    for m in man:
        got, _whole = listed(os.path.join(igadir, m["key"] + ".asm"))
        if len(got) >= m["words"]:
            continue
        # the listing stops at the offending word, so the first offset past the
        # last one listed is the word that stopped it
        blob = open(os.path.join(chunkdir, m["key"] + ".krn"), "rb").read()
        nxt = 0
        if got:
            last = got[-1]
            nxt = last + (8 if (blob[last + 3] & 0x20) else 16)
        out.append((m["key"], nxt))
    return out


def blank(chunkdir, key, off):
    """Neutralise one word: zeros decode as `illegal`, at either length."""
    p = os.path.join(chunkdir, key + ".krn")
    b = bytearray(open(p, "rb").read())
    n = 8 if (b[off + 3] & 0x20) else 16
    word = bytes(b[off : off + n])
    b[off : off + n] = b"\x00" * n
    open(p, "wb").write(bytes(b))
    return n, word


def main(chunkdir, igadir, image):
    man = {m["key"]: m for m in json.load(open(os.path.join(chunkdir, "manifest.json")))}
    blanked = []
    for rnd in range(MAX_ROUNDS):
        subprocess.run(
            [os.path.join(HERE, "run_iga.sh"), chunkdir, igadir, image],
            check=True,
            env=dict(os.environ, IGA_KEEP_FAILED="1"),
        )
        short = short_chunks(chunkdir, igadir)
        if not short:
            break
        print(f"round {rnd + 1}: {len(short)} chunk(s) cut short by the vendor tool's formatter")
        for key, off in short:
            n, word = blank(chunkdir, key, off)
            absolute = man[key]["off"] + off
            blanked.append(dict(variant=man[key]["ghidra"], pc=absolute, bytes=word.hex(), length=n))
            print(f"  {man[key]['ghidra']} +0x{absolute:x}: {word.hex()} -- neutralised, left unscored")
    else:
        print(f"still short after {MAX_ROUNDS} rounds; the remaining words are reported as unanswered")
    json.dump(blanked, open(os.path.join(igadir, "blanked.json"), "w"), indent=1)
    print(f"words the oracle could not be made to answer for: {len(blanked)}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "igaoracle:full")
