#!/usr/bin/env python3
"""Extract .text.* sections from the Intel GPU ZE-binary test corpus.

Output files are keyed by the CONTENT HASH of the containing ELF plus the
section name, not by basename: the corpus has several distinct binaries that
share a basename stem across platforms, and name-keying would silently compare
one kernel's decode against another kernel's ground truth.
"""
import glob
import hashlib
import json
import os
import sys

from elftools.elf.elffile import ELFFile

# iga64 platform argument, derived from the ocloc -device name embedded in the
# corpus filenames.  gen9=skl, tgllp=Xe-LP, dg2/mtl=Xe-HPG (Xe-LPG is the same
# IGA platform), pvc=Xe-HPC, bmg=Xe2.
PLAT = {"gen9": "9", "tgllp": "12p1", "dg2": "12p71", "mtl": "12p71", "pvc": "12p72", "bmg": "2"}
# Ghidra language variant for the same platform.
GHVAR = {"gen9": "Gen9", "tgllp": "Gen12", "dg2": "XeHPG", "mtl": "XeHPG", "pvc": "XeHPC", "bmg": "Xe2"}


def plat_of(name):
    for k in PLAT:
        if f"_{k}_" in name or name.endswith(f"_{k}") or f"_{k}." in name:
            return k
    return None


def main(indir, outdir):
    os.makedirs(outdir, exist_ok=True)
    man = []
    for path in sorted(glob.glob(os.path.join(indir, "*.bin"))):
        base = os.path.basename(path)[:-4]
        p = plat_of(base)
        if p is None:
            print("NO_PLATFORM", base, file=sys.stderr)
            continue
        blob = open(path, "rb").read()
        h = hashlib.sha256(blob).hexdigest()[:12]
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            etype = elf.header["e_type"]
            for sec in elf.iter_sections():
                if not sec.name.startswith(".text"):
                    continue
                data = sec.data()
                if not data:
                    continue
                key = f'{h}.{sec.name.replace(".", "_")}'
                op = os.path.join(outdir, key + ".krn")
                with open(op, "wb") as o:
                    o.write(data)
                man.append(
                    dict(
                        key=key,
                        src=path,
                        base=base,
                        section=sec.name,
                        platform=p,
                        iga=PLAT[p],
                        ghidra=GHVAR[p],
                        etype=str(etype),
                        size=len(data),
                        addr=sec["sh_addr"],
                    )
                )
    json.dump(man, open(os.path.join(outdir, "manifest.json"), "w"), indent=1)
    print(f'{len(man)} sections from {len(set(m["src"] for m in man))} binaries')


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
