#!/usr/bin/env python3
"""Parse `iga64 -d -Xprint-pc -Xprint-bits` output into (pc, bytes, text)."""
import re
import sys

# /* [01B8]                    00207A02`60020069 */   shl (16|M0) ...
LINE = re.compile(r"^/\*\s*\[([0-9A-Fa-f]+)\]\s+([0-9A-Fa-f`]+)\s*\*/(.*)$")


def parse(path):
    out = []
    for ln in open(path, errors="replace"):
        m = LINE.match(ln.rstrip("\n"))
        if not m:
            continue
        pc = int(m.group(1), 16)
        dwords = m.group(2).split("`")  # printed high dword first
        raw = b"".join(int(d, 16).to_bytes(4, "little") for d in reversed(dwords))
        out.append((pc, raw.hex(), m.group(3).strip()))
    return out


if __name__ == "__main__":
    for pc, b, t in parse(sys.argv[1]):
        print(f"{pc:08x}\t{b}\t{t}")
