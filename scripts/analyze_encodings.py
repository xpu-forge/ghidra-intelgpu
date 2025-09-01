#!/usr/bin/env python3
"""Analyze Intel GPU instruction encodings from iga64 disassembly output.

Parses iga64 -d output to build a database of instruction encodings,
helping validate Sleigh opcode patterns against real binaries.

Usage:
    iga64 -d -p xe-hpg kernel.bin > disasm.txt
    python3 analyze_encodings.py disasm.txt

Output:
    - Opcode frequency table
    - Encoding field distributions
    - Unknown/unhandled instruction patterns
"""

import re
import sys
from collections import Counter, defaultdict


def parse_iga_line(line):
    """Parse a single iga64 disassembly line.

    Format: [offset] hex_bytes  mnemonic operands  // comment
    Example: [0010] 00800001 20050220  mov (8)  r4.0<1>:ud  r1.0<1;1,0>:ud
    """
    # Match offset + hex bytes + instruction
    m = re.match(r'\[([0-9a-f]+)\]\s+((?:[0-9a-f]{8}\s*)+)\s+(\S+)\s*(.*)', line, re.I)
    if not m:
        return None

    offset = int(m.group(1), 16)
    hex_bytes = m.group(2).strip()
    mnemonic = m.group(3)
    operands = m.group(4).strip()

    # Parse hex words
    words = hex_bytes.split()
    raw_bytes = b''
    for w in words:
        raw_bytes += int(w, 16).to_bytes(4, 'little')

    # Extract opcode from first byte
    opcode = raw_bytes[0] & 0x7F if raw_bytes else 0
    compact = (raw_bytes[3] >> 5) & 1 if len(raw_bytes) >= 4 else 0
    exec_size_bits = (raw_bytes[1] & 0x0F) if len(raw_bytes) >= 2 else 0

    return {
        'offset': offset,
        'mnemonic': mnemonic,
        'operands': operands,
        'opcode': opcode,
        'compact': compact,
        'exec_size_bits': exec_size_bits,
        'size': len(raw_bytes),
        'raw': raw_bytes.hex(),
    }


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <iga64_disasm.txt>")
        sys.exit(1)

    filename = sys.argv[1]
    instructions = []

    with open(filename) as f:
        for line in f:
            line = line.strip()
            parsed = parse_iga_line(line)
            if parsed:
                instructions.append(parsed)

    if not instructions:
        print("No instructions parsed. Check input format.")
        sys.exit(1)

    # Statistics
    mnemonic_counts = Counter(i['mnemonic'] for i in instructions)
    opcode_counts = Counter(i['opcode'] for i in instructions)
    compact_count = sum(1 for i in instructions if i['compact'])
    total = len(instructions)

    print(f"Total instructions: {total}")
    print(f"Compacted: {compact_count} ({100*compact_count/total:.1f}%)")
    print(f"Uncompacted: {total - compact_count} ({100*(total-compact_count)/total:.1f}%)")
    print()

    print("=== Mnemonic Frequency ===")
    for mnem, count in mnemonic_counts.most_common():
        print(f"  {mnem:20s} {count:6d} ({100*count/total:.1f}%)")
    print()

    print("=== Opcode Frequency ===")
    for opc, count in opcode_counts.most_common():
        print(f"  0x{opc:02X} {count:6d} ({100*count/total:.1f}%)")


if __name__ == '__main__':
    main()
