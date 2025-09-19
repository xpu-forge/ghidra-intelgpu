#!/usr/bin/env python3
"""Analyze opcode frequency distribution across Intel GPU ZE Binary test files.

Walks all .bin files in a directory, extracts opcodes from .text sections,
and reports frequency tables per-target and overall.

Usage:
    python3 opcode_frequency.py [test/kernels/]
    python3 opcode_frequency.py --csv
    python3 opcode_frequency.py --top 30
"""

import argparse
import csv
import os
import struct
import sys
from collections import Counter

EM_INTELGT = 205
ELF_MAGIC = b'\x7fELF'

GFXCORE_NAMES = {
    0x0C: 'Gen9', 0x0D: 'Gen11', 0x0E: 'Gen12', 0x0F: 'Xe-LP',
    0x11: 'Xe-HPG', 0x12: 'Xe-HPC', 0x13: 'Xe-LPG',
    0x14: 'Xe2-HPG', 0x15: 'Xe2-LPG',
}


def load_opcode_names(project_dir):
    """Load opcode mnemonic names from docs/opcodes.csv."""
    names = {}
    csv_path = os.path.join(project_dir, 'docs', 'opcodes.csv')
    if not os.path.exists(csv_path):
        return names
    with open(csv_path, newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                opc = int(row['opcode_hex'], 16)
                names[opc] = row['mnemonic']
            except (ValueError, KeyError):
                continue
    return names


def extract_opcodes(data):
    """Extract opcodes from a ZE Binary ELF. Returns (gfxcore, list_of_opcodes) or None."""
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return None
    if data[4] != 2 or data[5] != 1:
        return None
    e_machine = struct.unpack_from('<H', data, 18)[0]
    if e_machine != EM_INTELGT:
        return None

    e_flags = struct.unpack_from('<I', data, 48)[0]
    gfx_core = (e_flags >> 8) & 0xFF
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize = struct.unpack_from('<H', data, 58)[0]
    e_shnum = struct.unpack_from('<H', data, 60)[0]
    e_shstrndx = struct.unpack_from('<H', data, 62)[0]

    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        return (gfx_core, [])

    # Read sections
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + 64 > len(data):
            break
        sh_name_off = struct.unpack_from('<I', data, off)[0]
        sh_type = struct.unpack_from('<I', data, off + 4)[0]
        sh_flags = struct.unpack_from('<Q', data, off + 8)[0]
        sh_offset = struct.unpack_from('<Q', data, off + 24)[0]
        sh_size = struct.unpack_from('<Q', data, off + 32)[0]
        sections.append((sh_name_off, sh_type, sh_flags, sh_offset, sh_size))

    # Resolve names
    strtab = b''
    if e_shstrndx < len(sections):
        _, _, _, st_off, st_size = sections[e_shstrndx]
        strtab = data[st_off:st_off + st_size]

    opcodes = []
    for sh_name_off, sh_type, sh_flags, sh_offset, sh_size in sections:
        end = strtab.find(b'\x00', sh_name_off)
        name = strtab[sh_name_off:end].decode('ascii', errors='replace') if end > sh_name_off else ''
        is_text = name.startswith('.text') and sh_type == 1
        if not is_text:
            continue

        pos = 0
        while pos < sh_size:
            if sh_offset + pos + 4 > len(data):
                break
            dw0 = struct.unpack_from('<I', data, sh_offset + pos)[0]
            opcode = dw0 & 0x7F
            compacted = (dw0 >> 29) & 1
            instr_size = 8 if compacted else 16
            if pos + instr_size > sh_size:
                break
            opcodes.append(opcode)
            pos += instr_size

    return (gfx_core, opcodes)


def main():
    parser = argparse.ArgumentParser(
        description='Analyze opcode frequency in Intel GPU ZE Binary files.')
    parser.add_argument('directory', nargs='?', default='test/kernels',
                        help='Directory containing .bin files (default: test/kernels)')
    parser.add_argument('--csv', action='store_true', help='Output as CSV')
    parser.add_argument('--top', type=int, default=20,
                        help='Show top N most common opcodes (default: 20)')
    args = parser.parse_args()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    project_dir = os.path.dirname(script_dir)

    opcode_names = load_opcode_names(project_dir)

    search_dir = args.directory
    if not os.path.isabs(search_dir):
        search_dir = os.path.join(project_dir, search_dir)

    if not os.path.isdir(search_dir):
        print(f"Error: directory not found: {search_dir}", file=sys.stderr)
        sys.exit(1)

    bin_files = sorted(f for f in os.listdir(search_dir) if f.endswith('.bin'))
    if not bin_files:
        print(f"No .bin files found in {search_dir}", file=sys.stderr)
        sys.exit(1)

    overall = Counter()
    per_target = {}  # gfxcore -> Counter
    file_count = 0

    for fname in bin_files:
        filepath = os.path.join(search_dir, fname)
        try:
            with open(filepath, 'rb') as f:
                data = f.read()
        except OSError:
            continue
        result = extract_opcodes(data)
        if result is None:
            continue
        gfx_core, opcodes = result
        if not opcodes:
            continue

        file_count += 1
        overall.update(opcodes)
        target_name = GFXCORE_NAMES.get(gfx_core, f'0x{gfx_core:02X}')
        if target_name not in per_target:
            per_target[target_name] = Counter()
        per_target[target_name].update(opcodes)

    if args.csv:
        writer = csv.writer(sys.stdout)
        writer.writerow(['opcode_hex', 'mnemonic', 'count', 'percentage'])
        total = sum(overall.values())
        for opc, count in overall.most_common():
            name = opcode_names.get(opc, '???')
            pct = 100.0 * count / total if total else 0
            writer.writerow([f'0x{opc:02X}', name, count, f'{pct:.2f}'])
        return

    total = sum(overall.values())
    print(f"Opcode Frequency Report")
    print(f"  Files analyzed: {file_count} ZE Binaries")
    print(f"  Total instructions: {total}")
    print(f"  Unique opcodes: {len(overall)}")
    print()

    # Overall top-N
    print(f"Top {args.top} opcodes (overall):")
    print(f"  {'Opcode':<8s} {'Mnemonic':<12s} {'Count':>8s} {'Pct':>7s}")
    print(f"  {'-' * 38}")
    for opc, count in overall.most_common(args.top):
        name = opcode_names.get(opc, '???')
        pct = 100.0 * count / total if total else 0
        print(f"  0x{opc:02X}     {name:<12s} {count:>8d} {pct:>6.1f}%")
    print()

    # Per-target breakdown
    if len(per_target) > 1:
        print("Per-target breakdown:")
        for target_name in sorted(per_target.keys()):
            counter = per_target[target_name]
            t_total = sum(counter.values())
            print(f"\n  {target_name} ({t_total} instructions):")
            print(f"    {'Opcode':<8s} {'Mnemonic':<12s} {'Count':>8s} {'Pct':>7s}")
            for opc, count in counter.most_common(10):
                name = opcode_names.get(opc, '???')
                pct = 100.0 * count / t_total if t_total else 0
                print(f"    0x{opc:02X}     {name:<12s} {count:>8d} {pct:>6.1f}%")


if __name__ == '__main__':
    main()
