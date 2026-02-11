#!/usr/bin/env python3
"""Count how many instruction opcodes in a ZE Binary ELF are in the opcode table.

This measures opcode *recognition* and nothing else.  It says nothing about
whether the operands are decoded correctly, and it cannot: it never looks at
them.  This module once reported 100% here while agreeing with Intel's own
disassembler on 0.4% of instructions, because the opcode table it was checked
against was itself wrong.  For accuracy, diff rendered operands against iga64 --
see docs/ACCURACY.md and docs/ENCODING.md.

Usage:
    python3 decode_coverage.py [test/kernels/]
    python3 decode_coverage.py --csv  # Output as CSV
"""

import argparse
import csv
import os
import struct
import sys

EM_INTELGT = 205
ELF_MAGIC = b'\x7fELF'


def load_opcode_table(csv_path):
    """Load known opcodes from docs/opcodes.csv."""
    opcodes = {}
    if not os.path.exists(csv_path):
        return opcodes
    with open(csv_path, newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                opc = int(row['opcode_hex'], 16)
                opcodes[opc] = row['mnemonic']
            except (ValueError, KeyError):
                continue
    return opcodes


def parse_elf_sections(data):
    """Parse ELF64 headers and return list of (name, offset, size, flags) for sections."""
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return None, []
    ei_class = data[4]
    if ei_class != 2:  # Must be ELF64
        return None, []
    e_machine = struct.unpack_from('<H', data, 18)[0]
    if e_machine != EM_INTELGT:
        return None, []

    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize = struct.unpack_from('<H', data, 58)[0]
    e_shnum = struct.unpack_from('<H', data, 60)[0]
    e_shstrndx = struct.unpack_from('<H', data, 62)[0]

    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        return e_machine, []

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
        sections.append((i, sh_name_off, sh_type, sh_flags, sh_offset, sh_size))

    # Resolve section names from shstrtab
    named_sections = []
    if e_shstrndx < len(sections):
        _, _, _, _, strtab_off, strtab_size = sections[e_shstrndx]
        strtab = data[strtab_off:strtab_off + strtab_size]
        for idx, name_off, sh_type, sh_flags, sh_offset, sh_size in sections:
            end = strtab.find(b'\x00', name_off)
            name = strtab[name_off:end].decode('ascii', errors='replace') if end > name_off else ''
            named_sections.append((name, sh_type, sh_flags, sh_offset, sh_size))
    else:
        for idx, name_off, sh_type, sh_flags, sh_offset, sh_size in sections:
            named_sections.append(('', sh_type, sh_flags, sh_offset, sh_size))

    return e_machine, named_sections


def walk_instructions(data, offset, size):
    """Walk instruction bytes at 16-byte boundaries, detecting compacted (8-byte).

    Yields (offset, opcode, is_compacted) for each instruction.
    """
    pos = 0
    while pos < size:
        if offset + pos + 4 > len(data):
            break
        dw0 = struct.unpack_from('<I', data, offset + pos)[0]
        opcode = dw0 & 0x7F
        compacted = (dw0 >> 29) & 1
        instr_size = 8 if compacted else 16
        if pos + instr_size > size:
            break
        yield (pos, opcode, compacted)
        pos += instr_size


def analyze_file(filepath, opcode_table):
    """Analyze a single ZE Binary file. Returns (filename, total, decoded, unknown, details)."""
    try:
        with open(filepath, 'rb') as f:
            data = f.read()
    except OSError:
        return None

    machine, sections = parse_elf_sections(data)
    if machine is None:
        return None

    total = 0
    decoded = 0
    unknown_opcodes = set()

    for name, sh_type, sh_flags, sh_offset, sh_size in sections:
        # SHT_PROGBITS with exec flag, or named .text*
        is_text = (name.startswith('.text') and sh_type == 1) or (sh_flags & 4 and sh_type == 1)
        if not is_text:
            continue

        for pos, opcode, compacted in walk_instructions(data, sh_offset, sh_size):
            total += 1
            if opcode in opcode_table:
                decoded += 1
            else:
                unknown_opcodes.add(opcode)

    return (os.path.basename(filepath), total, decoded, unknown_opcodes)


def main():
    parser = argparse.ArgumentParser(
        description='Count recognised opcodes in Intel GPU ZE Binary '
                    'instructions. This is not a measure of decoding accuracy; '
                    'see docs/ACCURACY.md.')
    parser.add_argument('directory', nargs='?', default='test/kernels',
                        help='Directory containing .bin files (default: test/kernels)')
    parser.add_argument('--csv-output', action='store_true',
                        help='Output results as CSV')
    parser.add_argument('--opcodes', default=None,
                        help='Path to opcodes.csv (default: docs/opcodes.csv)')
    args = parser.parse_args()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    project_dir = os.path.dirname(script_dir)

    opcodes_path = args.opcodes or os.path.join(project_dir, 'docs', 'opcodes.csv')
    opcode_table = load_opcode_table(opcodes_path)
    if not opcode_table:
        print(f"Warning: No opcodes loaded from {opcodes_path}", file=sys.stderr)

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

    grand_total = 0
    grand_decoded = 0
    results = []

    for fname in bin_files:
        result = analyze_file(os.path.join(search_dir, fname), opcode_table)
        if result is None:
            continue
        name, total, decoded, unknown = result
        if total == 0:
            continue
        rate = 100.0 * decoded / total
        results.append((name, total, decoded, rate, unknown))
        grand_total += total
        grand_decoded += decoded

    if args.csv_output:
        writer = csv.writer(sys.stdout)
        writer.writerow(['file', 'total_instructions', 'recognised_opcodes',
                         'unrecognised_opcodes', 'opcode_recognition_pct'])
        for name, total, decoded, rate, unknown in results:
            writer.writerow([name, total, decoded, total - decoded, f'{rate:.1f}'])
        if grand_total > 0:
            writer.writerow(['TOTAL', grand_total, grand_decoded,
                             grand_total - grand_decoded,
                             f'{100.0 * grand_decoded / grand_total:.1f}'])
    else:
        print("Opcode recognition report")
        print("NOTE: this counts opcodes only.  It says nothing about whether")
        print("      operands are decoded correctly -- see docs/ACCURACY.md.")
        print(f"Opcode table: {len(opcode_table)} opcodes from {opcodes_path}")
        print(f"{'=' * 72}")
        print(f"{'File':<40s} {'Total':>6s} {'Known':>6s} {'Unk':>5s} {'Rate':>7s}")
        print(f"{'-' * 72}")
        for name, total, decoded, rate, unknown in results:
            unk = total - decoded
            print(f"{name:<40s} {total:>6d} {decoded:>6d} {unk:>5d} {rate:>6.1f}%")
        print(f"{'=' * 72}")
        if grand_total > 0:
            grand_rate = 100.0 * grand_decoded / grand_total
            grand_unk = grand_total - grand_decoded
            print(f"{'OVERALL':<40s} {grand_total:>6d} {grand_decoded:>6d} "
                  f"{grand_unk:>5d} {grand_rate:>6.1f}%")
        else:
            print("No instructions found in any ZE Binary files.")

        # Show unknown opcodes
        all_unknown = set()
        for _, _, _, _, unknown in results:
            all_unknown |= unknown
        if all_unknown:
            print(f"\nUnknown opcodes encountered: "
                  f"{', '.join(f'0x{o:02X}' for o in sorted(all_unknown))}")


if __name__ == '__main__':
    main()
