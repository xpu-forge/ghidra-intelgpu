#!/usr/bin/env python3
"""Dump all sections from an Intel GPU ZE Binary ELF for debugging and analysis.

Displays section table, hexdumps of section contents, and optionally full
.ze_info metadata or raw instruction hex for .text sections.

Usage:
    python3 dump_ze_sections.py <zebin.bin>
    python3 dump_ze_sections.py <zebin.bin> --ze-info
    python3 dump_ze_sections.py <zebin.bin> --disasm
"""

import argparse
import struct
import sys

EM_INTELGT = 205
ELF_MAGIC = b"\x7fELF"

SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_NOTE = 7


def hexdump(data, max_bytes=64, offset=0):
    """Format bytes as a hex dump with ASCII sidebar."""
    lines = []
    chunk = data[:max_bytes]
    for i in range(0, len(chunk), 16):
        row = chunk[i : i + 16]
        hex_part = " ".join(f"{b:02x}" for b in row)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"    {offset + i:08x}  {hex_part:<48s}  |{ascii_part}|")
    if len(data) > max_bytes:
        lines.append(f"    ... ({len(data) - max_bytes} more bytes)")
    return "\n".join(lines)


def parse_elf(data):
    """Parse ELF64 header and sections. Returns (ehdr_dict, sections_list) or (None, [])."""
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return None, []
    if data[4] != 2 or data[5] != 1:
        return None, []

    ehdr = {
        "e_type": struct.unpack_from("<H", data, 16)[0],
        "e_machine": struct.unpack_from("<H", data, 18)[0],
        "e_flags": struct.unpack_from("<I", data, 48)[0],
        "e_shoff": struct.unpack_from("<Q", data, 40)[0],
        "e_shentsize": struct.unpack_from("<H", data, 58)[0],
        "e_shnum": struct.unpack_from("<H", data, 60)[0],
        "e_shstrndx": struct.unpack_from("<H", data, 62)[0],
    }

    shoff = ehdr["e_shoff"]
    shentsize = ehdr["e_shentsize"]
    shnum = ehdr["e_shnum"]

    if shoff == 0 or shnum == 0 or shentsize < 64:
        return ehdr, []

    raw = []
    for i in range(shnum):
        off = shoff + i * shentsize
        if off + 64 > len(data):
            break
        raw.append(
            {
                "index": i,
                "sh_name_off": struct.unpack_from("<I", data, off)[0],
                "sh_type": struct.unpack_from("<I", data, off + 4)[0],
                "sh_flags": struct.unpack_from("<Q", data, off + 8)[0],
                "sh_addr": struct.unpack_from("<Q", data, off + 16)[0],
                "sh_offset": struct.unpack_from("<Q", data, off + 24)[0],
                "sh_size": struct.unpack_from("<Q", data, off + 32)[0],
            }
        )

    # Resolve names
    strtab = b""
    if ehdr["e_shstrndx"] < len(raw):
        s = raw[ehdr["e_shstrndx"]]
        strtab = data[s["sh_offset"] : s["sh_offset"] + s["sh_size"]]

    for s in raw:
        noff = s["sh_name_off"]
        end = strtab.find(b"\x00", noff)
        s["name"] = strtab[noff:end].decode("ascii", errors="replace") if end > noff else ""

    return ehdr, raw


def format_instruction_hex(data, offset, size):
    """Format .text section bytes as instruction-width hex lines."""
    lines = []
    pos = 0
    while pos < size:
        if offset + pos + 4 > len(data):
            break
        dw0 = struct.unpack_from("<I", data, offset + pos)[0]
        compacted = (dw0 >> 29) & 1
        opcode = dw0 & 0x7F
        instr_size = 8 if compacted else 16

        if pos + instr_size > size:
            break

        instr_bytes = data[offset + pos : offset + pos + instr_size]
        hex_str = " ".join(f"{b:02x}" for b in instr_bytes)
        compact_tag = " [C]" if compacted else "    "
        lines.append(f"    {pos:06x}: {hex_str:<48s}{compact_tag} opc=0x{opcode:02X}")
        pos += instr_size
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Dump sections from an Intel GPU ZE Binary ELF.")
    parser.add_argument("file", help="ZE Binary ELF file")
    parser.add_argument("--ze-info", action="store_true", help="Print full .ze_info text")
    parser.add_argument("--disasm", action="store_true", help="Print raw instruction hex for .text sections")
    parser.add_argument("--hexdump-bytes", type=int, default=64, help="Max bytes to hexdump per section (default: 64)")
    args = parser.parse_args()

    try:
        with open(args.file, "rb") as f:
            data = f.read()
    except OSError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    ehdr, sections = parse_elf(data)
    if ehdr is None:
        print(f"Error: {args.file} is not a valid ELF64 file", file=sys.stderr)
        sys.exit(1)

    gfx_core = (ehdr["e_flags"] >> 8) & 0xFF
    print(f"File: {args.file}")
    print(f"  e_machine: {ehdr['e_machine']}  e_flags: 0x{ehdr['e_flags']:08X}  " f"gfx_core: 0x{gfx_core:02X}")
    print(f"  Sections: {len(sections)}")
    print()

    type_names = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 7: "NOTE"}

    print(f"{'Idx':>3s}  {'Name':<30s} {'Type':<10s} {'Flags':>5s} " f"{'Addr':>10s} {'Offset':>8s} {'Size':>8s}")
    print("-" * 80)
    for s in sections:
        tname = type_names.get(s["sh_type"], f"0x{s['sh_type']:X}")
        flags = ""
        if s["sh_flags"] & 2:
            flags += "A"
        if s["sh_flags"] & 1:
            flags += "W"
        if s["sh_flags"] & 4:
            flags += "X"
        print(
            f"{s['index']:>3d}  {s['name']:<30s} {tname:<10s} {flags:>5s} "
            f"0x{s['sh_addr']:08X} {s['sh_offset']:>8d} {s['sh_size']:>8d}"
        )

    print()

    for s in sections:
        if s["sh_size"] == 0 or s["sh_type"] == 0:
            continue

        sec_data = data[s["sh_offset"] : s["sh_offset"] + s["sh_size"]]
        print(f"--- [{s['index']}] {s['name']} ({s['sh_size']} bytes) ---")

        # .ze_info: print as text
        if s["name"] == ".ze_info" and args.ze_info:
            text = sec_data.decode("utf-8", errors="replace").rstrip("\x00")
            for line in text.splitlines():
                print(f"    {line}")
            print()
            continue

        # .text: optionally show instruction hex
        if s["name"].startswith(".text") and args.disasm and s["sh_type"] == SHT_PROGBITS:
            print(format_instruction_hex(data, s["sh_offset"], s["sh_size"]))
            print()
            continue

        # Default: hexdump
        print(hexdump(sec_data, max_bytes=args.hexdump_bytes, offset=s["sh_offset"]))
        print()


if __name__ == "__main__":
    main()
