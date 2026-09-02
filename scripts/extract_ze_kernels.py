#!/usr/bin/env python3
"""Extract kernel information and sections from Intel GPU ZE Binary ELF files.

Parses the ELF structure of ZE Binary files to list sections, symbols,
.ze_info metadata, and optionally extract .text sections to individual files.

Usage:
    python3 extract_ze_kernels.py <zebin.bin>
    python3 extract_ze_kernels.py <zebin.bin> --extract-text
    python3 extract_ze_kernels.py <zebin.bin> --output-dir ./extracted/
"""

import argparse
import os
import struct
import sys

EM_INTELGT = 205
ELF_MAGIC = b"\x7fELF"

# ELF section types
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_NOTE = 7

# Symbol types
STT_FUNC = 2


def read_elf_header(data):
    """Parse ELF64 header. Returns dict or None if invalid."""
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return None
    if data[4] != 2:  # ELF64
        return None
    if data[5] != 1:  # Little-endian
        return None

    e_type, e_machine, e_version = struct.unpack_from("<HHI", data, 16)
    e_entry = struct.unpack_from("<Q", data, 24)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_flags = struct.unpack_from("<I", data, 48)[0]
    e_ehsize, e_phentsize, e_phnum = struct.unpack_from("<HHH", data, 52)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)

    return {
        "e_type": e_type,
        "e_machine": e_machine,
        "e_version": e_version,
        "e_entry": e_entry,
        "e_phoff": e_phoff,
        "e_shoff": e_shoff,
        "e_flags": e_flags,
        "e_ehsize": e_ehsize,
        "e_phentsize": e_phentsize,
        "e_phnum": e_phnum,
        "e_shentsize": e_shentsize,
        "e_shnum": e_shnum,
        "e_shstrndx": e_shstrndx,
    }


def read_sections(data, ehdr):
    """Read all section headers and resolve names."""
    sections = []
    shoff = ehdr["e_shoff"]
    shentsize = ehdr["e_shentsize"]
    shnum = ehdr["e_shnum"]
    shstrndx = ehdr["e_shstrndx"]

    if shoff == 0 or shnum == 0 or shentsize < 64:
        return []

    raw_sections = []
    for i in range(shnum):
        off = shoff + i * shentsize
        if off + 64 > len(data):
            break
        sh_name = struct.unpack_from("<I", data, off)[0]
        sh_type = struct.unpack_from("<I", data, off + 4)[0]
        sh_flags = struct.unpack_from("<Q", data, off + 8)[0]
        sh_addr = struct.unpack_from("<Q", data, off + 16)[0]
        sh_offset = struct.unpack_from("<Q", data, off + 24)[0]
        sh_size = struct.unpack_from("<Q", data, off + 32)[0]
        sh_link = struct.unpack_from("<I", data, off + 40)[0]
        sh_info = struct.unpack_from("<I", data, off + 44)[0]
        sh_addralign = struct.unpack_from("<Q", data, off + 48)[0]
        sh_entsize = struct.unpack_from("<Q", data, off + 56)[0]
        raw_sections.append(
            {
                "index": i,
                "sh_name_off": sh_name,
                "sh_type": sh_type,
                "sh_flags": sh_flags,
                "sh_addr": sh_addr,
                "sh_offset": sh_offset,
                "sh_size": sh_size,
                "sh_link": sh_link,
                "sh_info": sh_info,
                "sh_addralign": sh_addralign,
                "sh_entsize": sh_entsize,
            }
        )

    # Resolve names
    strtab_data = b""
    if shstrndx < len(raw_sections):
        s = raw_sections[shstrndx]
        strtab_data = data[s["sh_offset"] : s["sh_offset"] + s["sh_size"]]

    for s in raw_sections:
        name_off = s["sh_name_off"]
        end = strtab_data.find(b"\x00", name_off)
        s["name"] = strtab_data[name_off:end].decode("ascii", errors="replace") if end > name_off else ""
        sections.append(s)

    return sections


def read_symbols(data, sections):
    """Read symbols from .symtab section."""
    symbols = []
    symtab = None
    strtab_sec = None

    for s in sections:
        if s["sh_type"] == SHT_SYMTAB:
            symtab = s
            # sh_link points to associated strtab
            if s["sh_link"] < len(sections):
                strtab_sec = sections[s["sh_link"]]
            break

    if symtab is None:
        return []

    strtab_data = b""
    if strtab_sec:
        strtab_data = data[strtab_sec["sh_offset"] : strtab_sec["sh_offset"] + strtab_sec["sh_size"]]

    entry_size = symtab["sh_entsize"] or 24
    num_syms = symtab["sh_size"] // entry_size

    for i in range(num_syms):
        off = symtab["sh_offset"] + i * entry_size
        if off + 24 > len(data):
            break
        st_name = struct.unpack_from("<I", data, off)[0]
        st_info = struct.unpack_from("B", data, off + 4)[0]
        st_shndx = struct.unpack_from("<H", data, off + 6)[0]
        st_value = struct.unpack_from("<Q", data, off + 8)[0]
        st_size = struct.unpack_from("<Q", data, off + 16)[0]

        end = strtab_data.find(b"\x00", st_name)
        name = strtab_data[st_name:end].decode("ascii", errors="replace") if end > st_name else ""

        sym_type = st_info & 0xF
        sym_bind = (st_info >> 4) & 0xF

        symbols.append(
            {
                "name": name,
                "value": st_value,
                "size": st_size,
                "type": sym_type,
                "bind": sym_bind,
                "shndx": st_shndx,
            }
        )

    return symbols


def gfxcore_name(flags):
    """Map e_flags GFXCORE_FAMILY to a human-readable name."""
    core = (flags >> 8) & 0xFF
    names = {
        0x0C: "Gen9",
        0x0D: "Gen11",
        0x0E: "Gen12",
        0x0F: "Xe-LP",
        0x11: "Xe-HPG",
        0x12: "Xe-HPC",
        0x13: "Xe-LPG",
        0x14: "Xe2-HPG",
        0x15: "Xe2-LPG",
    }
    return names.get(core, f"Unknown(0x{core:02X})")


def main():
    parser = argparse.ArgumentParser(description="Extract kernel information from Intel GPU ZE Binary ELF files.")
    parser.add_argument("file", help="ZE Binary ELF file to analyze")
    parser.add_argument("--extract-text", action="store_true", help="Extract .text sections to individual .bin files")
    parser.add_argument("--output-dir", default=".", help="Output directory for extracted files (default: .)")
    args = parser.parse_args()

    try:
        with open(args.file, "rb") as f:
            data = f.read()
    except OSError as e:
        print(f"Error reading {args.file}: {e}", file=sys.stderr)
        sys.exit(1)

    ehdr = read_elf_header(data)
    if ehdr is None:
        print(f"Error: {args.file} is not a valid ELF64 file", file=sys.stderr)
        sys.exit(1)

    if ehdr["e_machine"] != EM_INTELGT:
        print(f"Warning: e_machine is {ehdr['e_machine']}, expected {EM_INTELGT} (EM_INTELGT)", file=sys.stderr)

    print(f"ZE Binary: {args.file}")
    print(f"  Machine:    EM_INTELGT ({ehdr['e_machine']})")
    print(f"  GFX Core:   {gfxcore_name(ehdr['e_flags'])} (flags=0x{ehdr['e_flags']:08X})")
    print(f"  Entry:      0x{ehdr['e_entry']:016X}")
    print()

    sections = read_sections(data, ehdr)

    # Section table
    print(f"Sections ({len(sections)}):")
    print(f"  {'Idx':>3s}  {'Name':<30s} {'Type':>4s} {'Flags':>5s} " f"{'Addr':>18s} {'Offset':>8s} {'Size':>8s}")
    type_names = {0: "NULL", 1: "PROG", 2: "SYMT", 3: "STRT", 7: "NOTE"}
    for s in sections:
        tname = type_names.get(s["sh_type"], f"{s['sh_type']:4d}")
        flag_str = ""
        if s["sh_flags"] & 2:
            flag_str += "A"
        if s["sh_flags"] & 1:
            flag_str += "W"
        if s["sh_flags"] & 4:
            flag_str += "X"
        print(
            f"  {s['index']:>3d}  {s['name']:<30s} {tname:>4s} {flag_str:>5s} "
            f"0x{s['sh_addr']:016X} {s['sh_offset']:>8d} {s['sh_size']:>8d}"
        )
    print()

    # Symbols
    symbols = read_symbols(data, sections)
    func_syms = [s for s in symbols if s["type"] == STT_FUNC]
    if func_syms:
        print(f"Function Symbols ({len(func_syms)}):")
        for sym in func_syms:
            bind = "GLOBAL" if sym["bind"] == 1 else "LOCAL" if sym["bind"] == 0 else f"b{sym['bind']}"
            print(f"  {sym['name']:<40s} addr=0x{sym['value']:08X}  " f"size={sym['size']:<6d}  {bind}")
        print()

    # .ze_info
    for s in sections:
        if s["name"] == ".ze_info":
            ze_info = data[s["sh_offset"] : s["sh_offset"] + s["sh_size"]]
            text = ze_info.decode("utf-8", errors="replace").rstrip("\x00")
            print(".ze_info contents:")
            for line in text.splitlines():
                print(f"  {line}")
            print()

    # Extract .text sections
    if args.extract_text:
        os.makedirs(args.output_dir, exist_ok=True)
        for s in sections:
            if s["name"].startswith(".text") and s["sh_type"] == SHT_PROGBITS:
                safe_name = s["name"].replace("/", "_").replace("\\", "_")
                out_name = f"{safe_name}.bin"
                out_path = os.path.join(args.output_dir, out_name)
                section_data = data[s["sh_offset"] : s["sh_offset"] + s["sh_size"]]
                with open(out_path, "wb") as f:
                    f.write(section_data)
                print(f"Extracted {s['name']} -> {out_path} ({s['sh_size']} bytes)")


if __name__ == "__main__":
    main()
