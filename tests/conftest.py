"""Pytest fixtures for Intel GPU Ghidra extension tests."""

import os
import struct
import pytest

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(TEST_DIR)
KERNEL_DIR = os.path.join(PROJECT_DIR, "test", "kernels")


@pytest.fixture
def kernel_dir():
    """Path to test kernel directory."""
    return KERNEL_DIR


@pytest.fixture
def synthetic_ze_binary(tmp_path):
    """Generate a synthetic ZE Binary ELF for testing.

    Creates a minimal ELF with EM_INTELGT (205) and a .text section
    containing a simple NOP + HALT sequence.
    """
    # ELF64 header
    e_ident = b'\x7fELF'  # magic
    e_ident += b'\x02'     # EI_CLASS: ELFCLASS64
    e_ident += b'\x01'     # EI_DATA: ELFDATA2LSB
    e_ident += b'\x01'     # EI_VERSION: EV_CURRENT
    e_ident += b'\x00'     # EI_OSABI: ELFOSABI_NONE
    e_ident += b'\x00' * 8  # EI_ABIVERSION + padding

    EM_INTELGT = 205
    ET_EXEC = 2
    GFXCORE_XE_HPG = 0x11

    # .text section: 2 NOP instructions (128-bit each = 32 bytes)
    nop_instr = b'\x00' * 16  # NOP (opcode 0x00, all zeros)
    halt_instr = b'\x29' + b'\x00' * 15  # HALT (opcode 0x29)
    text_data = nop_instr + halt_instr

    # .shstrtab: section name strings
    shstrtab = b'\x00'           # 0: empty
    text_name_off = len(shstrtab)
    shstrtab += b'.text\x00'     # 1: .text
    shstrtab_name_off = len(shstrtab)
    shstrtab += b'.shstrtab\x00'  # 7: .shstrtab

    # Section headers (3: null + .text + .shstrtab)
    SHT_NULL = 0
    SHT_PROGBITS = 1
    SHT_STRTAB = 3
    SHF_EXECINSTR = 4
    SHF_ALLOC = 2

    # Offsets
    ehdr_size = 64
    text_offset = ehdr_size
    shstrtab_offset = text_offset + len(text_data)
    shdr_offset = shstrtab_offset + len(shstrtab)
    # Align shdr to 8 bytes
    if shdr_offset % 8 != 0:
        shstrtab += b'\x00' * (8 - (shdr_offset % 8))
        shdr_offset = shstrtab_offset + len(shstrtab)

    shdr_size = 64  # sizeof(Elf64_Shdr)

    # Build ELF header
    ehdr = e_ident
    ehdr += struct.pack('<H', ET_EXEC)        # e_type
    ehdr += struct.pack('<H', EM_INTELGT)     # e_machine
    ehdr += struct.pack('<I', 1)              # e_version
    ehdr += struct.pack('<Q', 0)              # e_entry
    ehdr += struct.pack('<Q', 0)              # e_phoff
    ehdr += struct.pack('<Q', shdr_offset)    # e_shoff
    ehdr += struct.pack('<I', GFXCORE_XE_HPG << 8)  # e_flags
    ehdr += struct.pack('<H', ehdr_size)      # e_ehsize
    ehdr += struct.pack('<H', 0)              # e_phentsize
    ehdr += struct.pack('<H', 0)              # e_phnum
    ehdr += struct.pack('<H', shdr_size)      # e_shentsize
    ehdr += struct.pack('<H', 3)              # e_shnum
    ehdr += struct.pack('<H', 2)              # e_shstrndx

    # Section headers
    # SHT_NULL
    shdr_null = struct.pack('<IIQQQQIIQQ', 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0)

    # .text
    shdr_text = struct.pack('<IIQQQQIIQQ',
        text_name_off,           # sh_name
        SHT_PROGBITS,            # sh_type
        SHF_ALLOC | SHF_EXECINSTR,  # sh_flags
        0x1000,                  # sh_addr (virtual address)
        text_offset,             # sh_offset
        len(text_data),          # sh_size
        0, 0,                    # sh_link, sh_info
        16,                      # sh_addralign
        0)                       # sh_entsize

    # .shstrtab
    shdr_strtab = struct.pack('<IIQQQQIIQQ',
        shstrtab_name_off,       # sh_name
        SHT_STRTAB,              # sh_type
        0,                       # sh_flags
        0,                       # sh_addr
        shstrtab_offset,         # sh_offset
        len(shstrtab),           # sh_size
        0, 0,                    # sh_link, sh_info
        1,                       # sh_addralign
        0)                       # sh_entsize

    # Write the complete ELF
    elf_path = tmp_path / "test_xe_hpg.bin"
    with open(elf_path, 'wb') as f:
        f.write(ehdr)
        f.write(text_data)
        f.write(shstrtab)
        f.write(shdr_null)
        f.write(shdr_text)
        f.write(shdr_strtab)

    return str(elf_path)
