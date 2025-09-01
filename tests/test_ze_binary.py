"""Tests for Intel GPU ZE Binary ELF detection and parsing."""

import os
import struct
import pytest


EM_INTELGT = 205


class TestIsIntelGtElf:
    """Verify ZE Binary ELF detection logic."""

    def test_synthetic_ze_binary_has_correct_magic(self, synthetic_ze_binary):
        """Synthetic test binary starts with ELF magic."""
        with open(synthetic_ze_binary, 'rb') as f:
            magic = f.read(4)
        assert magic == b'\x7fELF'

    def test_synthetic_ze_binary_has_intelgt_machine(self, synthetic_ze_binary):
        """Synthetic test binary has EM_INTELGT machine type."""
        with open(synthetic_ze_binary, 'rb') as f:
            f.seek(18)
            machine = struct.unpack('<H', f.read(2))[0]
        assert machine == EM_INTELGT

    def test_synthetic_ze_binary_is_64bit(self, synthetic_ze_binary):
        """Synthetic test binary is ELF64."""
        with open(synthetic_ze_binary, 'rb') as f:
            f.seek(4)
            ei_class = struct.unpack('B', f.read(1))[0]
        assert ei_class == 2  # ELFCLASS64

    def test_synthetic_ze_binary_is_little_endian(self, synthetic_ze_binary):
        """Synthetic test binary is little-endian."""
        with open(synthetic_ze_binary, 'rb') as f:
            f.seek(5)
            ei_data = struct.unpack('B', f.read(1))[0]
        assert ei_data == 1  # ELFDATA2LSB

    def test_synthetic_ze_binary_has_xe_hpg_flags(self, synthetic_ze_binary):
        """Synthetic test binary has Xe-HPG GFXCORE_FAMILY in e_flags."""
        with open(synthetic_ze_binary, 'rb') as f:
            f.seek(48)  # e_flags offset in ELF64
            flags = struct.unpack('<I', f.read(4))[0]
        gfx_core = (flags >> 8) & 0xFF
        assert gfx_core == 0x11  # GFXCORE_FAMILY_XE_HPG

    def test_not_ze_binary(self, tmp_path):
        """Non-ELF files are not detected as ZE Binary."""
        fake = tmp_path / "not_elf.bin"
        fake.write_bytes(b'\x00' * 64)
        with open(str(fake), 'rb') as f:
            magic = f.read(4)
        assert magic != b'\x7fELF'

    def test_wrong_machine_type(self, tmp_path):
        """ELF with wrong machine type is not EM_INTELGT."""
        # Create ELF with x86_64 machine type
        elf = bytearray(b'\x7fELF')
        elf += b'\x02\x01\x01\x00' + b'\x00' * 8  # ident
        elf += struct.pack('<H', 2)    # e_type = ET_EXEC
        elf += struct.pack('<H', 0x3E)  # e_machine = EM_X86_64
        elf += b'\x00' * 44  # rest of header
        path = tmp_path / "x86_64.elf"
        path.write_bytes(bytes(elf))
        with open(str(path), 'rb') as f:
            f.seek(18)
            machine = struct.unpack('<H', f.read(2))[0]
        assert machine != EM_INTELGT


class TestArchVariant:
    """Test GFXCORE_FAMILY -> variant mapping logic."""

    # Replicate the mapping from IntelGpuLoader.getArchVariant()
    @staticmethod
    def get_arch_variant(flags):
        gfx_core = (flags >> 8) & 0xFF
        if gfx_core == 0x0C:
            return "Gen9"
        if gfx_core == 0x0D:
            return "Gen12"
        if gfx_core == 0x0E:
            return "Gen12"
        if gfx_core == 0x0F:
            return "XeHPG"
        if gfx_core == 0x11:
            return "XeHPG"
        if gfx_core == 0x12:
            return "XeHPC"
        if gfx_core == 0x13:
            return "XeHPG"
        if gfx_core in (0x14, 0x15):
            return "Xe2"
        return "XeHPG"

    def test_gen9_skylake(self):
        assert self.get_arch_variant(0x0C << 8) == "Gen9"

    def test_gen11_icelake(self):
        assert self.get_arch_variant(0x0D << 8) == "Gen12"

    def test_gen12_tigerlake(self):
        assert self.get_arch_variant(0x0E << 8) == "Gen12"

    def test_xe_hpg_arc(self):
        assert self.get_arch_variant(0x11 << 8) == "XeHPG"

    def test_xe_hpc_pvc(self):
        assert self.get_arch_variant(0x12 << 8) == "XeHPC"

    def test_xe_lpg_meteor_lake(self):
        assert self.get_arch_variant(0x13 << 8) == "XeHPG"

    def test_xe2_lunar_lake(self):
        assert self.get_arch_variant(0x14 << 8) == "Xe2"

    def test_xe2_battlemage(self):
        assert self.get_arch_variant(0x15 << 8) == "Xe2"

    def test_unknown_defaults_to_xe_hpg(self):
        assert self.get_arch_variant(0xFF << 8) == "XeHPG"
