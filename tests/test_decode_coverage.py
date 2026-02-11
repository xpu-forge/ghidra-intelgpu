"""Tests for the decode coverage analysis tool."""

import csv
import os
import struct
import sys

import pytest

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(TEST_DIR)
SCRIPTS_DIR = os.path.join(PROJECT_DIR, 'scripts')
KERNEL_DIR = os.path.join(PROJECT_DIR, 'test', 'kernels')

# Add scripts dir to path so we can import modules
sys.path.insert(0, SCRIPTS_DIR)
from decode_coverage import load_opcode_table, parse_elf_sections, walk_instructions, analyze_file


class TestOpcodeTable:
    """Verify opcode table loading from docs/opcodes.csv."""

    def test_opcode_table_loads(self):
        """Opcode table can be loaded from docs/opcodes.csv."""
        csv_path = os.path.join(PROJECT_DIR, 'docs', 'opcodes.csv')
        table = load_opcode_table(csv_path)
        assert len(table) > 0, "Opcode table should not be empty"

    def test_opcode_table_has_common_ops(self):
        """Opcode table contains essential opcodes."""
        csv_path = os.path.join(PROJECT_DIR, 'docs', 'opcodes.csv')
        table = load_opcode_table(csv_path)
        assert 0x01 in table, "MOV should be in table"
        assert 0x40 in table, "ADD should be in table"
        assert 0x41 in table, "MUL should be in table"
        assert 0x31 in table, "SEND should be in table"
        assert 0x29 in table, "HALT should be in table"

    def test_opcode_table_matches_csv(self):
        """Every entry in opcodes.csv is loaded into the table."""
        csv_path = os.path.join(PROJECT_DIR, 'docs', 'opcodes.csv')
        table = load_opcode_table(csv_path)
        with open(csv_path, newline='') as f:
            reader = csv.DictReader(f)
            csv_count = sum(1 for row in reader
                           if row.get('opcode_hex', '').startswith('0x'))
        assert len(table) == csv_count

    def test_nonexistent_csv_returns_empty(self):
        """Loading from nonexistent path returns empty dict."""
        table = load_opcode_table('/nonexistent/path.csv')
        assert table == {}


class TestElfParsing:
    """Test ELF parsing on synthetic binaries."""

    def test_parse_synthetic_binary(self, synthetic_ze_binary):
        """Parse sections from synthetic test binary."""
        with open(synthetic_ze_binary, 'rb') as f:
            data = f.read()
        machine, sections = parse_elf_sections(data)
        assert machine == 205  # EM_INTELGT
        assert len(sections) > 0

    def test_parse_non_elf_returns_none(self):
        """Non-ELF data returns None."""
        machine, sections = parse_elf_sections(b'\x00' * 64)
        assert machine is None

    def test_text_section_present(self, synthetic_ze_binary):
        """Synthetic binary has a .text section."""
        with open(synthetic_ze_binary, 'rb') as f:
            data = f.read()
        _, sections = parse_elf_sections(data)
        text_sections = [s for s in sections if s[0].startswith('.text')]
        assert len(text_sections) > 0


class TestInstructionWalking:
    """Test instruction walking logic."""

    def test_uncompacted_instructions(self):
        """Walk 16-byte uncompacted instructions."""
        # Two NOPs (opcode 0x00, cmpt_ctrl=0)
        data = b'\x00' * 32
        instrs = list(walk_instructions(data, 0, 32))
        assert len(instrs) == 2
        for pos, opc, compacted in instrs:
            assert opc == 0
            assert not compacted

    def test_compacted_instruction(self):
        """Walk 8-byte compacted instruction (bit 29 set)."""
        # dw0 with opcode=0x01 (MOV) and bit 29 set
        dw0 = 0x01 | (1 << 29)
        dw1 = 0
        data = struct.pack('<II', dw0, dw1)
        instrs = list(walk_instructions(data, 0, 8))
        assert len(instrs) == 1
        pos, opc, compacted = instrs[0]
        assert opc == 0x01
        assert compacted

    def test_mixed_compacted_uncompacted(self):
        """Walk a mix of compacted and uncompacted instructions."""
        # Compacted MOV (8 bytes) + uncompacted ADD (16 bytes)
        dw0_compact = 0x01 | (1 << 29)
        compact_instr = struct.pack('<II', dw0_compact, 0)
        uncompact_instr = struct.pack('<IIII', 0x40, 0, 0, 0)  # ADD
        data = compact_instr + uncompact_instr
        instrs = list(walk_instructions(data, 0, 24))
        assert len(instrs) == 2
        assert instrs[0][1] == 0x01  # MOV
        assert instrs[0][2] == 1  # compacted
        assert instrs[1][1] == 0x40  # ADD
        assert instrs[1][2] == 0  # uncompacted


class TestOpcodeRecognition:
    """Opcode recognition over the corpus.

    This is *not* a measure of decoding accuracy, and the class is named to say
    so.  Every one of the 104 compiler-produced kernels below recognises 100%
    of its opcodes, and did so just as happily when the opcode table said 0x61
    was `or` rather than `mov`.  Accuracy is measured by diffing rendered
    operands against iga64; see docs/ACCURACY.md.
    """

    @pytest.fixture
    def opcode_table(self):
        csv_path = os.path.join(PROJECT_DIR, 'docs', 'opcodes.csv')
        return load_opcode_table(csv_path)

    def _kernels(self, elf_type):
        """Corpus kernels of a given ELF type: ET_REL (1) are the real ocloc
        output, ET_EXEC (2) are hand-assembled fixtures."""
        out = []
        for fname in sorted(os.listdir(KERNEL_DIR)):
            if not fname.endswith('.bin'):
                continue
            path = os.path.join(KERNEL_DIR, fname)
            with open(path, 'rb') as f:
                head = f.read(20)
            if len(head) >= 18 and struct.unpack_from('<H', head, 16)[0] == elf_type:
                out.append(path)
        return out

    def test_real_kernels_recognise_every_opcode(self, opcode_table):
        """Every opcode in the compiler-produced corpus is in the table."""
        paths = self._kernels(1)
        assert len(paths) > 50, "expected the ocloc-produced corpus"
        for path in paths:
            result = analyze_file(path, opcode_table)
            assert result is not None, f"Failed to analyze {path}"
            _name, total, decoded, unknown = result
            assert total > 0, f"{path} has no instructions"
            assert not unknown, (
                f"{os.path.basename(path)}: opcodes not in docs/opcodes.csv: "
                + ", ".join(f"0x{o:02x}" for o in sorted(unknown)))

    def test_hand_assembled_fixtures_are_not_valid_machine_code(self,
                                                                opcode_table):
        """The ET_EXEC fixtures are not real GPU code and are not measured.

        All thirteen of them were hand-assembled against the module's earlier,
        incorrect opcode map; iga64 rejects every one of them outright ("invalid
        register number", "GED error decoding instruction").  They are kept as
        loader and walker fixtures only, and are excluded from the accuracy
        measurement.  This test pins that they are recognisably different from
        the compiler-produced corpus rather than quietly counted with it.
        """
        paths = self._kernels(2)
        assert paths, "expected the hand-assembled fixtures"
        rates = []
        for path in paths:
            result = analyze_file(path, opcode_table)
            if result is None:
                continue
            _name, total, decoded, _unknown = result
            if total:
                rates.append(100.0 * decoded / total)
        assert min(rates) < 90.0, (
            "the hand-assembled fixtures used to score above 90% against the "
            "incorrect opcode table; if they now all pass, the table has "
            "probably regressed")
