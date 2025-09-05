#!/usr/bin/env python3
"""Generate synthetic Intel GPU ZE Binary test files for Sleigh validation.

Creates minimal ELF binaries with EM_INTELGT (205) containing known
instruction sequences. Each binary tests a specific instruction category.

Usage:
    python3 generate_test_corpus.py [output_dir]
    Default output: test/kernels/
"""

import os
import struct
import sys

EM_INTELGT = 205
ET_EXEC = 2
GFXCORE_XE_HPG = 0x11


def make_instruction(opcode, exec_size=3, dst=4, src0=5, src1=6,
                     compact=False, cond_mod=0, pred_ctrl=0,
                     saturate=0, dst_type=4, src0_type=4, src1_type=4,
                     imm=None):
    """Build an Intel GPU instruction (128-bit or 64-bit compacted).

    Returns bytes (16 for uncompacted, 8 for compacted).
    """
    if compact:
        dw0 = (opcode & 0x7F)
        dw0 |= (exec_size & 0xF) << 8
        dw0 |= (pred_ctrl & 0x7) << 13
        dw0 |= (cond_mod & 0xF) << 16
        dw0 |= (saturate & 0x1) << 24
        dw0 |= (1 << 29)  # cmpt_ctrl = 1
        dw1 = (dst & 0xFF)
        dw1 |= (src0 & 0xFF) << 8
        dw1 |= (src1 & 0xFF) << 16
        return struct.pack('<II', dw0, dw1)
    else:
        dw0 = (opcode & 0x7F)
        dw0 |= (exec_size & 0xF) << 8
        dw0 |= (pred_ctrl & 0x7) << 13
        dw0 |= (cond_mod & 0xF) << 16
        dw0 |= (saturate & 0x1) << 24
        # cmpt_ctrl = 0 (uncompacted)

        dw1 = (dst & 0xFF)
        dw1 |= (dst_type & 0x1F) << 15
        dw1 |= (src0 & 0xFF) << 24

        dw2 = 0
        dw2 |= (src0_type & 0x1F) << 16
        dw2 |= (src1 & 0xFF) << 21

        if imm is not None:
            dw3 = imm & 0xFFFFFFFF
        else:
            dw3 = 0
            dw3 |= (src1_type & 0x1F) << 13

        return struct.pack('<IIII', dw0, dw1, dw2, dw3)


def make_ze_binary(name, instructions, gfx_core=GFXCORE_XE_HPG):
    """Build a minimal ZE Binary ELF with the given instructions."""
    text_data = b''.join(instructions)

    # .shstrtab
    shstrtab = b'\x00'
    text_name_off = len(shstrtab)
    shstrtab += b'.text.' + name.encode() + b'\x00'
    shstrtab_name_off = len(shstrtab)
    shstrtab += b'.shstrtab\x00'
    symtab_name_off = len(shstrtab)
    shstrtab += b'.symtab\x00'
    strtab_name_off = len(shstrtab)
    shstrtab += b'.strtab\x00'

    # .strtab (symbol names)
    strtab = b'\x00'
    sym_name_off = len(strtab)
    strtab += name.encode() + b'\x00'

    # Pad shstrtab to 8-byte alignment
    while len(shstrtab) % 8:
        shstrtab += b'\x00'
    while len(strtab) % 8:
        strtab += b'\x00'

    ehdr_size = 64
    text_offset = ehdr_size
    shstrtab_offset = text_offset + len(text_data)
    strtab_offset = shstrtab_offset + len(shstrtab)
    symtab_offset = strtab_offset + len(strtab)

    # One Elf64_Sym entry (STT_FUNC) + null entry
    sym_entry_size = 24
    sym_null = struct.pack('<IBBHQQ', 0, 0, 0, 0, 0, 0)
    sym_func = struct.pack('<IBBHQQ',
        sym_name_off,    # st_name
        0x12,            # st_info: STB_GLOBAL(1) << 4 | STT_FUNC(2)
        0,               # st_other
        1,               # st_shndx (.text section index)
        0x1000,          # st_value
        len(text_data))  # st_size
    symtab_data = sym_null + sym_func

    shdr_offset = symtab_offset + len(symtab_data)
    # Align to 8
    padding = (8 - (shdr_offset % 8)) % 8
    shdr_offset += padding

    shdr_size = 64
    SHT_NULL, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB = 0, 1, 3, 2

    ehdr = struct.pack('<4sBBBB8xHHIQQQIHHHHHH',
        b'\x7fELF', 2, 1, 1, 0,        # ident
        ET_EXEC, EM_INTELGT, 1,          # type, machine, version
        0,                                # entry
        0,                                # phoff
        shdr_offset,                      # shoff
        gfx_core << 8,                    # flags
        ehdr_size, 0, 0,                  # ehsize, phentsize, phnum
        shdr_size, 5, 2)                  # shentsize, shnum, shstrndx

    # Section headers: null, .text, .shstrtab, .strtab, .symtab
    shdrs = struct.pack('<IIQQQQIIQQ', 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0)
    shdrs += struct.pack('<IIQQQQIIQQ',
        text_name_off, SHT_PROGBITS, 6, 0x1000, text_offset,
        len(text_data), 0, 0, 16, 0)
    shdrs += struct.pack('<IIQQQQIIQQ',
        shstrtab_name_off, SHT_STRTAB, 0, 0, shstrtab_offset,
        len(shstrtab), 0, 0, 1, 0)
    shdrs += struct.pack('<IIQQQQIIQQ',
        strtab_name_off, SHT_STRTAB, 0, 0, strtab_offset,
        len(strtab), 0, 0, 1, 0)
    shdrs += struct.pack('<IIQQQQIIQQ',
        symtab_name_off, SHT_SYMTAB, 0, 0, symtab_offset,
        len(symtab_data), 3, 1, 8, sym_entry_size)

    return ehdr + text_data + shstrtab + strtab + symtab_data + (b'\x00' * padding) + shdrs


def generate_corpus(out_dir):
    """Generate test binaries for each instruction category."""
    os.makedirs(out_dir, exist_ok=True)

    # 1. ALU basics: mov, add, mul, and, or, xor
    instrs = [
        make_instruction(0x01, dst=4, src0=5),               # MOV r4, r5
        make_instruction(0x40, dst=6, src0=4, src1=5),       # ADD r6, r4, r5
        make_instruction(0x41, dst=7, src0=4, src1=5),       # MUL r7, r4, r5
        make_instruction(0x60, dst=8, src0=4, src1=5),       # AND r8, r4, r5
        make_instruction(0x61, dst=9, src0=4, src1=5),       # OR r9, r4, r5
        make_instruction(0x62, dst=10, src0=4, src1=5),      # XOR r10, r4, r5
        make_instruction(0x63, dst=11, src0=4),              # NOT r11, r4
        make_instruction(0x64, dst=12, src0=4, src1=5),      # SHR r12, r4, r5
        make_instruction(0x65, dst=13, src0=4, src1=5),      # SHL r13, r4, r5
        make_instruction(0x66, dst=14, src0=4, src1=5),      # ASR r14, r4, r5
        make_instruction(0x29),                               # HALT
    ]
    write_bin(out_dir, "alu_basic_dg2", instrs)

    # 2. Float ALU: add.f, mul.f, mad.f, math.*
    instrs = [
        make_instruction(0x40, dst=4, src0=5, src1=6, dst_type=9, src0_type=9, src1_type=9),  # ADD.f
        make_instruction(0x41, dst=7, src0=4, src1=5, dst_type=9, src0_type=9, src1_type=9),  # MUL.f
        make_instruction(0x58, dst=8, src0=4, src1=5, dst_type=9, src0_type=9, src1_type=9),  # MAD.f
        make_instruction(0x43, dst=9, src0=4, dst_type=9, src0_type=9),  # FRC.f
        make_instruction(0x44, dst=10, src0=4, dst_type=9, src0_type=9), # RNDU.f
        make_instruction(0x45, dst=11, src0=4, dst_type=9, src0_type=9), # RNDD.f
        make_instruction(0x38, dst=12, src0=4, cond_mod=1, dst_type=9),  # MATH.INV
        make_instruction(0x38, dst=13, src0=4, cond_mod=2, dst_type=9),  # MATH.LOG
        make_instruction(0x38, dst=14, src0=4, cond_mod=3, dst_type=9),  # MATH.EXP
        make_instruction(0x38, dst=15, src0=4, cond_mod=4, dst_type=9),  # MATH.SQRT
        make_instruction(0x38, dst=16, src0=4, cond_mod=5, dst_type=9),  # MATH.RSQ
        make_instruction(0x38, dst=17, src0=4, cond_mod=6, dst_type=9),  # MATH.SIN
        make_instruction(0x38, dst=18, src0=4, cond_mod=7, dst_type=9),  # MATH.COS
        make_instruction(0x29),                                           # HALT
    ]
    write_bin(out_dir, "float_alu_dg2", instrs)

    # 3. Integer ALU: add.d, mul.ud, addc, subb, bfi, bfe, bfrev, cbit
    instrs = [
        make_instruction(0x40, dst=4, src0=5, src1=6, dst_type=5),  # ADD.d
        make_instruction(0x40, dst=7, src0=5, src1=6, dst_type=4),  # ADD.ud
        make_instruction(0x41, dst=8, src0=5, src1=6, dst_type=5),  # MUL.d
        make_instruction(0x4A, dst=9, src0=5, src1=6),              # ADDC
        make_instruction(0x4B, dst=10, src0=5, src1=6),             # SUBB
        make_instruction(0x51, dst=11, src0=5, src1=6),             # BFI
        make_instruction(0x52, dst=12, src0=5, src1=6),             # BFE
        make_instruction(0x53, dst=13, src0=5),                     # BFREV
        make_instruction(0x50, dst=14, src0=5),                     # CBIT
        make_instruction(0x4C, dst=15, src0=5),                     # LZD
        make_instruction(0x4E, dst=16, src0=5),                     # FBH
        make_instruction(0x4F, dst=17, src0=5),                     # FBL
        make_instruction(0x29),                                      # HALT
    ]
    write_bin(out_dir, "int_alu_dg2", instrs)

    # 4. Control flow: if/else/endif, while/break, call/ret, goto/join
    instrs = [
        make_instruction(0x22, cond_mod=2),            # IF.nz
        make_instruction(0x40, dst=4, src0=5, src1=6), # ADD (in if body)
        make_instruction(0x24),                         # ELSE
        make_instruction(0x41, dst=4, src0=5, src1=6), # MUL (in else body)
        make_instruction(0x25),                         # ENDIF
        make_instruction(0x26, cond_mod=2),            # WHILE.nz
        make_instruction(0x40, dst=7, src0=7, src1=8), # ADD (loop body)
        make_instruction(0x27, cond_mod=1),            # BREAK.z
        make_instruction(0x28, cond_mod=2),            # CONT.nz
        make_instruction(0x2B),                         # CALL
        make_instruction(0x2C),                         # RET
        make_instruction(0x2D, cond_mod=2),            # GOTO.nz
        make_instruction(0x2E),                         # JOIN
        make_instruction(0x29),                         # HALT
    ]
    write_bin(out_dir, "control_flow_dg2", instrs)

    # 5. Memory: send, sends, sendc, sync
    instrs = [
        make_instruction(0x31, dst=10, src0=4),           # SEND (load)
        make_instruction(0x33, dst=12, src0=4, src1=5),   # SENDS (store)
        make_instruction(0x30, cond_mod=0xE),             # SYNC.BAR
        make_instruction(0x30, cond_mod=0x1),             # SYNC.ALLRD
        make_instruction(0x30, cond_mod=0x2),             # SYNC.ALLWR
        make_instruction(0x30, cond_mod=0x3),             # SYNC.ALLRDWR
        make_instruction(0x32, dst=14, src0=4),           # SENDC (EOT)
        make_instruction(0x29),                            # HALT
    ]
    write_bin(out_dir, "memory_send_dg2", instrs)

    # 6. DPAS (matrix ops)
    instrs = [
        make_instruction(0x57, dst=20, src0=10, src1=30),                   # DPAS
        make_instruction(0x57, dst=20, src0=10, src1=30, dst_type=8),       # DPAS.hf
        make_instruction(0x57, dst=20, src0=10, src1=30, dst_type=12),      # DPAS.bf
        make_instruction(0x57, dst=20, src0=10, src1=30, dst_type=0),       # DPAS.ub
        make_instruction(0x54, dst=21, src0=10, src1=30),                   # DP4A
        make_instruction(0x29),                                              # HALT
    ]
    write_bin(out_dir, "dpas_matrix_dg2", instrs)

    # 7. Compacted instructions mix
    instrs = [
        make_instruction(0x01, dst=4, src0=5, compact=True),               # MOV (compacted)
        make_instruction(0x40, dst=6, src0=4, src1=5, compact=True),       # ADD (compacted)
        make_instruction(0x41, dst=7, src0=4, src1=5, compact=True),       # MUL (compacted)
        make_instruction(0x60, dst=8, src0=4, src1=5, compact=True),       # AND (compacted)
        make_instruction(0x00, compact=True),                               # NOP (compacted)
        make_instruction(0x40, dst=9, src0=4, src1=5),                     # ADD (uncompacted)
        make_instruction(0x29, compact=True),                               # HALT (compacted)
    ]
    write_bin(out_dir, "compact_mix_dg2", instrs)

    # 8. Immediate operands
    instrs = [
        make_instruction(0x01, dst=4, imm=0x3F800000),     # MOV r4, 1.0f
        make_instruction(0x40, dst=5, src0=4, imm=42),     # ADD r5, r4, #42
        make_instruction(0x41, dst=6, src0=4, imm=2),      # MUL r6, r4, #2
        make_instruction(0x60, dst=7, src0=4, imm=0xFF),   # AND r7, r4, #0xFF
        make_instruction(0x65, dst=8, src0=4, imm=3),      # SHL r8, r4, #3
        make_instruction(0x64, dst=9, src0=4, imm=1),      # SHR r9, r4, #1
        make_instruction(0x29),                              # HALT
    ]
    write_bin(out_dir, "immediate_ops_dg2", instrs)

    # 9. Misc: smov, pln, line, dim, illegal
    instrs = [
        make_instruction(0x0A, dst=4, src0=5),              # SMOV
        make_instruction(0x03, dst=5, src0=6),              # MOVI
        make_instruction(0x6A, dst=6, src0=7, src1=8),      # PLN
        make_instruction(0x6B, dst=7, src0=8, src1=9),      # LINE
        make_instruction(0x69, dst=8, src0=9, src1=10),     # DIM
        make_instruction(0x5C, dst=9, src0=10, src1=11, saturate=1),  # MADM.sat
        make_instruction(0x7F),                              # ILLEGAL
        make_instruction(0x29),                              # HALT
    ]
    write_bin(out_dir, "misc_ops_dg2", instrs)

    # 10. Predicated instructions
    instrs = [
        make_instruction(0x5A, dst=4, src0=5, src1=6, cond_mod=2),         # CMP.nz
        make_instruction(0x40, dst=7, src0=8, src1=9, pred_ctrl=1),        # ADD (f0.0)
        make_instruction(0x41, dst=10, src0=11, src1=12, pred_ctrl=2),     # MUL (f0.1)
        make_instruction(0x6C, dst=13, src0=14, src1=15, pred_ctrl=1),     # SEL (f0.0)
        make_instruction(0x21, pred_ctrl=1),                                # BRD (f0.0)
        make_instruction(0x22, cond_mod=1),                                 # IF.z
        make_instruction(0x25),                                             # ENDIF
        make_instruction(0x29),                                             # HALT
    ]
    write_bin(out_dir, "predicated_dg2", instrs)

    # 11. Gen9 variant
    instrs = [
        make_instruction(0x01, dst=4, src0=5),
        make_instruction(0x40, dst=6, src0=4, src1=5),
        make_instruction(0x29),
    ]
    write_bin(out_dir, "basic_gen9", instrs, gfx_core=0x0C)

    # 12. Xe-HPC variant
    instrs = [
        make_instruction(0x57, dst=20, src0=10, src1=30),  # DPAS
        make_instruction(0x40, dst=4, src0=5, src1=6),
        make_instruction(0x29),
    ]
    write_bin(out_dir, "basic_pvc", instrs, gfx_core=0x12)

    # 13. Xe2 variant
    instrs = [
        make_instruction(0x40, dst=4, src0=5, src1=6),
        make_instruction(0x57, dst=20, src0=10, src1=30),  # DPAS
        make_instruction(0x29),
    ]
    write_bin(out_dir, "basic_bmg", instrs, gfx_core=0x14)

    print(f"Generated {len(os.listdir(out_dir))} test binaries in {out_dir}")


def write_bin(out_dir, name, instructions, gfx_core=GFXCORE_XE_HPG):
    data = make_ze_binary(name, instructions, gfx_core)
    path = os.path.join(out_dir, f"{name}.bin")
    with open(path, 'wb') as f:
        f.write(data)
    size = len(data)
    n_instr = len(instructions)
    print(f"  {name}.bin: {size} bytes, {n_instr} instructions")


if __name__ == '__main__':
    out_dir = sys.argv[1] if len(sys.argv) > 1 else 'test/kernels'
    generate_corpus(out_dir)
