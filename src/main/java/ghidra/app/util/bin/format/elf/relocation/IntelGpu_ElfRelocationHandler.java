package ghidra.app.util.bin.format.elf.relocation;

import ghidra.app.util.bin.format.elf.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.reloc.RelocationResult;
import ghidra.util.exception.NotFoundException;

/**
 * Relocation handler for Intel GPU ZE Binary ELF files.
 *
 * Intel GPU binaries may contain architecture-specific relocation types.
 * This handler prevents Ghidra from crashing on unrecognized Intel GT
 * relocations by marking them as unsupported.
 */
public class IntelGpu_ElfRelocationHandler extends ElfRelocationHandler {

    public static final int EM_INTELGT = 205;

    @Override
    public boolean canRelocate(ElfHeader elfHeader) {
        return elfHeader.e_machine() == EM_INTELGT;
    }

    @Override
    protected RelocationResult relocate(ElfRelocationContext elfRelocationContext,
                                         ElfRelocation relocation,
                                         Address relocationAddress)
            throws MemoryAccessException, NotFoundException {
        return RelocationResult.UNSUPPORTED;
    }
}
