package ghidra.app.util.bin.format.elf.extend;

import ghidra.app.util.bin.format.elf.*;

/**
 * Ghidra ELF extension for Intel GPU ZE Binary files.
 *
 * Intel GPU compute kernels are ELF binaries with machine type EM_INTELGT (205/0xCD).
 * They use the Level Zero Binary format (ZE Binary) with kernel code in .text sections
 * and metadata in .ze_info sections (YAML-like format).
 */
public class IntelGpu_ElfExtension extends ElfExtension {

    public static final int EM_INTELGT = 205;

    @Override
    public boolean canHandle(ElfHeader elf) {
        return elf.e_machine() == EM_INTELGT;
    }

    @Override
    public boolean canHandle(ElfLoadHelper elfLoadHelper) {
        return canHandle(elfLoadHelper.getElfHeader());
    }

    @Override
    public String getDataTypeSuffix() {
        return "IntelGT";
    }

    /**
     * Returns the preferred language variant based on ELF flags.
     */
    public static String getLanguageIdForFlags(int elfFlags) {
        return "IntelGPU:LE:64:XeHPG";
    }
}
