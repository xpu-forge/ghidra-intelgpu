package intelgpu;

import java.io.IOException;
import java.io.InputStream;
import java.util.*;

import ghidra.app.util.Option;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractLibrarySupportLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Ghidra Loader for Intel GPU compute kernel ELF files.
 *
 * Intel GPU binaries (ZE Binary format) use ELF with machine type
 * EM_INTELGT (205 / 0xCD). Sections include:
 *   .text.kernelName — kernel machine code
 *   .ze_info         — kernel metadata (YAML-like)
 *   .data / .rodata  — constant data
 *   .symtab          — symbol table with kernel entry points
 *
 * The loader auto-detects the GPU architecture from ELF flags and selects
 * the appropriate Sleigh language variant.
 */
public class IntelGpuLoader extends AbstractLibrarySupportLoader {

    public static final String LOADER_NAME = "Intel GPU ZE Binary";
    public static final int EM_INTELGT = 205;

    @Override
    public String getName() {
        return LOADER_NAME;
    }

    @Override
    public int getTierPriority() {
        return 40; // Higher priority than ElfLoader (50) for Intel GPU files
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        List<LoadSpec> loadSpecs = new ArrayList<>();
        try {
            BinaryReader reader = new BinaryReader(provider, true);
            if (provider.length() < 16) return loadSpecs;

            // Check for ELF with EM_INTELGT
            byte[] magic = reader.readByteArray(0, 4);
            if (magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
                int machineType = reader.readUnsignedShort(18);
                if (machineType == EM_INTELGT) {
                    int elfClass = reader.readUnsignedByte(4);
                    int flags = (elfClass == 2) ? reader.readInt(48) : reader.readInt(36);
                    String variant = getArchVariant(flags);
                    loadSpecs.add(new LoadSpec(this, 0,
                        new LanguageCompilerSpecPair("IntelGPU:LE:64:" + variant, "zebin"), true));
                }
            }
        } catch (Exception e) {
            // Not a valid Intel GPU ZE Binary
        }
        return loadSpecs;
    }

    @Override
    protected void load(Program program, Loader.ImporterSettings settings)
            throws CancelledException, IOException {

        ByteProvider provider = settings.provider();
        MessageLog log = settings.log();
        TaskMonitor monitor = settings.monitor();
        Memory memory = program.getMemory();
        BinaryReader reader = new BinaryReader(provider, true);

        try {
            int elfClass = reader.readUnsignedByte(4);
            boolean is64 = (elfClass == 2);

            long shoff;
            int shentsize, shnum, shstrndx;
            if (is64) {
                shoff = reader.readLong(40);
                shentsize = reader.readUnsignedShort(58);
                shnum = reader.readUnsignedShort(60);
                shstrndx = reader.readUnsignedShort(62);
            } else {
                shoff = reader.readInt(32) & 0xFFFFFFFFL;
                shentsize = reader.readUnsignedShort(46);
                shnum = reader.readUnsignedShort(48);
                shstrndx = reader.readUnsignedShort(50);
            }

            if (shoff == 0 || shnum == 0) {
                log.appendMsg("No section headers found in ZE Binary");
                return;
            }

            // Read section name string table
            long strTabOff, strTabSize;
            if (is64) {
                strTabOff = reader.readLong(shoff + (long) shstrndx * shentsize + 24);
                strTabSize = reader.readLong(shoff + (long) shstrndx * shentsize + 32);
            } else {
                strTabOff = reader.readInt((int)(shoff + shstrndx * shentsize + 16)) & 0xFFFFFFFFL;
                strTabSize = reader.readInt((int)(shoff + shstrndx * shentsize + 20)) & 0xFFFFFFFFL;
            }
            byte[] strTab = reader.readByteArray(strTabOff, (int) strTabSize);

            AddressSpace globalSpace = program.getAddressFactory().getDefaultAddressSpace();
            long textFallbackAddr = 0;

            // --- First pass: load sections ---
            for (int i = 0; i < shnum; i++) {
                long shEntryOff = shoff + (long) i * shentsize;
                int nameIdx, shType;
                long shFlags, shAddr, shFileOff, shSize;

                if (is64) {
                    nameIdx = reader.readInt(shEntryOff);
                    shType = reader.readInt(shEntryOff + 4);
                    shFlags = reader.readLong(shEntryOff + 8);
                    shAddr = reader.readLong(shEntryOff + 16);
                    shFileOff = reader.readLong(shEntryOff + 24);
                    shSize = reader.readLong(shEntryOff + 32);
                } else {
                    nameIdx = reader.readInt((int) shEntryOff);
                    shType = reader.readInt((int) shEntryOff + 4);
                    shFlags = reader.readInt((int) shEntryOff + 8) & 0xFFFFFFFFL;
                    shAddr = reader.readInt((int) shEntryOff + 12) & 0xFFFFFFFFL;
                    shFileOff = reader.readInt((int) shEntryOff + 16) & 0xFFFFFFFFL;
                    shSize = reader.readInt((int) shEntryOff + 20) & 0xFFFFFFFFL;
                }

                String name = readString(strTab, nameIdx);
                if (shSize == 0 || shType == 0) continue;

                if (name.startsWith(".text")) {
                    byte[] data = reader.readByteArray(shFileOff, (int) shSize);

                    long loadAddr = (shAddr != 0) ? shAddr : textFallbackAddr;
                    Address addr = globalSpace.getAddress(loadAddr);
                    InputStream is = new java.io.ByteArrayInputStream(data);
                    MemoryBlock block = memory.createInitializedBlock(
                        name, addr, is, data.length, monitor, false);
                    block.setRead(true);
                    block.setWrite(false);
                    block.setExecute(true);

                    // Create entry point and function at section start
                    program.getSymbolTable().addExternalEntryPoint(addr);

                    String kernelName = null;
                    if (name.length() > 6) {
                        kernelName = name.substring(6);
                        if (kernelName.startsWith(".")) {
                            kernelName = kernelName.substring(1);
                        }
                        program.getSymbolTable().createLabel(addr, kernelName, SourceType.IMPORTED);
                    }

                    // Create function immediately so it appears in GUI without
                    // requiring manual "Analyze" step
                    try {
                        String funcName = (kernelName != null && !kernelName.isEmpty())
                            ? kernelName : "kernel_" + Long.toHexString(loadAddr);
                        Address funcEnd = addr.add(data.length - 1);
                        program.getFunctionManager().createFunction(
                            funcName, addr,
                            new AddressSet(addr, funcEnd),
                            SourceType.IMPORTED);
                    } catch (Exception e) {
                        // Function may already exist from symbol table pass
                    }

                    textFallbackAddr = loadAddr + shSize;
                    textFallbackAddr = (textFallbackAddr + 0xFF) & ~0xFFL;
                    log.appendMsg("Loaded: " + name + " (" + shSize + " bytes) at " + addr);

                } else if (name.equals(".ze_info") || name.startsWith(".ze_info.")) {
                    // ZE Binary kernel metadata (YAML-like format)
                    byte[] data = reader.readByteArray(shFileOff, (int) shSize);
                    try {
                        InputStream is = new java.io.ByteArrayInputStream(data);
                        MemoryBlock block = memory.createInitializedBlock(
                            name, globalSpace.getAddress(0), is, data.length, monitor, true);
                        block.setRead(true);
                        block.setWrite(false);
                        block.setExecute(false);
                        log.appendMsg("Loaded: " + name + " (" + shSize + " bytes) — kernel metadata");
                    } catch (Exception e) {
                        log.appendMsg("Could not load " + name + ": " + e.getMessage());
                    }

                } else if (name.equals(".note.intelgt.compat")) {
                    // Intel GT compatibility note — contains device/platform info
                    byte[] data = reader.readByteArray(shFileOff, (int) shSize);
                    try {
                        long noteAddr = 0x20000000L;
                        InputStream is = new java.io.ByteArrayInputStream(data);
                        MemoryBlock block = memory.createInitializedBlock(
                            name, globalSpace.getAddress(noteAddr), is, data.length, monitor, false);
                        block.setRead(true);
                        block.setWrite(false);
                        block.setExecute(false);
                        log.appendMsg("Loaded: " + name + " (" + shSize + " bytes)");
                    } catch (Exception e) {
                        log.appendMsg("Could not load " + name + ": " + e.getMessage());
                    }

                } else if (name.equals(".rodata") || name.startsWith(".rodata.") ||
                           name.equals(".data") || name.startsWith(".data.")) {
                    byte[] data = reader.readByteArray(shFileOff, (int) shSize);
                    try {
                        Address addr = globalSpace.getAddress(0x10000000L + textFallbackAddr);
                        InputStream is = new java.io.ByteArrayInputStream(data);
                        MemoryBlock block = memory.createInitializedBlock(
                            name, addr, is, data.length, monitor, false);
                        block.setRead(true);
                        block.setWrite(name.startsWith(".data"));
                        block.setExecute(false);
                        log.appendMsg("Loaded: " + name + " (" + shSize + " bytes)");
                    } catch (Exception e) {
                        log.appendMsg("Could not load " + name + ": " + e.getMessage());
                    }
                }
            }

            // --- Second pass: parse symbol table for kernel entry points ---
            for (int i = 0; i < shnum; i++) {
                long shEntryOff = shoff + (long) i * shentsize;
                int shType = is64 ? reader.readInt(shEntryOff + 4) : reader.readInt((int) shEntryOff + 4);

                // SHT_SYMTAB=2, SHT_DYNSYM=11
                if (shType != 2 && shType != 11) continue;

                long symOff, symSize;
                int symEntSize;
                if (is64) {
                    symOff = reader.readLong(shEntryOff + 24);
                    symSize = reader.readLong(shEntryOff + 32);
                    symEntSize = 24; // sizeof(Elf64_Sym)
                } else {
                    symOff = reader.readInt((int) shEntryOff + 16) & 0xFFFFFFFFL;
                    symSize = reader.readInt((int) shEntryOff + 20) & 0xFFFFFFFFL;
                    symEntSize = 16;
                }

                // Get linked string table
                int symLink = is64 ? reader.readInt(shEntryOff + 40) : reader.readInt((int) shEntryOff + 24);
                long symStrOff = 0, symStrSize = 0;
                if (symLink > 0 && symLink < shnum) {
                    long linkOff = shoff + (long) symLink * shentsize;
                    symStrOff = is64 ? reader.readLong(linkOff + 24) : (reader.readInt((int) linkOff + 16) & 0xFFFFFFFFL);
                    symStrSize = is64 ? reader.readLong(linkOff + 32) : (reader.readInt((int) linkOff + 20) & 0xFFFFFFFFL);
                }
                byte[] symStrTab = (symStrSize > 0) ? reader.readByteArray(symStrOff, (int) symStrSize) : new byte[0];

                int numSyms = (int) (symSize / symEntSize);
                for (int si = 0; si < numSyms; si++) {
                    long soff = symOff + (long) si * symEntSize;
                    int stName;
                    long stValue, stSize;
                    int stInfo;

                    if (is64) {
                        stName = reader.readInt(soff);
                        stInfo = reader.readUnsignedByte(soff + 4);
                        stValue = reader.readLong(soff + 8);
                        stSize = reader.readLong(soff + 16);
                    } else {
                        stName = reader.readInt((int) soff);
                        stValue = reader.readInt((int) soff + 4) & 0xFFFFFFFFL;
                        stSize = reader.readInt((int) soff + 8) & 0xFFFFFFFFL;
                        stInfo = reader.readUnsignedByte((int) soff + 12);
                    }

                    int stType = stInfo & 0xF;
                    if (stType != 2) continue; // STT_FUNC = 2

                    String symName = readString(symStrTab, stName);
                    if (symName.isEmpty() || stValue == 0) continue;

                    Address funcAddr = globalSpace.getAddress(stValue);
                    if (!memory.contains(funcAddr)) continue;

                    try {
                        program.getSymbolTable().createLabel(funcAddr, symName, SourceType.IMPORTED);
                        program.getSymbolTable().addExternalEntryPoint(funcAddr);

                        // Find end of kernel (look for EOT send or halt pattern)
                        long codeEnd = stSize;
                        program.getFunctionManager().createFunction(
                            symName, funcAddr,
                            new AddressSet(funcAddr, funcAddr.add(codeEnd > 0 ? codeEnd - 1 : 0)),
                            SourceType.IMPORTED);

                        log.appendMsg("Kernel: " + symName + " at " + funcAddr +
                            " (" + codeEnd + " bytes)");
                    } catch (Exception e) {
                        // May already exist from .text section handling
                    }
                }
            }
        } catch (Exception e) {
            throw new IOException("Failed to load Intel GPU ZE Binary: " + e.getMessage(), e);
        }
    }

    /**
     * Map ELF flags to Intel GPU architecture variant.
     *
     * ZE Binary e_flags encoding (from IGC source):
     *   bits [7:0]  = product family
     *   bits [15:8] = GFXCORE_FAMILY
     *
     * GFXCORE_FAMILY values (from IGC igfxfmid.h):
     *   0x0C (12) = GFXCORE_FAMILY_GEN9    (Skylake, Kaby Lake, Coffee Lake)
     *   0x0D (13) = GFXCORE_FAMILY_GEN11   (Ice Lake)
     *   0x0E (14) = GFXCORE_FAMILY_GEN12   (Tiger Lake, DG1)
     *   0x0F (15) = GFXCORE_FAMILY_XE_HP   (DG2 pre-production)
     *   0x11 (17) = GFXCORE_FAMILY_XE_HPG  (DG2 / Arc Alchemist)
     *   0x12 (18) = GFXCORE_FAMILY_XE_HPC  (Ponte Vecchio)
     *   0x13 (19) = GFXCORE_FAMILY_XE_LPG  (Meteor Lake)
     *   0x14 (20) = GFXCORE_FAMILY_XE2_LPG (Lunar Lake / Battlemage)
     *   0x15 (21) = GFXCORE_FAMILY_XE2_HPG (Battlemage discrete)
     */
    static String getArchVariant(int flags) {
        int gfxCore = (flags >> 8) & 0xFF;

        // Gen9 family
        if (gfxCore == 0x0C) return "Gen9";

        // Gen11
        if (gfxCore == 0x0D) return "Gen12"; // map Gen11 to Gen12 (closest)

        // Gen12 / Xe-LP
        if (gfxCore == 0x0E) return "Gen12";

        // Xe-HP (pre-prod DG2) — map to Xe-HPG
        if (gfxCore == 0x0F) return "XeHPG";

        // Xe-HPG (DG2 / Arc Alchemist)
        if (gfxCore == 0x11) return "XeHPG";

        // Xe-HPC (Ponte Vecchio)
        if (gfxCore == 0x12) return "XeHPC";

        // Xe-LPG (Meteor Lake) — map to Xe-HPG (closest encoding)
        if (gfxCore == 0x13) return "XeHPG";

        // Xe2-LPG (Lunar Lake) / Xe2-HPG (Battlemage)
        if (gfxCore == 0x14 || gfxCore == 0x15) return "Xe2";

        // Product family fallback (bits [7:0])
        int product = flags & 0xFF;
        if (product >= 0x30 && product <= 0x3F) return "Gen9";
        if (product >= 0x40 && product <= 0x4F) return "Gen12";
        if (product >= 0x50 && product <= 0x5F) return "XeHPG";
        if (product >= 0x60 && product <= 0x6F) return "XeHPC";
        if (product >= 0x70 && product <= 0x7F) return "Xe2";

        // Default to Xe-HPG (most common current target)
        return "XeHPG";
    }

    private String readString(byte[] data, int offset) {
        if (offset < 0 || offset >= data.length) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = offset; i < data.length && data[i] != 0; i++) {
            sb.append((char) data[i]);
        }
        return sb.toString();
    }

    @Override
    public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
                                          DomainObject domainObject, boolean isLoadIntoProgram,
                                          boolean isAddToProgram) {
        return new ArrayList<>();
    }

    @Override
    public String validateOptions(ByteProvider provider, LoadSpec loadSpec,
                                 List<Option> options, Program program) {
        return null;
    }
}
