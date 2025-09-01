// Disassemble Intel GPU kernels from entry points.
// Intel GPU kernels start at the .text section start directly (no 256-byte
// Kernel Descriptor like AMD). Functions are created from the symbol table
// and .ze_info metadata.
//
// @category IntelGPU
// @keybinding
// @menupath Analysis.Intel GPU.Disassemble Entry

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class DisassembleEntry extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        SymbolTable symbolTable = currentProgram.getSymbolTable();
        int blockCount = 0;
        int symFuncCount = 0;

        // Phase 1: Create functions from symbol table entries
        // Intel GPU ZE binaries have kernel entry symbols that point directly
        // to the start of executable code (no kernel descriptor indirection)
        println("Phase 1: Creating functions from symbol table...");
        SymbolIterator symIter = symbolTable.getAllSymbols(true);
        while (symIter.hasNext()) {
            if (monitor.isCancelled()) break;
            Symbol sym = symIter.next();

            // Skip non-function symbols, default symbols, and external references
            if (sym.getSource() == SourceType.DEFAULT) continue;
            if (sym.isExternal()) continue;

            Address symAddr = sym.getAddress();
            if (symAddr == null) continue;

            // Check if symbol is in an executable block
            MemoryBlock block = memory.getBlock(symAddr);
            if (block == null || !block.isExecute()) continue;

            String symName = sym.getName();
            if (symName == null || symName.isEmpty()) continue;

            // Skip internal/metadata symbols
            if (symName.startsWith(".") && !symName.startsWith(".text")) continue;

            // Disassemble at symbol address
            try {
                disassemble(symAddr);
                if (getFunctionAt(symAddr) == null) {
                    createFunction(symAddr, symName);
                    println("  Created function: " + symName + " at " + symAddr);
                    symFuncCount++;
                }
            } catch (Exception e) {
                println("  Warning: could not create function " + symName +
                        " at " + symAddr + ": " + e.getMessage());
            }
        }

        // Phase 2: Disassemble from .text block starts
        // Intel GPU kernels start at .text section start directly
        println("Phase 2: Disassembling from executable block starts...");
        for (MemoryBlock block : memory.getBlocks()) {
            if (monitor.isCancelled()) break;
            if (!block.isExecute() || !block.isInitialized()) continue;

            Address blockStart = block.getStart();
            long blockSize = block.getSize();
            String name = block.getName();

            println("Processing block: " + name + " [" + blockStart + "] (" +
                    blockSize + " bytes)");

            // Disassemble from block start (Intel GPU: code begins immediately)
            try {
                disassemble(blockStart);
            } catch (Exception e) {
                println("  Disassembly failed at " + blockStart + ": " + e.getMessage());
                continue;
            }

            // Create function if one doesn't already exist at block start
            if (getFunctionAt(blockStart) == null) {
                String funcName;
                if (name.startsWith(".text.")) {
                    funcName = name.substring(6);
                } else if (name.equals(".text")) {
                    funcName = "_kernel";
                } else {
                    funcName = name;
                }

                try {
                    createFunction(blockStart, funcName);
                    println("  Created function: " + funcName + " at " + blockStart);
                } catch (Exception e) {
                    println("  Function creation skipped: " + e.getMessage());
                }
            }
            blockCount++;
        }

        println("Disassembled " + blockCount + " executable block(s), " +
                symFuncCount + " function(s) from symbol table");
    }
}
