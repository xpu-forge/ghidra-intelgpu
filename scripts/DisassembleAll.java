// Force disassembly of every address in executable blocks at 8-byte boundaries.
// Intel GPU instructions are 128-bit (16 bytes) or 64-bit compacted (8 bytes),
// so we attempt disassembly at every 8-byte aligned address to catch code that
// isn't reachable via normal flow analysis.
//
// Unlike DisassembleEntry which follows control flow, this script brute-forces
// disassembly to handle code missed by the linear disassembler due to divergent
// control flow or indirect branches.
//
// @category IntelGPU
// @keybinding
// @menupath Analysis.Intel GPU.Disassemble All

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.address.*;

public class DisassembleAll extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        int disCount = 0;

        for (MemoryBlock block : memory.getBlocks()) {
            if (monitor.isCancelled()) break;
            if (!block.isExecute() || !block.isInitialized()) continue;

            Address start = block.getStart();
            Address end = block.getEnd();
            long size = block.getSize();

            println("Force-disassembling: " + block.getName() +
                    " [" + start + " - " + end + "] (" + size + " bytes)");

            // Disassemble at every 8-byte boundary (Intel GPU instruction alignment)
            Address addr = start;
            // Align to 8-byte boundary
            long offset = addr.getOffset();
            if (offset % 8 != 0) {
                addr = addr.add(8 - (offset % 8));
            }

            while (addr.compareTo(end) <= 0) {
                if (monitor.isCancelled()) break;

                Instruction existing = getInstructionAt(addr);
                if (existing == null) {
                    try {
                        disassemble(addr);
                        disCount++;
                    } catch (Exception e) {
                        // skip addresses that fail to disassemble
                    }
                }
                try {
                    addr = addr.add(8);
                } catch (Exception e) {
                    break;
                }
            }
        }

        // Count results
        InstructionIterator iter = currentProgram.getListing().getInstructions(true);
        int total = 0, unknown = 0;
        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction instr = iter.next();
            total++;
            if ("UNKNOWN".equals(instr.getMnemonicString())) unknown++;
        }

        println("Force disassembly touched " + disCount + " new address(es)");
        println("Total: " + total + " instructions, " + unknown + " UNKNOWN");
    }
}
