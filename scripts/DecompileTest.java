// Test script that prints disassembly summary, function list, and decompiler output
// for Intel GPU programs. Useful for quick validation of the analysis pipeline.
//
// @category IntelGPU
// @keybinding
// @menupath Analysis.Intel GPU.Decompile Test

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;

public class DecompileTest extends GhidraScript {

    @Override
    protected void run() throws Exception {
        println("=== Intel GPU Disassembly Summary ===");
        println("Program: " + currentProgram.getName());
        println("Language: " + currentProgram.getLanguageID());
        println("");

        // Memory blocks
        Memory memory = currentProgram.getMemory();
        for (MemoryBlock block : memory.getBlocks()) {
            println("  Block: " + block.getName() +
                    " [" + block.getStart() + " - " + block.getEnd() + "]" +
                    " size=" + block.getSize() +
                    (block.isExecute() ? " EXEC" : ""));
        }
        println("");

        // Instruction summary
        InstructionIterator iter = currentProgram.getListing().getInstructions(true);
        int total = 0, unknown = 0;
        java.util.Map<String, Integer> mnemonicCounts = new java.util.TreeMap<>();
        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction instr = iter.next();
            total++;
            String mnem = instr.getMnemonicString();
            if (mnem != null) {
                mnemonicCounts.merge(mnem, 1, Integer::sum);
                if (mnem.equals("UNKNOWN") || mnem.startsWith("UNKNOWN")) unknown++;
            }
        }
        println("Total: " + total + " instructions, " + unknown + " UNKNOWN");
        println("");

        // Top mnemonics
        println("Top instruction mnemonics:");
        mnemonicCounts.entrySet().stream()
            .sorted((a, b) -> b.getValue() - a.getValue())
            .limit(20)
            .forEach(e -> println("  " + e.getValue() + "x " + e.getKey()));
        println("");

        // Functions
        println("=== Functions ===");
        FunctionIterator funcs = currentProgram.getListing().getFunctions(true);
        int funcCount = 0;
        while (funcs.hasNext()) {
            if (monitor.isCancelled()) break;
            Function func = funcs.next();
            println("  " + func.getName() + " at " + func.getEntryPoint());
            funcCount++;
        }
        println("Total: " + funcCount + " functions");

        // Decompiler output
        println("\n=== Decompiler Output ===");
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        funcs = currentProgram.getListing().getFunctions(true);
        while (funcs.hasNext()) {
            if (monitor.isCancelled()) break;
            Function func = funcs.next();
            println("\n--- " + func.getName() + " ---");

            DecompileResults results = decomp.decompileFunction(func, 30, monitor);
            if (results.decompileCompleted()) {
                DecompiledFunction df = results.getDecompiledFunction();
                if (df != null) {
                    println(df.getC());
                } else {
                    println("  (no C output)");
                }
            } else {
                println("  FAILED: " + results.getErrorMessage());
            }
        }
        decomp.dispose();
    }
}
