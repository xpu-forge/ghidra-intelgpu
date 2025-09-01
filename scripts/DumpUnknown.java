// Collect unknown/unrecognized opcodes from Intel GPU disassembly and dump
// them to /tmp/ghidra_unknown_intelgpu.txt for analysis.
// Intel GPU instructions are 128-bit (16 bytes) or 64-bit compacted (8 bytes).
//
// @category IntelGPU
// @keybinding
// @menupath Analysis.Intel GPU.Dump Unknown

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import java.io.*;

public class DumpUnknown extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String outPath = "/tmp/ghidra_unknown_intelgpu.txt";
        PrintWriter pw = new PrintWriter(new FileWriter(outPath));
        Memory memory = currentProgram.getMemory();
        InstructionIterator iter = currentProgram.getListing().getInstructions(true);

        int total = 0, unknown = 0;
        java.util.Map<String, Integer> opcodes = new java.util.TreeMap<>();

        pw.println("Program: " + currentProgram.getName());
        pw.println("Language: " + currentProgram.getLanguageID());
        pw.println("");

        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = iter.next();
            total++;
            String mnemonic = instr.getMnemonicString();

            if ("UNKNOWN".equals(mnemonic) || "??".equals(mnemonic) ||
                (mnemonic != null && mnemonic.startsWith("UNKNOWN"))) {
                unknown++;
                try {
                    // Intel GPU instructions: read up to 16 bytes (128-bit native)
                    int instrLen = instr.getLength();
                    int readLen = Math.min(instrLen > 0 ? instrLen : 16, 16);
                    byte[] bytes = new byte[readLen];
                    memory.getBytes(instr.getAddress(), bytes);

                    // Build hex key from first 8 bytes (enough to identify opcode)
                    StringBuilder keyBuilder = new StringBuilder();
                    for (int i = 0; i < Math.min(readLen, 8); i++) {
                        keyBuilder.append(String.format("%02X", bytes[i] & 0xFF));
                    }
                    String key = keyBuilder.toString();
                    opcodes.merge(key, 1, Integer::sum);

                    // Write full detail
                    StringBuilder hexAll = new StringBuilder();
                    for (int i = 0; i < readLen; i++) {
                        hexAll.append(String.format("%02X ", bytes[i] & 0xFF));
                    }
                    pw.println("  " + instr.getAddress() + ": " + hexAll.toString().trim());
                } catch (Exception e) {
                    pw.println("  " + instr.getAddress() + ": (read error)");
                }
            }
        }

        pw.println("");
        pw.println("Total: " + total + " instructions, " + unknown + " UNKNOWN");
        pw.println("");
        pw.println("UNKNOWN opcode patterns (first 8 bytes):");
        for (var entry : opcodes.entrySet()) {
            pw.println("  " + entry.getValue() + "x " + entry.getKey());
        }

        pw.close();
        println("Unknown analysis written to " + outPath);
        println("Total: " + total + " instructions, " + unknown + " UNKNOWN");
    }
}
