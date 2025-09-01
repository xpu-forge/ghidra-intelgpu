// Heuristic type inference for kernel parameters in Intel GPU disassembly.
// Analyzes how kernel arguments are used in GRF registers to infer types.
// Intel GPU kernels receive arguments via .ze_info metadata sections and
// cross-thread/per-thread payload registers.
//
// @category IntelGPU
// @keybinding
// @menupath Analysis.Intel GPU.Infer Param Types

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.*;

import java.util.*;
import java.util.regex.*;

public class InferParamTypes extends GhidraScript {

    private static final String TYPE_POINTER = "pointer";
    private static final String TYPE_INT = "int";
    private static final String TYPE_FLOAT = "float";
    private static final String TYPE_DOUBLE = "double";

    private static class ParamInfo {
        String name;
        Address address;
        String inferredType;
        String reason;
        boolean isWide;

        ParamInfo(String name, Address address) {
            this.name = name;
            this.address = address;
            this.inferredType = null;
            this.reason = null;
            this.isWide = false;
        }
    }

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();
        SymbolTable symbolTable = currentProgram.getSymbolTable();

        // Step 1: Find kernel parameter symbols
        // Intel GPU kernels may have param_* symbols from ze_info metadata,
        // or arg_* symbols from the loader
        Map<String, ParamInfo> params = new LinkedHashMap<>();
        SymbolIterator symIter = symbolTable.getAllSymbols(true);
        while (symIter.hasNext()) {
            if (monitor.isCancelled()) break;
            Symbol sym = symIter.next();
            String symName = sym.getName();
            if (symName != null && (symName.matches("param_\\d+") ||
                                    symName.matches("arg_\\d+") ||
                                    symName.matches("payload_\\d+"))) {
                params.put(symName, new ParamInfo(symName, sym.getAddress()));
            }
        }

        if (params.isEmpty()) {
            println("No param_*/arg_*/payload_* symbols found.");
            println("Intel GPU kernels receive arguments via ze_info metadata.");
            println("Try running DisassembleEntry first to create parameter symbols.");
            return;
        }

        println("Found " + params.size() + " kernel parameters. Analyzing usage...");

        // Step 2: Track how each parameter is used in instructions
        Map<String, List<String>> paramMnemonics = new LinkedHashMap<>();
        for (String pName : params.keySet()) {
            paramMnemonics.put(pName, new ArrayList<>());
        }

        Pattern paramPattern = Pattern.compile("(?:param|arg|payload)_(\\d+)");

        InstructionIterator instrIter = listing.getInstructions(true);
        while (instrIter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = instrIter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) continue;

            String repr = instr.toString();

            // Check if this instruction references any param
            Matcher matcher = paramPattern.matcher(repr);
            while (matcher.find()) {
                String prefix = repr.substring(Math.max(0, matcher.start() - 4), matcher.start());
                String paramName;
                if (prefix.contains("arg")) paramName = "arg_" + matcher.group(1);
                else if (prefix.contains("payload")) paramName = "payload_" + matcher.group(1);
                else paramName = "param_" + matcher.group(1);

                if (paramMnemonics.containsKey(paramName)) {
                    paramMnemonics.get(paramName).add(mnemonic + " " + repr);
                }
            }

            // Check operand references
            for (int i = 0; i < instr.getNumOperands(); i++) {
                Reference[] refs = instr.getOperandReferences(i);
                for (Reference ref : refs) {
                    Address toAddr = ref.getToAddress();
                    for (Map.Entry<String, ParamInfo> entry : params.entrySet()) {
                        if (toAddr.equals(entry.getValue().address)) {
                            paramMnemonics.get(entry.getKey()).add(mnemonic + " " + repr);
                        }
                    }
                }
            }
        }

        // Step 3: Apply heuristics to infer types
        for (Map.Entry<String, ParamInfo> entry : params.entrySet()) {
            String paramName = entry.getKey();
            ParamInfo info = entry.getValue();
            List<String> usages = paramMnemonics.get(paramName);
            if (usages == null || usages.isEmpty()) continue;
            inferType(info, usages);
        }

        // Step 4: Check for consecutive params that form 64-bit pointers
        List<String> sortedParams = new ArrayList<>(params.keySet());
        Collections.sort(sortedParams, (a, b) -> {
            int numA = Integer.parseInt(a.replaceAll("[^0-9]", ""));
            int numB = Integer.parseInt(b.replaceAll("[^0-9]", ""));
            return numA - numB;
        });

        for (int i = 0; i < sortedParams.size() - 1; i++) {
            ParamInfo current = params.get(sortedParams.get(i));
            ParamInfo next = params.get(sortedParams.get(i + 1));
            if (current.inferredType != null && current.inferredType.equals(TYPE_POINTER)) {
                long addrDiff = next.address.getOffset() - current.address.getOffset();
                if (addrDiff == 4 && (next.inferredType == null ||
                    next.inferredType.equals(TYPE_POINTER))) {
                    current.isWide = true;
                    current.reason = current.reason + " (64-bit, paired with " + next.name + ")";
                    next.inferredType = TYPE_POINTER;
                    next.reason = "high 32 bits of 64-bit pointer (paired with " + current.name + ")";
                    next.isWide = true;
                }
            }
        }

        // Step 5: Set comments and rename symbols
        int pointerCount = 0, intCount = 0, floatCount = 0, doubleCount = 0;
        int ptrIndex = 0;

        for (Map.Entry<String, ParamInfo> entry : params.entrySet()) {
            ParamInfo info = entry.getValue();
            if (info.inferredType == null) continue;

            String comment = buildComment(info);
            listing.setComment(info.address, CodeUnit.PRE_COMMENT, comment);

            String newName = null;
            switch (info.inferredType) {
                case TYPE_POINTER:
                    pointerCount++;
                    newName = "ptr_arg_" + ptrIndex++;
                    break;
                case TYPE_INT:
                    intCount++;
                    newName = intCount == 1 ? "n" : "n_" + (intCount - 1);
                    break;
                case TYPE_FLOAT:
                    floatCount++;
                    newName = floatCount == 1 ? "scalar_arg" : "scalar_arg_" + (floatCount - 1);
                    break;
                case TYPE_DOUBLE:
                    doubleCount++;
                    newName = doubleCount == 1 ? "dbl_arg" : "dbl_arg_" + (doubleCount - 1);
                    break;
            }

            if (newName != null) {
                try {
                    Symbol[] syms = symbolTable.getSymbols(info.address);
                    for (Symbol sym : syms) {
                        if (sym.getName().equals(info.name)) {
                            sym.setName(newName, SourceType.ANALYSIS);
                            break;
                        }
                    }
                } catch (Exception e) {
                    println("Warning: could not rename " + info.name + " to " + newName +
                            ": " + e.getMessage());
                }
            }
        }

        int totalTyped = pointerCount + intCount + floatCount + doubleCount;
        println("Inferred types for " + totalTyped + " parameters: " +
                pointerCount + " pointers, " + (intCount + floatCount + doubleCount) +
                " scalars (" + intCount + " int, " + floatCount + " float" +
                (doubleCount > 0 ? ", " + doubleCount + " double" : "") + ")");
    }

    private void inferType(ParamInfo info, List<String> usages) {
        for (String u : usages) {
            // Integer comparisons (bounds checks)
            if (u.contains("CMP") && (u.contains(".EQ") || u.contains(".LT") ||
                u.contains(".GT") || u.contains(".LE") || u.contains(".GE"))) {
                info.inferredType = TYPE_INT;
                info.reason = "bounds check (comparison)";
                return;
            }
        }

        for (String u : usages) {
            // Float arithmetic: Intel GPU uses type suffixes on ALU ops
            if (u.contains("MUL") && u.contains(":f") ||
                u.contains("ADD") && u.contains(":f") ||
                u.contains("MAD") && u.contains(":f") ||
                u.contains("FMA") || u.contains("MATH.")) {
                info.inferredType = TYPE_FLOAT;
                info.reason = "used in FP32 arithmetic";
                return;
            }
        }

        for (String u : usages) {
            // Double precision
            if (u.contains(":df") || u.contains(":q") ||
                (u.contains("MUL") || u.contains("ADD") || u.contains("MAD")) &&
                u.contains("DF")) {
                info.inferredType = TYPE_DOUBLE;
                info.reason = "used in FP64 arithmetic";
                return;
            }
        }

        for (String u : usages) {
            // Used as base address in SEND (memory access)
            if (u.contains("SEND") && (u.contains("UGM") || u.contains("ugm") ||
                u.contains("SFID=0") || u.contains("sfid=0"))) {
                info.inferredType = TYPE_POINTER;
                info.reason = "used as memory address (UGM SEND)";
                return;
            }
        }

        for (String u : usages) {
            // Address arithmetic (ADD with carry, or 64-bit ADD)
            if (u.contains("ADDC") || u.contains("ADD") && u.contains(":uq")) {
                info.inferredType = TYPE_POINTER;
                info.reason = "used in address arithmetic";
                return;
            }
        }

        for (String u : usages) {
            // Fallback: integer/scalar ops
            if (u.contains("ADD") || u.contains("MUL") || u.contains("SHL") ||
                u.contains("SHR") || u.contains("AND") || u.contains("OR") ||
                u.contains("MOV")) {
                info.inferredType = TYPE_INT;
                info.reason = "used in integer operations";
                return;
            }
        }
    }

    private String buildComment(ParamInfo info) {
        switch (info.inferredType) {
            case TYPE_POINTER:
                if (info.reason != null && info.reason.contains("high 32 bits")) {
                    return "PARAM TYPE: pointer (" + info.reason + ")";
                }
                return "PARAM TYPE: pointer (" + info.reason + ")" +
                       (info.isWide ? "\n  64-bit pointer (spans 8 bytes)" : "");
            case TYPE_INT:
                return "PARAM TYPE: int (" + info.reason + ")";
            case TYPE_FLOAT:
                return "PARAM TYPE: float (used in FP32 arithmetic)";
            case TYPE_DOUBLE:
                return "PARAM TYPE: double (used in FP64 arithmetic)";
            default:
                return "PARAM TYPE: unknown";
        }
    }
}
