// Intel GPU Master Analysis Script
// Runs all GPU analysis scripts in sequence for comprehensive kernel analysis.
//
// Usage: Run from Ghidra Script Manager after loading an Intel GPU ZE Binary.
//
// @category IntelGPU
// @keybinding
// @menupath Analysis.Intel GPU.Analyze All

import ghidra.app.script.GhidraScript;

public class AnalyzeGPU extends GhidraScript {

    @Override
    protected void run() throws Exception {
        println("=== Intel GPU Comprehensive Analysis ===");
        println("Program: " + currentProgram.getName());
        println("Processor: " + currentProgram.getLanguage().getProcessor());
        println("Variant: " + currentProgram.getLanguage().getLanguageDescription().getVariant());
        println("");

        // 1. Ensure all code is disassembled (GPU divergent control flow
        //    causes the linear disassembler to miss code paths)
        println("--- Phase 1: Force Disassembly ---");
        runScript("DisassembleAll");

        // 2. Annotate divergent control flow (if/else/endif, while, goto)
        println("");
        println("--- Phase 2: Divergence Analysis ---");
        runScript("AnnotateDivergence");

        // 3. Annotate cross-lane (region-based) operations
        println("");
        println("--- Phase 3: Cross-Lane (Region) Analysis ---");
        runScript("AnnotateShuffles");

        // 4. Classify memory access patterns (UGM, SLM, URB, sampler)
        println("");
        println("--- Phase 4: Memory Pattern Analysis ---");
        runScript("AnalyzeMemoryPatterns");

        // 5. Annotate XMX / DPAS (matrix) operations
        println("");
        println("--- Phase 5: Matrix Operation Analysis ---");
        runScript("AnnotateTensorOps");

        // 6. Infer parameter types from usage patterns
        println("");
        println("--- Phase 6: Parameter Type Inference ---");
        runScript("InferParamTypes");

        println("");
        println("=== Intel GPU Analysis Complete ===");
    }
}
