// Classify memory access patterns in Intel GPU disassembly.
// Intel GPU uses SEND messages with different SFIDs to access different memory spaces:
//   UGM  (SFID=0) - Untyped Global Memory
//   SLM  (SFID=3) - Shared Local Memory (per-workgroup scratchpad)
//   URB  (SFID=4) - Unified Return Buffer (fixed-function pipeline data)
//   Sampler (SFID=7) - Texture sampling
//   Other SFIDs for render target, typed surfaces, etc.
//
// @category IntelGPU
// @keybinding
// @menupath Analysis.Intel GPU.Analyze Memory Patterns

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;

public class AnalyzeMemoryPatterns extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();
        BookmarkManager bookmarkMgr = currentProgram.getBookmarkManager();

        int ugmCount = 0;   // Untyped Global Memory (SFID=0)
        int slmCount = 0;   // Shared Local Memory (SFID=3)
        int urbCount = 0;   // Unified Return Buffer (SFID=4)
        int samplerCount = 0; // Sampler (SFID=7)
        int otherSendCount = 0;
        int mathCount = 0;   // MATH.* transcendental operations

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) continue;

            Address addr = instr.getAddress();
            String rep = instr.toString();
            String lower = rep.toLowerCase();

            // Classify SEND/SENDS/SENDC instructions by SFID
            if (mnemonic.startsWith("SEND") || mnemonic.equals("SENDC")) {
                int sfid = classifySFID(rep);

                switch (sfid) {
                    case 0: // UGM - Untyped Global Memory
                        ugmCount++;
                        String ugmOp = isStore(rep) ? "STORE" : "LOAD";
                        listing.setComment(addr, CodeUnit.PRE_COMMENT,
                            "GLOBAL MEMORY " + ugmOp + " (UGM, SFID=0)\n" +
                            "  Untyped global memory access via SEND message\n" +
                            "  Equivalent to AMD GLOBAL_LOAD/GLOBAL_STORE");
                        bookmarkMgr.setBookmark(addr, BookmarkType.NOTE,
                            "Memory", "UGM " + ugmOp);
                        break;

                    case 3: // SLM - Shared Local Memory
                        slmCount++;
                        String slmOp = isStore(rep) ? "STORE" : "LOAD";
                        listing.setComment(addr, CodeUnit.PRE_COMMENT,
                            "SHARED LOCAL MEMORY " + slmOp + " (SLM, SFID=3)\n" +
                            "  Per-workgroup scratchpad memory (64KB typical)\n" +
                            "  Equivalent to AMD LDS (DS_READ/DS_WRITE)");
                        bookmarkMgr.setBookmark(addr, BookmarkType.NOTE,
                            "Memory", "SLM " + slmOp);
                        break;

                    case 4: // URB - Unified Return Buffer
                        urbCount++;
                        listing.setComment(addr, CodeUnit.PRE_COMMENT,
                            "URB ACCESS (SFID=4)\n" +
                            "  Unified Return Buffer: fixed-function pipeline data exchange\n" +
                            "  Used for VS/HS/DS/GS output and input");
                        bookmarkMgr.setBookmark(addr, BookmarkType.NOTE,
                            "Memory", "URB access");
                        break;

                    case 7: // Sampler
                        samplerCount++;
                        listing.setComment(addr, CodeUnit.PRE_COMMENT,
                            "SAMPLER ACCESS (SFID=7)\n" +
                            "  Texture sample/load via sampler unit\n" +
                            "  Equivalent to AMD IMAGE_SAMPLE/IMAGE_LOAD");
                        bookmarkMgr.setBookmark(addr, BookmarkType.NOTE,
                            "Memory", "Sampler");
                        break;

                    default:
                        otherSendCount++;
                        listing.setComment(addr, CodeUnit.PRE_COMMENT,
                            "SEND MESSAGE (SFID=" + sfid + ")\n" +
                            "  Message to shared function unit");
                        break;
                }
            }

            // MATH.* transcendental operations (use the math shared function)
            if (mnemonic.startsWith("MATH.") || mnemonic.startsWith("MATH_")) {
                mathCount++;
                String mathOp = mnemonic.substring(5);
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "MATH OPERATION: " + mathOp + "\n" +
                    "  Hardware transcendental via math pipeline");
            }
        }

        println("Memory access patterns:");
        println("  UGM (global):  " + ugmCount);
        println("  SLM (local):   " + slmCount);
        println("  URB (fixed):   " + urbCount);
        println("  Sampler:       " + samplerCount);
        println("  Other SEND:    " + otherSendCount);
        println("  MATH ops:      " + mathCount);
    }

    /**
     * Classify the SFID from the SEND instruction representation.
     * The SFID may appear in the disassembly as part of the message descriptor
     * or as an explicit annotation by the Ghidra processor module.
     */
    private int classifySFID(String rep) {
        String lower = rep.toLowerCase();

        // Try explicit SFID markers
        if (lower.contains("sfid=0") || lower.contains("sfid:0") || lower.contains("ugm")) return 0;
        if (lower.contains("sfid=1") || lower.contains("sfid:1")) return 1;
        if (lower.contains("sfid=2") || lower.contains("sfid:2")) return 2;
        if (lower.contains("sfid=3") || lower.contains("sfid:3") || lower.contains("slm")) return 3;
        if (lower.contains("sfid=4") || lower.contains("sfid:4") || lower.contains("urb")) return 4;
        if (lower.contains("sfid=5") || lower.contains("sfid:5")) return 5;
        if (lower.contains("sfid=6") || lower.contains("sfid:6")) return 6;
        if (lower.contains("sfid=7") || lower.contains("sfid:7") || lower.contains("sampler")) return 7;

        // Try parsing from message descriptor bits if present as hex
        // The SFID is typically in bits [3:0] of the extended message descriptor
        // This is a best-effort heuristic
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(
            "(?:exdesc|ext_desc|ex_desc)[=:]\\s*0x([0-9a-fA-F]+)").matcher(rep);
        if (m.find()) {
            try {
                long exDesc = Long.parseLong(m.group(1), 16);
                return (int)(exDesc & 0xF);
            } catch (NumberFormatException e) {
                // fall through
            }
        }

        return -1; // unknown
    }

    /**
     * Heuristic to determine if a SEND is a store (write) operation.
     */
    private boolean isStore(String rep) {
        String lower = rep.toLowerCase();
        return lower.contains("store") || lower.contains("write") ||
               lower.contains("st.") || lower.contains("_st");
    }
}
