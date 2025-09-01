// Intel GPU Divergence Analysis Script
// Marks divergent control flow regions, flag predication, and barriers.
//
// Intel GPU uses per-instruction flag-based predication (f0.0, f0.1, f1.0, f1.1)
// and structured control flow (if/else/endif, while/break/cont) for SIMT
// divergence management. This script identifies and annotates these patterns.
//
// @category IntelGPU
// @keybinding
// @menupath Analysis.Intel GPU.Annotate Divergence

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;

public class AnnotateDivergence extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();
        BookmarkManager bookmarkMgr = currentProgram.getBookmarkManager();
        InstructionIterator iter = listing.getInstructions(true);

        int structuredIf = 0, structuredWhile = 0;
        int barriers = 0, gotos = 0;
        int predicatedInstr = 0;

        while (iter.hasNext() && !monitor.isCancelled()) {
            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) continue;

            Address addr = instr.getAddress();
            String rep = instr.toString();

            // Structured control flow
            if (mnemonic.equals("IF")) {
                structuredIf++;
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "DIVERGENCE: Structured IF\n" +
                    "  Push execution mask, branch to else/endif if predicate false.\n" +
                    "  Threads that fail the condition are deactivated until endif.");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU",
                    "Divergent if");
            } else if (mnemonic.equals("ELSE")) {
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "DIVERGENCE: Structured ELSE\n" +
                    "  Flip execution mask: threads that passed IF are now inactive,\n" +
                    "  threads that failed IF are now active.");
            } else if (mnemonic.equals("ENDIF")) {
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "DIVERGENCE: Structured ENDIF\n" +
                    "  Pop execution mask, restore pre-IF state.\n" +
                    "  All threads reconverge here.");
            } else if (mnemonic.equals("WHILE")) {
                structuredWhile++;
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "DIVERGENCE: Structured WHILE (loop back-edge)\n" +
                    "  Jump to loop header if any lanes are still active.\n" +
                    "  Exited lanes remain deactivated until all lanes finish.");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU",
                    "Divergent while loop");
            } else if (mnemonic.equals("BREAK")) {
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "DIVERGENCE: BREAK from while\n" +
                    "  Deactivate current lanes, skip to while end.");
            } else if (mnemonic.equals("CONT")) {
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "DIVERGENCE: CONTINUE in while\n" +
                    "  Deactivate current lanes until next iteration.");
            }

            // Barriers
            if (mnemonic.equals("SYNC.BAR")) {
                barriers++;
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Barrier");
            }

            // Unstructured goto (more complex divergence)
            if (mnemonic.equals("GOTO")) {
                gotos++;
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU",
                    "Unstructured goto (complex divergence)");
            }

            // Predicated instructions (flag guard)
            if (rep.contains("(f0.") || rep.contains("(f1.") ||
                rep.contains("(!f0.") || rep.contains("(!f1.")) {
                predicatedInstr++;
            }
        }

        println("Divergence analysis:");
        println("  Structured if:   " + structuredIf);
        println("  Structured while: " + structuredWhile);
        println("  Barriers:         " + barriers);
        println("  Unstructured goto: " + gotos);
        println("  Predicated instr:  " + predicatedInstr);
    }
}
