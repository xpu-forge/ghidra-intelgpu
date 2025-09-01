// Annotate matrix operations (DPAS - Dot Product Accumulate Systolic) in Intel GPU disassembly.
// DPAS is part of Intel's Xe Matrix eXtensions (XMX) for hardware matrix multiplication.
// Contiguous DPAS sequences are grouped into "matrix tiles" for easier analysis.
//
// @category IntelGPU
// @keybinding
// @menupath Analysis.Intel GPU.Annotate Tensor Ops

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;

import java.util.*;

public class AnnotateTensorOps extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();
        BookmarkManager bookmarkMgr = currentProgram.getBookmarkManager();

        int dpasCount = 0;
        int dpashCount = 0;

        InstructionIterator iter = listing.getInstructions(true);
        List<Address> dpasSequence = new ArrayList<>();
        Address sequenceStart = null;
        int gapCount = 0;
        final int MAX_GAP = 8;

        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) {
                gapCount++;
                if (gapCount > MAX_GAP && !dpasSequence.isEmpty()) {
                    annotateSequence(listing, bookmarkMgr, dpasSequence, sequenceStart);
                    dpasSequence.clear();
                    sequenceStart = null;
                    gapCount = 0;
                }
                continue;
            }

            if (mnemonic.startsWith("DPAS") || mnemonic.equals("dpas")) {
                dpasCount++;
                String comment = getDpasComment(mnemonic, instr.toString());
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT, comment);
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Matrix Core", "DPAS: dot product accumulate systolic");

                if (dpasSequence.isEmpty()) {
                    sequenceStart = instr.getAddress();
                }
                dpasSequence.add(instr.getAddress());
                gapCount = 0;

            } else if (mnemonic.startsWith("DPASH") || mnemonic.startsWith("DPASW") ||
                       mnemonic.equals("dpash") || mnemonic.equals("dpasw")) {
                // DPASW = DPAS-wide (uses wider systolic depth)
                // DPASH = half-precision DPAS variant
                dpashCount++;
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT,
                    "MATRIX OP: " + mnemonic + "\n" +
                    "  Wide/half-precision variant of DPAS (XMX)\n" +
                    "  Systolic matrix multiply-accumulate");
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Matrix Core", mnemonic);

                if (dpasSequence.isEmpty()) {
                    sequenceStart = instr.getAddress();
                }
                dpasSequence.add(instr.getAddress());
                gapCount = 0;
            } else {
                gapCount++;
                if (gapCount > MAX_GAP && !dpasSequence.isEmpty()) {
                    annotateSequence(listing, bookmarkMgr, dpasSequence, sequenceStart);
                    dpasSequence.clear();
                    sequenceStart = null;
                    gapCount = 0;
                }
            }
        }

        if (!dpasSequence.isEmpty()) {
            annotateSequence(listing, bookmarkMgr, dpasSequence, sequenceStart);
        }

        int total = dpasCount + dpashCount;
        println("Found " + total + " matrix operations (" +
                dpasCount + " DPAS, " + dpashCount + " DPASW/DPASH)");
    }

    /**
     * Generate a descriptive comment for a DPAS instruction.
     * DPAS performs C += A * B using systolic array hardware.
     * The suffix encodes precision: e.g., DPAS.bf16, DPAS.hf, DPAS.u8, DPAS.s8
     */
    private String getDpasComment(String mnemonic, String rep) {
        StringBuilder sb = new StringBuilder();
        sb.append("XMX MATRIX FMA: C += A * B (systolic)\n");
        sb.append("  DPAS (Dot Product Accumulate Systolic) via Xe Matrix eXtensions");

        String lower = mnemonic.toLowerCase() + " " + rep.toLowerCase();
        if (lower.contains("bf16") || lower.contains(".bf")) {
            sb.append("\n  Input: BF16, Accumulator: FP32");
        } else if (lower.contains("hf") || lower.contains("f16") || lower.contains(".h")) {
            sb.append("\n  Input: FP16, Accumulator: FP32");
        } else if (lower.contains("u8") || lower.contains("s8") || lower.contains("int8")) {
            sb.append("\n  Input: INT8, Accumulator: INT32");
        } else if (lower.contains("u4") || lower.contains("s4") || lower.contains("int4")) {
            sb.append("\n  Input: INT4, Accumulator: INT32");
        } else if (lower.contains("u2") || lower.contains("s2") || lower.contains("int2")) {
            sb.append("\n  Input: INT2, Accumulator: INT32");
        } else if (lower.contains("tf32")) {
            sb.append("\n  Input: TF32, Accumulator: FP32");
        }

        return sb.toString();
    }

    /**
     * Annotate a contiguous sequence of DPAS instructions as a matrix tile.
     */
    private void annotateSequence(Listing listing, BookmarkManager bookmarkMgr,
                                  java.util.List<Address> addresses, Address start) {
        if (addresses.size() < 2 || start == null) return;

        String existing = listing.getComment(CodeUnit.PRE_COMMENT, start);
        String note = "MATRIX TILE: " + addresses.size() + " DPAS instructions in this tile\n" +
                "  Accumulating matrix product over K dimension via XMX systolic array";

        if (existing != null) {
            listing.setComment(start, CodeUnit.PRE_COMMENT, existing + "\n" + note);
        } else {
            listing.setComment(start, CodeUnit.PRE_COMMENT, note);
        }
        bookmarkMgr.setBookmark(start, BookmarkType.NOTE,
            "Matrix Core", "Matrix tile: " + addresses.size() + " DPAS ops");
    }
}
