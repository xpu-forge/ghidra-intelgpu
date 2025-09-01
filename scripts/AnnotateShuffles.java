// Annotate cross-lane data exchange operations in Intel GPU disassembly.
// Intel GPU uses region-based addressing (vstride/width/hstride) on MOV
// instructions for cross-lane data movement, and SEND messages to SLM (SFID=3)
// can serve as broadcast patterns.
//
// @category IntelGPU
// @keybinding
// @menupath Analysis.Intel GPU.Annotate Shuffles

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;

public class AnnotateShuffles extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();
        BookmarkManager bookmarkMgr = currentProgram.getBookmarkManager();

        int regionMovCount = 0;
        int slmBroadcastCount = 0;

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) continue;

            Address addr = instr.getAddress();
            String rep = instr.toString();

            // Detect MOV instructions with non-standard region descriptors
            // indicating cross-lane data movement. Region notation: <vstride;width,hstride>
            // Standard (identity) region is <N;N,1> for SIMD-N. Non-standard regions
            // like <0;1,0> (broadcast), <4;4,1> (quarter-SIMD), <2;1,0> (stride-2 broadcast),
            // etc. indicate cross-lane data movement.
            if (mnemonic.equals("MOV") || mnemonic.equals("mov")) {
                if (isNonStandardRegion(rep)) {
                    regionMovCount++;
                    String regionDesc = describeRegion(rep);
                    listing.setComment(addr, CodeUnit.PRE_COMMENT,
                        "CROSS-LANE: Region-based data movement\n" +
                        "  " + regionDesc + "\n" +
                        "  Non-standard region descriptor indicates inter-channel data exchange");
                    bookmarkMgr.setBookmark(addr, BookmarkType.NOTE,
                        "Cross-Lane", "Region-based MOV");
                }
            }

            // Detect SEND/SENDS to SLM (SFID=3) that look like broadcast patterns.
            // SLM broadcasts: a single lane writes a value to SLM, then all lanes
            // read from the same address -- used for subgroup broadcast emulation.
            if (mnemonic.startsWith("SEND") && !mnemonic.startsWith("SENDC")) {
                if (isSLMMessage(rep)) {
                    // Check for broadcast-like patterns: SLM read with uniform address
                    // (same address across all lanes, indicated by scalar source or <0;1,0> region)
                    if (rep.contains("<0;1,0>") || rep.contains("broadcast") ||
                        isBroadcastSLMPattern(rep)) {
                        slmBroadcastCount++;
                        listing.setComment(addr, CodeUnit.PRE_COMMENT,
                            "CROSS-LANE: SLM broadcast pattern\n" +
                            "  SEND to SLM (SFID=3) with uniform address\n" +
                            "  Emulates subgroup broadcast via shared local memory");
                        bookmarkMgr.setBookmark(addr, BookmarkType.NOTE,
                            "Cross-Lane", "SLM broadcast");
                    }
                }
            }

            // SENDC to SLM can also be a broadcast
            if (mnemonic.equals("SENDC")) {
                if (isSLMMessage(rep)) {
                    if (rep.contains("<0;1,0>") || isBroadcastSLMPattern(rep)) {
                        slmBroadcastCount++;
                        listing.setComment(addr, CodeUnit.PRE_COMMENT,
                            "CROSS-LANE: SLM broadcast pattern (with EOT)\n" +
                            "  SENDC to SLM (SFID=3) with uniform address");
                        bookmarkMgr.setBookmark(addr, BookmarkType.NOTE,
                            "Cross-Lane", "SLM broadcast (EOT)");
                    }
                }
            }
        }

        int total = regionMovCount + slmBroadcastCount;
        println("Found " + total + " cross-lane operations (" +
                regionMovCount + " region-based MOV, " +
                slmBroadcastCount + " SLM broadcast)");
    }

    /**
     * Check if the instruction representation contains a non-standard region
     * descriptor. Standard regions are <N;N,1> or no region at all.
     * Non-standard examples: <0;1,0>, <4;4,1> on a SIMD16 op, <2;1,0>, <8;8,1>
     * on a SIMD16 op, etc.
     */
    private boolean isNonStandardRegion(String rep) {
        // Look for region descriptors like <V;W,H>
        int idx = 0;
        while (true) {
            int start = rep.indexOf('<', idx);
            if (start < 0) break;
            int end = rep.indexOf('>', start);
            if (end < 0) break;
            String region = rep.substring(start + 1, end);
            idx = end + 1;

            // Parse V;W,H
            String[] parts = region.split("[;,]");
            if (parts.length == 3) {
                try {
                    int vstride = Integer.parseInt(parts[0].trim());
                    int width = Integer.parseInt(parts[1].trim());
                    int hstride = Integer.parseInt(parts[2].trim());

                    // <0;1,0> is broadcast from single lane
                    if (vstride == 0 && width == 1 && hstride == 0) return true;
                    // <0;N,0> broadcast a row
                    if (vstride == 0 && hstride == 0 && width > 1) return true;
                    // <2;1,0> stride-2 broadcast
                    if (vstride > 0 && width == 1 && hstride == 0) return true;
                    // Non-identity: vstride != width or hstride != 1
                    // (identity for SIMD-N is <N;N,1>)
                    if (hstride != 1 || vstride != width) return true;
                } catch (NumberFormatException e) {
                    // Not a numeric region, skip
                }
            }
        }
        return false;
    }

    /**
     * Produce a human-readable description of the region pattern.
     */
    private String describeRegion(String rep) {
        int start = rep.indexOf('<');
        int end = rep.indexOf('>');
        if (start >= 0 && end > start) {
            String region = rep.substring(start, end + 1);
            String inner = rep.substring(start + 1, end);
            String[] parts = inner.split("[;,]");
            if (parts.length == 3) {
                try {
                    int vstride = Integer.parseInt(parts[0].trim());
                    int width = Integer.parseInt(parts[1].trim());
                    int hstride = Integer.parseInt(parts[2].trim());

                    if (vstride == 0 && width == 1 && hstride == 0) {
                        return "Region " + region + ": scalar broadcast (single value to all lanes)";
                    }
                    if (vstride == 0 && hstride == 0) {
                        return "Region " + region + ": row broadcast (" + width + " elements replicated)";
                    }
                    if (width == 1 && hstride == 0) {
                        return "Region " + region + ": strided broadcast (stride=" + vstride + ")";
                    }
                    return "Region " + region + ": non-standard (vstride=" + vstride +
                           ", width=" + width + ", hstride=" + hstride + ")";
                } catch (NumberFormatException e) {
                    // fall through
                }
            }
            return "Region " + region;
        }
        return "Non-standard region";
    }

    /**
     * Check if this SEND instruction targets SLM (SFID=3).
     * In the instruction encoding, the SFID is part of the message descriptor.
     */
    private boolean isSLMMessage(String rep) {
        // Heuristic: look for SLM or SFID=3 in disassembly output
        String lower = rep.toLowerCase();
        return lower.contains("slm") || lower.contains("sfid=3") ||
               lower.contains("sfid:3") || lower.contains("sfid 3");
    }

    /**
     * Check for broadcast-like SLM pattern: uniform address (scalar source register
     * or replicated address) suggests all lanes read the same SLM location.
     */
    private boolean isBroadcastSLMPattern(String rep) {
        // If the address source uses a scalar broadcast region, it's a broadcast
        // Also check for r0-style header registers that may indicate uniform access
        return rep.contains("<0;1,0>") || rep.contains("<0;4,0>") ||
               rep.contains("<0;8,0>") || rep.contains("<0;16,0>");
    }
}
