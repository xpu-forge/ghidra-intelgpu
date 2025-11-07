package intelgpu;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.data.*;
import ghidra.util.task.TaskMonitor;
import ghidra.util.Msg;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Ghidra analyzer for Intel GPU kernel analysis.
 *
 * Runs automatically after disassembly to provide:
 * 1. Force-disassembly of undecoded regions (GPU divergent control flow)
 * 2. Kernel metadata parsing from .ze_info sections (YAML-like format)
 * 3. Send message descriptor decoding and annotation
 * 4. Barrier / synchronization annotation
 * 5. Predication and control flow annotation
 * 6. Memory access pattern classification (UGM, SLM, URB)
 * 7. DPAS (dot product accumulate systolic) annotation for XMX ops
 */
public class IntelGpuAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "Intel GPU Analysis";
    private static final String DESCRIPTION =
        "Comprehensive Intel GPU kernel analysis: kernel metadata, " +
        "send message decoding, barrier/sync annotation, predication, " +
        "memory patterns, and XMX (matrix) operation annotations.";

    public IntelGpuAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
        setDefaultEnablement(true);
        setPriority(ghidra.app.services.AnalysisPriority.DISASSEMBLY.after());
        setSupportsOneTimeAnalysis();
    }

    @Override
    public boolean canAnalyze(Program program) {
        String processorName = program.getLanguage().getProcessor().toString();
        return processorName.contains("IntelGPU") || processorName.contains("Intel");
    }

    @Override
    public boolean added(Program program, AddressSetView set,
                        TaskMonitor monitor, MessageLog log) {

        forceDisassembleText(program, monitor, log);
        trimFunctionsAtPadding(program, monitor, log);
        parseZeInfo(program, monitor, log);
        annotateInstructions(program, monitor, log);
        return true;
    }

    /**
     * Force-disassemble all undecoded bytes in executable memory blocks.
     * Intel GPU divergent control flow (flag predication) prevents the linear
     * disassembler from reaching all code paths. We iterate at instruction
     * boundaries (16 bytes for uncompacted, 8 bytes for compacted) and
     * disassemble anything that wasn't already decoded.
     */
    private void forceDisassembleText(Program program, TaskMonitor monitor, MessageLog log) {
        Memory memory = program.getMemory();
        int count = 0;

        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isExecute() || !block.isInitialized()) continue;

            Address addr = block.getStart();
            Address end = block.getEnd();

            while (addr.compareTo(end) < 0 && !monitor.isCancelled()) {
                if (program.getListing().getInstructionAt(addr) == null &&
                    program.getListing().getDataAt(addr) == null) {
                    try {
                        ghidra.app.cmd.disassemble.DisassembleCommand cmd =
                            new ghidra.app.cmd.disassemble.DisassembleCommand(
                                addr, null, true);
                        cmd.applyTo(program, monitor);
                        count++;
                    } catch (Exception e) { /* skip undecidable bytes */ }
                }
                // Intel GPU instructions are either 8 or 16 bytes
                // Try 8-byte steps to catch compacted instructions
                try { addr = addr.add(8); } catch (Exception e) { break; }
            }
        }

        String msg = "Force-disassemble: decoded " + count + " additional code regions";
        log.appendMsg(msg);
        Msg.info(this, msg);
    }

    /**
     * Fix function boundaries and mark kernel termination points.
     *
     * GPU kernels end with an EOT (end-of-thread) SEND followed by NOP/ILLEGAL
     * padding. Without intervention, the decompiler follows the last instruction's
     * fallthrough past the memory boundary, producing halt_baddata().
     *
     * This method:
     * 1. Finds the last real instruction (non-NOP/ILLEGAL) in each .text block
     * 2. Sets a CALL_RETURN flow override on it so the decompiler treats it
     *    as a function terminator (no fallthrough)
     * 3. Trims the function body to exclude padding
     */
    private void trimFunctionsAtPadding(Program program, TaskMonitor monitor, MessageLog log) {
        Memory memory = program.getMemory();
        Listing listing = program.getListing();

        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isExecute() || !block.isInitialized()) continue;

            // Walk all instructions, tracking the last "real" one
            Instruction lastRealInstr = null;
            Address addr = block.getStart();
            Address end = block.getEnd();

            while (addr.compareTo(end) <= 0) {
                Instruction instr = listing.getInstructionAt(addr);
                if (instr != null) {
                    String mnemonic = instr.getMnemonicString();
                    if (mnemonic != null && !isKernelPadding(mnemonic, memory, addr)) {
                        lastRealInstr = instr;
                    }
                    try { addr = addr.add(instr.getLength()); } catch (Exception e) { break; }
                } else {
                    try { addr = addr.add(8); } catch (Exception e) { break; }
                }
            }

            if (lastRealInstr != null) {
                // Set flow override on last real instruction so decompiler
                // does not follow fallthrough into padding / past memory end.
                // This MUST happen during analysis so the decompiler sees it.
                try {
                    lastRealInstr.setFlowOverride(ghidra.program.model.listing.FlowOverride.RETURN);
                    String msg = "Set RETURN flow at " + lastRealInstr.getAddress() +
                        " (" + lastRealInstr.getMnemonicString() + ") — kernel termination";
                    log.appendMsg(msg);
                    Msg.info(this, msg);
                } catch (Exception e) {
                    log.appendMsg("Could not set flow override: " + e.getMessage());
                }

                // Also clear any disassembly in the NOP padding region
                // so the decompiler doesn't try to include it
                Address padStart = lastRealInstr.getAddress();
                try { padStart = padStart.add(lastRealInstr.getLength()); }
                catch (Exception e) { /* at end of space */ }

                Instruction padInstr = listing.getInstructionAfter(lastRealInstr.getAddress());
                while (padInstr != null && padInstr.getAddress().compareTo(end) <= 0) {
                    Address nextAddr = null;
                    try { nextAddr = padInstr.getAddress().add(padInstr.getLength()); }
                    catch (Exception e) { /* end */ }
                    listing.clearCodeUnits(padInstr.getAddress(),
                        padInstr.getAddress().add(padInstr.getLength() - 1), false);
                    if (nextAddr == null) break;
                    padInstr = listing.getInstructionAt(nextAddr);
                }
            }
        }
    }

    /** Check if an instruction is NOP/ILLEGAL padding at end of kernel. */
    private boolean isKernelPadding(String mnemonic, Memory memory, Address addr) {
        if (mnemonic.equals("NOP") || mnemonic.equals("ILLEGAL") ||
            mnemonic.equals("UNKNOWN") || mnemonic.equals("UNKNOWN_COMPACT")) {
            return true;
        }
        // AND r0, r0, r0 (all-zero dword0 = 0x60000000) is NOP-like padding
        if (mnemonic.equals("AND")) {
            try {
                byte[] bytes = new byte[4];
                memory.getBytes(addr, bytes);
                int dw0 = (bytes[0] & 0xFF) | ((bytes[1] & 0xFF) << 8) |
                           ((bytes[2] & 0xFF) << 16) | ((bytes[3] & 0xFF) << 24);
                return dw0 == 0x60000000;
            } catch (Exception e) { /* not padding */ }
        }
        return false;
    }

    // -----------------------------------------------------------------------
    // .ze_info metadata parsing
    // -----------------------------------------------------------------------

    /**
     * Parse .ze_info sections for kernel metadata.
     *
     * ZE Binary .ze_info sections contain YAML-like text with kernel metadata:
     *   kernels:
     *     - name: kernel_name
     *       execution_env:
     *         grf_count: 128
     *         simd_size: 16
     *         slm_size: 0
     *       payload_arguments:
     *         - arg_type: arg_bypointer
     *           offset: 0
     *           size: 8
     *           arg_index: 0
     *           addrmode: stateless
     */
    private void parseZeInfo(Program program, TaskMonitor monitor, MessageLog log) {
        Memory memory = program.getMemory();
        Listing listing = program.getListing();
        BookmarkManager bookmarkMgr = program.getBookmarkManager();
        int totalKernels = 0;

        for (MemoryBlock block : memory.getBlocks()) {
            String blockName = block.getName();
            if (!blockName.equals(".ze_info") && !blockName.startsWith(".ze_info.")) {
                continue;
            }

            try {
                byte[] data = new byte[(int) block.getSize()];
                block.getBytes(block.getStart(), data);
                String zeInfoText = new String(data, StandardCharsets.UTF_8);

                // Parse kernel names and metadata
                List<KernelInfo> kernels = parseZeInfoText(zeInfoText, log);
                totalKernels += kernels.size();

                // Apply kernel signatures
                for (KernelInfo kernel : kernels) {
                    applyKernelInfo(program, kernel, log);
                }

                // Add bookmark at ze_info section
                bookmarkMgr.setBookmark(block.getStart(), BookmarkType.NOTE,
                    "GPU", "ZE Binary kernel metadata (" + kernels.size() + " kernels)");

            } catch (Exception e) {
                log.appendMsg("Error reading .ze_info: " + e.getMessage());
            }
        }

        if (totalKernels > 0) {
            String msg = "GPU Metadata: parsed " + totalKernels + " kernel(s) from .ze_info";
            log.appendMsg(msg);
            Msg.info(this, msg);
        }
    }

    /**
     * Parse ze_info YAML-like text to extract kernel metadata.
     * This is a simplified parser for the subset of YAML used by ZE Binary.
     */
    private List<KernelInfo> parseZeInfoText(String text, MessageLog log) {
        List<KernelInfo> kernels = new ArrayList<>();
        KernelInfo current = null;
        boolean inPayloadArgs = false;
        KernelArgInfo currentArg = null;

        for (String rawLine : text.split("\n")) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;

            // Kernel name
            if (line.startsWith("- name:")) {
                current = new KernelInfo();
                current.name = line.substring(7).trim();
                current.args = new ArrayList<>();
                kernels.add(current);
                inPayloadArgs = false;
            }
            if (current == null) continue;

            // Execution environment
            if (line.startsWith("grf_count:")) {
                try { current.grfCount = Integer.parseInt(line.substring(10).trim()); }
                catch (NumberFormatException e) { /* ignore */ }
            }
            if (line.startsWith("simd_size:")) {
                try { current.simdSize = Integer.parseInt(line.substring(10).trim()); }
                catch (NumberFormatException e) { /* ignore */ }
            }
            if (line.startsWith("slm_size:")) {
                try { current.slmSize = Integer.parseInt(line.substring(9).trim()); }
                catch (NumberFormatException e) { /* ignore */ }
            }
            if (line.startsWith("barrier_count:")) {
                try { current.barrierCount = Integer.parseInt(line.substring(14).trim()); }
                catch (NumberFormatException e) { /* ignore */ }
            }

            // Payload arguments section
            if (line.equals("payload_arguments:")) {
                inPayloadArgs = true;
                continue;
            }
            if (line.equals("per_thread_payload_arguments:") ||
                line.equals("binding_table_indices:") ||
                line.equals("per_thread_memory_buffers:")) {
                inPayloadArgs = false;
                continue;
            }

            // Parse individual arguments
            if (inPayloadArgs) {
                if (line.startsWith("- arg_type:")) {
                    currentArg = new KernelArgInfo();
                    currentArg.argType = line.substring(11).trim();
                    current.args.add(currentArg);
                }
                if (currentArg != null) {
                    if (line.startsWith("offset:")) {
                        try { currentArg.offset = Integer.parseInt(line.substring(7).trim()); }
                        catch (NumberFormatException e) { /* ignore */ }
                    }
                    if (line.startsWith("size:")) {
                        try { currentArg.size = Integer.parseInt(line.substring(5).trim()); }
                        catch (NumberFormatException e) { /* ignore */ }
                    }
                    if (line.startsWith("arg_index:")) {
                        try { currentArg.argIndex = Integer.parseInt(line.substring(10).trim()); }
                        catch (NumberFormatException e) { /* ignore */ }
                    }
                    if (line.startsWith("addrmode:")) {
                        currentArg.addrMode = line.substring(9).trim();
                    }
                }
            }
        }

        return kernels;
    }

    /**
     * Apply parsed kernel metadata to functions in the program.
     */
    private void applyKernelInfo(Program program, KernelInfo kernel, MessageLog log) {
        FunctionIterator funcs = program.getListing().getFunctions(true);
        while (funcs.hasNext()) {
            Function func = funcs.next();
            try {
                String currentName = func.getName();
                // Match by kernel name or generic function names
                if (kernel.name != null && !kernel.name.isEmpty() &&
                    (currentName.contains(kernel.name) ||
                     currentName.startsWith("FUN_") ||
                     currentName.startsWith("_kernel"))) {

                    if (currentName.startsWith("FUN_") || currentName.startsWith("_kernel")) {
                        func.setName(kernel.name, SourceType.ANALYSIS);
                    }
                    func.setReturnType(VoidDataType.dataType, SourceType.ANALYSIS);

                    // Add plate comment with kernel info
                    StringBuilder comment = new StringBuilder();
                    comment.append("Intel GPU Kernel: ").append(kernel.name).append("\n");
                    comment.append("  SIMD size: ").append(kernel.simdSize).append("\n");
                    comment.append("  GRF count: ").append(kernel.grfCount).append("\n");
                    comment.append("  SLM size: ").append(kernel.slmSize).append(" bytes\n");
                    if (kernel.barrierCount > 0) {
                        comment.append("  Barriers: ").append(kernel.barrierCount).append("\n");
                    }

                    if (!kernel.args.isEmpty()) {
                        comment.append("\nPayload arguments (loaded from cross-thread data):\n");
                        comment.append("  r0 = thread payload header (URB handle, thread group IDs)\n");
                        for (KernelArgInfo arg : kernel.args) {
                            comment.append("  offset ").append(arg.offset);
                            comment.append(" (").append(arg.size).append(" bytes)");
                            comment.append(" = ").append(arg.argType);
                            if (arg.argIndex >= 0) {
                                comment.append(" [arg_index=").append(arg.argIndex).append("]");
                            }
                            if (arg.addrMode != null) {
                                comment.append(" (").append(arg.addrMode).append(")");
                            }
                            comment.append("\n");
                        }
                    }

                    program.getListing().setComment(func.getEntryPoint(),
                        CodeUnit.PLATE_COMMENT, comment.toString().trim());

                    // Create a kernarg structure from the kernel arguments
                    if (!kernel.args.isEmpty()) {
                        DataTypeManager dtm = program.getDataTypeManager();
                        int txId = dtm.startTransaction("Create kernel arg struct");
                        try {
                            StructureDataType argStruct = new StructureDataType("KernelArgs_" + kernel.name, 0);
                            for (KernelArgInfo arg : kernel.args) {
                                DataType dt;
                                if (arg.argType != null && arg.argType.contains("pointer")) {
                                    dt = new PointerDataType(dtm);
                                } else if (arg.size == 8) {
                                    dt = new LongDataType();
                                } else if (arg.size == 4) {
                                    dt = new IntegerDataType();
                                } else if (arg.size == 2) {
                                    dt = new ShortDataType();
                                } else {
                                    dt = new IntegerDataType();
                                }
                                String fieldName = "arg" + arg.argIndex;
                                if (arg.argType != null) {
                                    fieldName = arg.argType.replaceAll("[^a-zA-Z0-9_]", "_");
                                    if (arg.argIndex >= 0) fieldName += "_" + arg.argIndex;
                                }
                                argStruct.add(dt, arg.size, fieldName, arg.argType);
                            }
                            dtm.addDataType(argStruct, DataTypeConflictHandler.REPLACE_HANDLER);
                        } finally {
                            dtm.endTransaction(txId, true);
                        }
                    }

                    String kmsg = "Kernel: " + kernel.name +
                        " (SIMD" + kernel.simdSize +
                        ", " + kernel.grfCount + " GRFs" +
                        ", " + kernel.args.size() + " args)";
                    log.appendMsg(kmsg);
                    Msg.info(this, kmsg);
                    break; // Found the matching function
                }
            } catch (Exception e) {
                log.appendMsg("Error applying kernel info: " + e.getMessage());
            }
        }
    }

    // -----------------------------------------------------------------------
    // Instruction annotation
    // -----------------------------------------------------------------------

    private void annotateInstructions(Program program, TaskMonitor monitor, MessageLog log) {
        Listing listing = program.getListing();
        BookmarkManager bookmarkMgr = program.getBookmarkManager();
        InstructionIterator iter = listing.getInstructions(true);

        int sendOps = 0, barriers = 0;
        int controlFlow = 0;
        int mathOps = 0;
        int dpasOps = 0;
        int syncOps = 0;

        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) continue;

            Address addr = instr.getAddress();

            // --- Send messages ---
            if (mnemonic.startsWith("SEND")) {
                sendOps++;
                String sendType = decodeSendType(instr);
                setComment(listing, addr, sendType);
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Send message");
            }

            // --- Barriers ---
            if (mnemonic.equals("SYNC.BAR")) {
                barriers++;
                setComment(listing, addr, "__syncthreads() - workgroup barrier\n" +
                    "All threads in the workgroup must reach this point before any can proceed.");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Barrier");
            }

            // --- Sync operations ---
            if (mnemonic.startsWith("SYNC.")) {
                syncOps++;
                if (mnemonic.equals("SYNC.ALLRD")) {
                    setComment(listing, addr, "SYNC: wait for all pending reads to complete");
                } else if (mnemonic.equals("SYNC.ALLWR")) {
                    setComment(listing, addr, "SYNC: wait for all pending writes to complete");
                } else if (mnemonic.equals("SYNC.ALLRDWR")) {
                    setComment(listing, addr, "SYNC: wait for all pending reads and writes to complete");
                } else if (mnemonic.equals("SYNC.HOST")) {
                    setComment(listing, addr, "SYNC: synchronize with host processor");
                } else if (mnemonic.equals("SYNC.NOP")) {
                    // Scheduling fence — no annotation needed
                }
            }

            // --- Control flow ---
            if (mnemonic.equals("IF")) {
                controlFlow++;
                setComment(listing, addr, "STRUCTURED IF: push execution mask, branch if predicate false");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Structured if");
            } else if (mnemonic.equals("ELSE")) {
                setComment(listing, addr, "STRUCTURED ELSE: flip execution mask");
            } else if (mnemonic.equals("ENDIF")) {
                setComment(listing, addr, "STRUCTURED ENDIF: pop execution mask");
            } else if (mnemonic.equals("WHILE")) {
                controlFlow++;
                setComment(listing, addr, "STRUCTURED WHILE: loop back-edge, jump if active lanes remain");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "While loop");
            } else if (mnemonic.equals("BREAK")) {
                setComment(listing, addr, "BREAK: deactivate lanes, exit while loop");
            } else if (mnemonic.equals("CONT")) {
                setComment(listing, addr, "CONTINUE: deactivate lanes until next while iteration");
            } else if (mnemonic.equals("HALT")) {
                setComment(listing, addr, "HALT: permanently deactivate all lanes, terminate thread");
            } else if (mnemonic.equals("GOTO")) {
                controlFlow++;
                setComment(listing, addr, "UNSTRUCTURED GOTO: jump with lane mask update");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Unstructured goto");
            } else if (mnemonic.equals("JOIN")) {
                setComment(listing, addr, "JOIN: convergence point for unstructured goto");
            }

            // --- Math operations ---
            if (mnemonic.startsWith("MATH.")) {
                mathOps++;
                String mathType = mnemonic.substring(5);
                switch (mathType) {
                    case "INV":  setComment(listing, addr, "MATH: reciprocal (1/x)"); break;
                    case "LOG":  setComment(listing, addr, "MATH: log2(x)"); break;
                    case "EXP":  setComment(listing, addr, "MATH: 2^x"); break;
                    case "SQRT": setComment(listing, addr, "MATH: square root"); break;
                    case "RSQ":  setComment(listing, addr, "MATH: reciprocal square root (1/sqrt(x))"); break;
                    case "SIN":  setComment(listing, addr, "MATH: sine"); break;
                    case "COS":  setComment(listing, addr, "MATH: cosine"); break;
                    case "POW":  setComment(listing, addr, "MATH: power (x^y)"); break;
                    case "IDIV": setComment(listing, addr, "MATH: integer divide"); break;
                    case "IREM": setComment(listing, addr, "MATH: integer remainder"); break;
                }
            }

            // --- DPAS (XMX / Matrix Extension) ---
            if (mnemonic.startsWith("DPAS")) {
                dpasOps++;
                setComment(listing, addr,
                    "DPAS: Dot Product Accumulate Systolic (XMX)\n" +
                    "  Matrix multiply on Xe Matrix eXtension hardware\n" +
                    "  dst += src0 * src1 (systolic depth x ops_per_channel)");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Matrix op (DPAS)");
            }

            // --- Thread termination ---
            if (mnemonic.equals("SENDC")) {
                setComment(listing, addr, "SEND with EOT: end of thread\n" +
                    "Thread terminates after final message response.");
            }
        }

        String summary = "GPU Analysis: " + sendOps + " send messages, " +
            barriers + " barriers, " + controlFlow + " control flow, " +
            mathOps + " math ops, " + dpasOps + " DPAS (matrix) ops, " +
            syncOps + " sync ops";
        log.appendMsg(summary);
        Msg.info(this, summary);
    }

    /**
     * Decode a SEND instruction's message descriptor to produce a human-readable
     * description of the memory operation.
     *
     * Xe-HPG send message descriptor format (bits of the 32-bit descriptor):
     *   [3:0]   = SFID (shared function ID)
     *   [5:4]   = address type (0=stateless/A64, 1=BTI, 2=A32, 3=SLM)
     *   [16:12] = message type
     *   [24:20] = data elements / block size
     *   [28:25] = response length (in GRFs)
     *   [31:29] = message length (in GRFs)
     */
    private String decodeSendType(Instruction instr) {
        // Try to extract the message descriptor from the instruction operands
        // The descriptor is typically the last operand (immediate value)
        StringBuilder sb = new StringBuilder("SEND MESSAGE: ");

        int numOps = instr.getNumOperands();
        if (numOps >= 3) {
            try {
                // Best-effort: read the scalar value if it's an immediate
                Object[] opObjects = instr.getOpObjects(numOps - 1);
                if (opObjects != null && opObjects.length > 0) {
                    if (opObjects[0] instanceof ghidra.program.model.scalar.Scalar) {
                        long desc = ((ghidra.program.model.scalar.Scalar) opObjects[0]).getUnsignedValue();
                        return decodeMsgDescriptor((int) desc);
                    }
                }
            } catch (Exception e) {
                // Fall through to generic annotation
            }
        }

        sb.append("(decode message descriptor for details)");
        return sb.toString();
    }

    /**
     * Decode a 32-bit message descriptor into human-readable text.
     */
    private String decodeMsgDescriptor(int desc) {
        int sfid = desc & 0xF;
        int addrType = (desc >> 4) & 0x3;
        int msgType = (desc >> 12) & 0x1F;
        int respLen = (desc >> 25) & 0xF;
        int msgLen = (desc >> 29) & 0x7;

        StringBuilder sb = new StringBuilder("SEND: ");

        // SFID decode
        switch (sfid) {
            case 0x0: sb.append("UGM (Untyped Global Memory)"); break;
            case 0x1: sb.append("UGML (Untyped Global Memory Long)"); break;
            case 0x2: sb.append("TGM (Typed Global Memory)"); break;
            case 0x3: sb.append("SLM (Shared Local Memory)"); break;
            case 0x4: sb.append("URB (Unified Return Buffer)"); break;
            case 0x7: sb.append("Sampler"); break;
            case 0xC: sb.append("Render Target"); break;
            default:  sb.append("SFID=0x").append(Integer.toHexString(sfid)); break;
        }

        // Address type
        switch (addrType) {
            case 0: sb.append(", Stateless A64"); break;
            case 1: sb.append(", BTI"); break;
            case 2: sb.append(", A32"); break;
            case 3: sb.append(", SLM"); break;
        }

        // Message type (SFID-dependent, simplified)
        if (sfid == 0x0 || sfid == 0x1) {
            // UGM message types
            switch (msgType) {
                case 0: sb.append(", Load"); break;
                case 1: sb.append(", Load Block"); break;
                case 2: sb.append(", Store"); break;
                case 3: sb.append(", Store Block"); break;
                case 4: sb.append(", Atomic"); break;
                case 5: sb.append(", Atomic Float"); break;
                case 6: sb.append(", Fence"); break;
                default: sb.append(", type=").append(msgType); break;
            }
        } else if (sfid == 0x3) {
            // SLM message types
            switch (msgType) {
                case 0: sb.append(", Load"); break;
                case 1: sb.append(", Load Block"); break;
                case 2: sb.append(", Store"); break;
                case 3: sb.append(", Store Block"); break;
                case 4: sb.append(", Atomic"); break;
                case 6: sb.append(", Fence"); break;
                default: sb.append(", type=").append(msgType); break;
            }
        }

        sb.append("\n  msg_len=").append(msgLen).append(" GRFs");
        sb.append(", resp_len=").append(respLen).append(" GRFs");

        return sb.toString();
    }

    @SuppressWarnings("deprecation")
    private void setComment(Listing listing, Address addr, String comment) {
        listing.setComment(addr, CodeUnit.PRE_COMMENT, comment);
    }

    // -----------------------------------------------------------------------
    // Internal data structures
    // -----------------------------------------------------------------------

    private static class KernelInfo {
        String name;
        int simdSize = 16;
        int grfCount = 128;
        int slmSize = 0;
        int barrierCount = 0;
        List<KernelArgInfo> args;
    }

    private static class KernelArgInfo {
        String argType;
        int offset = -1;
        int size = -1;
        int argIndex = -1;
        String addrMode;
    }
}
