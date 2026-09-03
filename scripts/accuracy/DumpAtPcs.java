// Decode this program at an externally supplied list of PCs and dump what the
// SLEIGH grammar produces there.  The PC list comes from the vendor
// disassembler (iga64), so every pair compared downstream is the same bytes:
// an address-keyed or self-walked join would desynchronise the moment the
// grammar disagreed about an instruction's length, and Intel's mixed 8/16-byte
// encoding makes that likely.
//
// PseudoDisassembler is used rather than the normal disassembler so a failure
// at one PC cannot suppress decoding at the next: SLEIGH does not backtrack,
// and a halted flow-following sweep would report the rest of the section as
// "not reached" instead of as a defect.
//
// Decoding at one PC can still be perturbed by having decoded at another:
// Ghidra caches an InstructionPrototype per language and two distinct
// constructor trees can land on the same cache key, after which the second
// word is rendered with the first word's prototype -- right mnemonic for the
// other word, wrong length for this one.  Both words decode correctly on their
// own, and which one wins depends only on which was decoded first.  Nothing
// here can prevent that, so the sweep decodes the same list twice in opposite
// orders and discards any word the two passes disagree about; see totality.sh.
//
// Env: PCDIR=<dir of <name>.txt hex offset lists>  OUTDIR=<dir for results>
//@category Intel GPU
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import java.io.*;
import java.nio.file.*;

public class DumpAtPcs extends GhidraScript {
    @Override
    public void run() throws Exception {
        String pcDir = System.getenv("PCDIR");
        String outDir = System.getenv("OUTDIR");
        String name = currentProgram.getName();
        if (name.endsWith(".krn")) name = name.substring(0, name.length() - 4);
        Path pcList = Paths.get(pcDir, name + ".txt");
        if (!Files.exists(pcList)) { println("no pc list for " + name); return; }
        PseudoDisassembler pd = new PseudoDisassembler(currentProgram);
        Address base = currentProgram.getMinAddress();
        PrintWriter w = new PrintWriter(new BufferedWriter(
                new FileWriter(Paths.get(outDir, name + ".txt").toFile())));
        for (String ln : Files.readAllLines(pcList)) {
            ln = ln.trim();
            if (ln.isEmpty()) continue;
            long off = Long.parseLong(ln, 16);
            Address a = base.add(off);
            String text, bytes = "";
            int len = 0;
            try {
                PseudoInstruction ins = pd.disassemble(a);
                text = ins.toString();
                len = ins.getLength();
                byte[] b = new byte[len];
                currentProgram.getMemory().getBytes(a, b);
                StringBuilder sb = new StringBuilder();
                for (byte x : b) sb.append(String.format("%02x", x));
                bytes = sb.toString();
            } catch (Throwable t) {
                text = "<<UNDECODED>>";
            }
            w.printf("%08x\t%d\t%s\t%s%n", off, len, bytes, text);
        }
        w.close();
    }
}
