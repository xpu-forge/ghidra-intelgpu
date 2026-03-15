<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Accuracy harness

Measures how much of a disassembly this module gets *right*, by diffing its
rendered operands against Intel's own disassembler on the same bytes.

An opcode-recognition figure cannot do this.  This module once reported 100%
opcode recognition on the whole corpus while agreeing with `iga64` on 0.4% of
instructions, because the opcode table it was checked against was itself wrong:
`mov` decoded as `or`, `and` as `shl`, `nop` as `and`.  Nothing failed to
decode, so nothing looked wrong.

## Running it

`docs/ENCODING.md` has the container that provides `iga64`.  With that built as
`igaoracle:full`, and a Ghidra install carrying this module in `$GHIDRA_INTEL`:

```bash
cd scripts/accuracy
python3 extract_sections.py ../../test/kernels /tmp/acc/sections
./run_iga.sh /tmp/acc/sections /tmp/acc/iga
python3 - <<'PY'
import json, os, sys
sys.path.insert(0, '.')
from iga_parse import parse
os.makedirs('/tmp/acc/pcs', exist_ok=True)
for m in json.load(open('/tmp/acc/sections/manifest.json')):
    p = f'/tmp/acc/iga/{m["key"]}.asm'
    if not os.path.exists(p):
        continue
    with open(f'/tmp/acc/pcs/{m["key"]}.txt', 'w') as fh:
        for pc, _b, _t in parse(p):
            fh.write('%x\n' % pc)
PY
GHIDRA_INTEL=/path/to/ghidra ./dump_ghidra.sh /tmp/acc/sections /tmp/acc/pcs /tmp/acc/gout
python3 report.py /tmp/acc/sections /tmp/acc/iga /tmp/acc/gout -o /tmp/acc/agreement.json
```

## How the two decodes are paired

Ghidra is asked to decode at exactly the byte offsets `iga64` reported, so each
pair is the same bytes by construction, and each pair is then re-checked
against the raw encoding.  Neither an address-keyed join nor an independent
linear sweep would survive a disagreement about an instruction's *length*, and
Intel mixes 8-byte compacted and 16-byte full encodings throughout.  A length
disagreement is reported as its own verdict rather than being allowed to
desynchronise everything after it.

Ghidra decodes through `PseudoDisassembler`, so a failure at one offset cannot
suppress the next.  SLEIGH does not backtrack: in a flow-following sweep, one
unmatched pattern reports the rest of the section as "not reached" instead of
as a defect.

Output files are keyed by the content hash of the containing binary, not its
name.

## The other check: that no pattern head can fail

`totality.sh` is not an accuracy measure and does not look at what anything
decodes to.  It exists because agreement on a corpus cannot detect a
constructor whose pattern matches and whose operand sub-table then does not
resolve: SLEIGH does not backtrack, so such a word halts the decoder and takes
the rest of the section with it, and a compiler does not emit the words that
trigger it.

```bash
GHIDRA_INTEL=/path/to/ghidra ./totality.sh          # 120,000 words per variant
```

Every word must produce an instruction.  What it decodes to does not matter; a
word the grammar does not recognise must reach the `(undecoded.N)` catch-all
rather than fail.

## What is normalised, and what is not

Reduced to `mnemonic | option-prefix | exec size/offset | conditional modifier |
operands` on both sides.  The only conventions normalised away are:

* where the option prefix is printed -- `iga64` puts it before the mnemonic,
  Ghidra cannot;
* the operand separator -- whitespace in `iga64`, a comma in Ghidra;
* the radix of an integer literal -- Ghidra's SLEIGH runtime always prints hex
  (`ValueSymbol.print` has no decimal form) while `iga64` prints signed types in
  decimal.  Sign and width are preserved, so a wrong-width or wrong-sign
  immediate still counts as a mismatch;
* a branch target's spelling -- `iga64` names it with a label whose number is
  the target's byte offset, Ghidra prints the resolved address; the label is
  rewritten to that number, so the target is still compared;
* `iga64`'s trailing `// ...` decode-aid comment;
* `iga64`'s trailing `{...}` block, which carries the software-scoreboard
  dependency annotation and the instruction options (`Compacted`, `Atomic`,
  `AccWrEn`, ...).  This is real encoded state that the grammar does not render;
  it is excluded from the figure and reported separately rather than forgotten.

Everything else is compared as rendered: register number, sub-register, region,
type, immediate, source modifier, saturation, predicate, execution size and
offset, and conditional modifier.
