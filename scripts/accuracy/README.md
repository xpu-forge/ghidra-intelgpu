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

## The other check: the swept space

A corpus says nothing about a word a compiler does not emit, and there are two
separate ways such a word can go wrong.  `totality.sh` checks both, over the
same set of words.

```bash
GHIDRA_INTEL=/path/to/ghidra ./totality.sh          # 140,000 words per variant
```

**Totality.**  SLEIGH does not backtrack, so a constructor whose pattern
matches and whose operand sub-table then does not resolve halts the decoder and
takes the rest of the section with it.  Every swept word must therefore produce
an instruction; a word the grammar does not recognise must reach the
`(undecoded.N)` catch-all rather than fail.

**Agreement.**  Totality does not ask whether the answer was right, and the
catch-all satisfies it by construction — so does a word decoded confidently
and wrongly, which is the failure this module has actually had.  So every swept
word is put to `iga64` too, under exactly the normalisations above and no
others:

* `iga64` decoded it → the grammar must render it character for character
  the same.  Reaching the catch-all is a gap, not an agreement.
* `iga64` refused it → the grammar must reach the catch-all and name nothing.

`docs/ACCURACY.md` has the figures.  The pieces:

| | |
|---|---|
| `sweep_words.py` | generates the words and lays them out |
| `sweep_iga.py` | drives `run_iga.sh` over them and gets past `iga64` crashing |
| `sweep_report.py` | the comparison, on `canon.py` |
| `probe_modifiers.py` | enumerates a field per opcode when the comparison finds one that disagrees |

### Three things the harness has to work around

**`iga64` refuses to list a file it cannot fully decode**, and a sweep of
arbitrary words is nearly all such words.  `--output-on-fail` with `-o` lists
them anyway and names the refused offsets on stderr; `IGA_KEEP_FAILED=1` turns
it on in `run_iga.sh`.  It is off by default so the corpus measurement stays on
the invocation that produced it; the two were checked against each other and
render all 26,085 corpus instructions identically.

**`iga64` dies rendering a handful of words** — 11 in the 560,000 swept here —
by writing half a line and then emitting no more of the listing, while still
reporting errors for the rest of the file.  `sweep_iga.py` chunks the input so
one such word costs one chunk, finds the word that stopped the listing, blanks
it, and runs that chunk again.  A blanked word is reported and never scored:
the oracle did not answer for it.

**Ghidra sometimes answers with another word's prototype.**  It caches an
`InstructionPrototype` per language, and two distinct constructor trees can
land on the same cache key; the second word to arrive is then rendered with the
first one's prototype, at the first one's length.  Both words decode correctly
on their own and only the order decides which is spoilt.  The sweep therefore
decodes the same list three times — forward, reversed, shuffled — plus a
fourth pass over any word whose length the two tools disagreed about, decoded
on its own, and drops any word the passes do not agree on.  It is a detector,
not a proof: a collision between two constructors of the same length and
mnemonic would still pass unseen.

### Deliberately not done

No normalisation was added to make the number better.  The figure counts
against the grammar two kinds of refusal it cannot possibly avoid — `iga64`
rejecting a branch whose target leaves the blob, which is a property of the
surrounding bytes, and `iga64` rejecting a value in the software-scoreboard
field, which this grammar does not render at all.  Both are broken out in the
report next to the figure; neither is subtracted from it.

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
