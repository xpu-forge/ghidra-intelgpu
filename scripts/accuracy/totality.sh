#!/bin/bash
# Sweep pseudo-random instruction words past both decoders and require them to
# agree.  Two checks over one set of words, in that order.
#
# 1. TOTALITY -- every swept word must produce an instruction.
#
# SLEIGH does not backtrack.  A constructor whose pattern matches but whose
# operand sub-table cannot resolve does not fall through to the next candidate:
# it fails at that address, and in a flow-following sweep it takes the rest of
# the section with it while UNKNOWN stays at zero.  A grammar can therefore be
# 100% right on every instruction a compiler emits and still lose whole
# sections on a word the compiler happens not to emit.  So: decode pseudo-random
# words -- opcode field swept over its whole range, compaction bit set both ways
# -- through PseudoDisassembler, and require every one to produce an
# instruction.  A word this grammar does not recognise must reach the
# "(undecoded.N)" catch-all rather than fail.
#
# This found, and the generator now avoids, two heads that were not total: the
# two-source immediate form, whose parent did not constrain the immediate's
# type to the ones its operand table renders, and the compacted immediate
# forms, whose data-type index sets included indices with no immediate
# constructor.
#
# 2. AGREEMENT -- and every swept word must decode to the *right* thing.
#
# Totality asks whether something decoded, not whether it was right, and the
# "(undecoded.N)" catch-all satisfies it by construction.  So does a word the
# grammar decodes confidently and wrongly, which is the failure this module has
# actually had: it decoded Gen9 with the Xe opcode map and produced a confident
# wrong mnemonic for every Gen9 instruction while nothing failed to decode.
# Every swept word is therefore put to iga64 as well.  Where iga64 decodes, the
# grammar must render the same text; where iga64 refuses, the grammar must
# reach the catch-all and name nothing.  See sweep_report.py.
#
# Gen9 is swept for totality and left out of the agreement figures: its opcode
# map was never derived, the module decodes only its lengths, and there is no
# Gen9 ground truth in this repository to compare against.
#
# GHIDRA_INTEL must name the Ghidra install to check, spelled out rather than
# defaulted -- see dump_ghidra.sh.  The oracle stage additionally needs the
# container from docs/ENCODING.md; without it the run is totality-only and says
# so rather than reporting a pass it did not make.
set -eu
: "${GHIDRA_INTEL:?set GHIDRA_INTEL to the Ghidra install with this module}"
N=${1:-120000}
IMG=${IGA_IMAGE:-igaoracle:full}
HERE=$(cd "$(dirname "$0")" && pwd)
LANG_DIR=$(cd "$HERE/../../data/languages" && pwd)
WORK=${SWEEP_WORK:-$(mktemp -d)}
mkdir -p "$WORK"
trap '[ -n "${KEEP_WORK:-}" ] || [ -n "${SWEEP_WORK:-}" ] || rm -rf "$WORK"' EXIT

python3 "$HERE/sweep_words.py" "$WORK/sections" "$WORK/pcs" "$WORK/chunks" "$N" "${SWEEP_TARGETED:-20000}"
GHIDRA_INTEL="$GHIDRA_INTEL" "$HERE/dump_ghidra.sh" "$WORK/sections" "$WORK/pcs" "$WORK/gout"

# ...and twice more, in a reversed and in a shuffled order.  Ghidra caches an
# InstructionPrototype per language, and two distinct constructor trees can land
# on the same cache key; the second word to arrive is then rendered with the
# first one's prototype, at the first one's length.  Both words decode correctly
# on their own, and which one is spoilt depends only on which was decoded first,
# so a word the three passes do not agree on is not a measurement of anything:
# the report drops it and says how many it dropped.  This is a property of
# Ghidra, not of the grammar, and it would otherwise be reported as a defect
# here.  Three orders rather than two because a collision whose other half sits
# earlier in the list both ways round survives a reversal -- three did, in the
# 560,000 words this sweeps.  It is a detector, not a proof: a collision between
# two constructors of the same length and mnemonic would still pass unseen.
mkdir -p "$WORK/pcs_rev" "$WORK/pcs_shuf"
for f in "$WORK"/pcs/*.txt; do
  b=$(basename "$f")
  tac "$f" > "$WORK/pcs_rev/$b"
  python3 -c "import random,sys
ls=open(sys.argv[1]).read().split()
random.Random(20260901).shuffle(ls)
open(sys.argv[2],'w').write(''.join(x+chr(10) for x in ls))" "$f" "$WORK/pcs_shuf/$b"
done
GHIDRA_INTEL="$GHIDRA_INTEL" "$HERE/dump_ghidra.sh" "$WORK/sections" "$WORK/pcs_rev" "$WORK/gout_rev"
GHIDRA_INTEL="$GHIDRA_INTEL" "$HERE/dump_ghidra.sh" "$WORK/sections" "$WORK/pcs_shuf" "$WORK/gout_shuf"

rc=0
echo
echo "== totality: every swept word must produce an instruction =="
for var in Gen9 Gen12 XeHPG XeHPC Xe2; do
  f="$WORK/gout/$var.txt"
  if [ ! -s "$f" ]; then
    echo "$var: no decode output, see $WORK/gout/_$var.log"; rc=1; continue
  fi
  tot=$(wc -l < "$f")
  exp=$((N + ${SWEEP_TARGETED:-20000}))
  bad=$(grep -c '<<UNDECODED>>' "$f" || true)
  if [ "$bad" = 0 ] && [ "$tot" = "$exp" ]; then
    echo "$var: $tot/$exp words decoded"
  else
    echo "$var: $bad of $tot words FAILED to decode (expected $exp words)"
    grep -m3 '<<UNDECODED>>' "$f" || true
    rc=1
  fi
done

echo
if [ -n "${SWEEP_NO_ORACLE:-}" ]; then
  echo "== agreement: SKIPPED, SWEEP_NO_ORACLE is set.  Totality only. =="
  exit $rc
fi
if ! docker image inspect "$IMG" >/dev/null 2>&1; then
  echo "== agreement: SKIPPED, no '$IMG' image (see docs/ENCODING.md).  Totality only. =="
  exit $rc
fi
echo "== agreement: every swept word must decode to what iga64 says it is =="
python3 "$HERE/sweep_iga.py" "$WORK/chunks" "$WORK/iga" "$IMG"
echo
RECHECK="$WORK/gout_rev,$WORK/gout_shuf"
# First pass, only to find the words whose length the two tools disagree about.
python3 "$HERE/sweep_report.py" "$WORK/sections" "$WORK/chunks" "$WORK/iga" "$WORK/gout" \
    "$WORK/pcs" "$LANG_DIR" --recheck "$RECHECK" --suspect-out "$WORK/suspect" \
    -o "$WORK/first_pass.json" > /dev/null || true
if ls "$WORK"/suspect/*.txt >/dev/null 2>&1; then
  GHIDRA_INTEL="$GHIDRA_INTEL" "$HERE/dump_ghidra.sh" "$WORK/sections" "$WORK/suspect" "$WORK/gout_solo" >/dev/null
  RECHECK="$RECHECK,$WORK/gout_solo"
fi
python3 "$HERE/sweep_report.py" "$WORK/sections" "$WORK/chunks" "$WORK/iga" "$WORK/gout" \
    "$WORK/pcs" "$LANG_DIR" --recheck "$RECHECK" \
    -o "${SWEEP_JSON:-$WORK/sweep_agreement.json}" ${SWEEP_EXAMPLES:+-x} || rc=1
exit $rc
