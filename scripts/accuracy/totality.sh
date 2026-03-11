#!/bin/bash
# Check that no pattern head in the grammar can match and then fail.
#
# SLEIGH does not backtrack.  A constructor whose pattern matches but whose
# operand sub-table cannot resolve does not fall through to the next candidate:
# it fails at that address, and in a flow-following sweep it takes the rest of
# the section with it while UNKNOWN stays at zero.  A grammar can therefore be
# 100% right on every instruction a compiler emits and still lose whole
# sections on a word the compiler happens not to emit.
#
# So: decode pseudo-random words -- with the opcode field swept over its whole
# range and the compaction bit set both ways -- at every offset, through
# PseudoDisassembler, and require that every one of them produces an
# instruction.  It does not matter what they decode to; a word this grammar
# does not recognise must reach the "(undecoded.N)" catch-all rather than fail.
#
# This found, and the generator now avoids, two heads that were not total: the
# two-source immediate form, whose parent did not constrain the immediate's
# type to the ones its operand table renders, and the compacted immediate
# forms, whose data-type index sets included indices with no immediate
# constructor.
#
# GHIDRA_INTEL must name the Ghidra install to check, spelled out rather than
# defaulted -- see dump_ghidra.sh.
set -eu
: "${GHIDRA_INTEL:?set GHIDRA_INTEL to the Ghidra install with this module}"
N=${1:-120000}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap '[ -n "${KEEP_WORK:-}" ] || rm -rf "$WORK"' EXIT
mkdir -p "$WORK/in" "$WORK/pcs" "$WORK/out"
python3 - "$WORK" "$N" <<'PY'
import os, random, sys
work, n = sys.argv[1], int(sys.argv[2])
random.seed(20260901)
for var in ('Gen9', 'Gen12', 'XeHPG', 'XeHPC', 'Xe2'):
    os.makedirs(os.path.join(work, 'in', var), exist_ok=True)
    blob, pcs, off = bytearray(), [], 0
    for i in range(n):
        w = bytearray(random.getrandbits(8) for _ in range(16))
        w[0] = (w[0] & 0x80) | (i % 128)      # sweep the opcode field
        if i % 3 == 0:
            w[3] &= ~0x20                     # 128-bit form
        else:
            w[3] |= 0x20                      # compacted form
        blob += w; pcs.append(off); off += 16
    open(os.path.join(work, 'in', var, var + '.krn'), 'wb').write(bytes(blob))
    with open(os.path.join(work, 'pcs', var + '.txt'), 'w') as f:
        for p in pcs:
            f.write('%x\n' % p)
PY
rc=0
for var in Gen9 Gen12 XeHPG XeHPC Xe2; do
  mkdir -p "$WORK/proj.$var"
  PCDIR="$WORK/pcs" OUTDIR="$WORK/out" "$GHIDRA_INTEL/support/analyzeHeadless" \
      "$WORK/proj.$var" p -import "$WORK/in/$var/$var.krn" \
      -processor "IntelGPU:LE:64:$var" -cspec zebin -loader BinaryLoader \
      -loader-baseAddr 0 -noanalysis -scriptPath "$HERE" \
      -postScript DumpAtPcs.java -deleteProject > "$WORK/$var.log" 2>&1 \
      || { echo "$var: headless failed, see $WORK/$var.log"; rc=1; continue; }
  bad=$(grep -c '<<UNDECODED>>' "$WORK/out/$var.txt" || true)
  tot=$(wc -l < "$WORK/out/$var.txt")
  if [ "$bad" = 0 ]; then
    echo "$var: $tot/$tot words decoded"
  else
    echo "$var: $bad of $tot words FAILED to decode"
    grep -m3 '<<UNDECODED>>' "$WORK/out/$var.txt"
    rc=1
  fi
done
exit $rc
