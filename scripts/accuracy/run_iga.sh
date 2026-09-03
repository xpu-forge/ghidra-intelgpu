#!/bin/bash
# Disassemble every extracted .text section with iga64, Intel's own
# disassembler, at that section's platform.
#
#   -Xprint-pc         byte offset, which the comparison keys on
#   -Xprint-bits       raw encoding, which confirms the pairing
#   -Xprint-hex-floats float immediates as their bit pattern; SLEIGH cannot
#                      format a float, and comparing 0x3F800000 against "1.0"
#                      would penalise a correct decode for a rendering
#                      convention rather than an operand difference.
#
# IGA_KEEP_FAILED=1 adds --output-on-fail, which makes iga64 write the listing
# even for an input it could not fully decode.  Without it, one rejected word
# suppresses the listing for the whole file, so a sweep of pseudo-random words
# -- where most words are rejected -- yields nothing at all.  It is off by
# default: the corpus measurement is left on the invocation that produced it.
# On the corpus the two invocations were checked against each other and render
# all 26,085 instructions identically; the flag adds words rather than changing
# any, so what it reports for a word iga64 accepted is what it reported before.
#
# Entries with no `iga` platform in the manifest are skipped: they have no
# ground truth here and are not put to the oracle at all.
#
# See docs/ENCODING.md for the container that provides iga64.
set -eu
SEC=${1:?usage: run_iga.sh <sections-dir> <output-dir> [docker-image]}
OUT=${2:?}
IMG=${3:-igaoracle:full}
mkdir -p "$OUT"
python3 - "$SEC/manifest.json" > "$OUT/jobs.txt" <<'PY'
import json, sys
for m in json.load(open(sys.argv[1])):
    if m.get('iga'):
        print(m['key'], m['iga'])
PY
docker run --rm -e KEEP="${IGA_KEEP_FAILED:-}" -v "$SEC":/s:ro -v "$OUT":/o "$IMG" bash -c '
  while read k p; do
    if [ -n "$KEEP" ]; then
      iga64 -d -p=$p -Xprint-pc -Xprint-bits -Xprint-hex-floats --output-on-fail \
        -o /o/$k.asm /s/$k.krn 2>/o/$k.err || true
    else
      iga64 -d -p=$p -Xprint-pc -Xprint-bits -Xprint-hex-floats /s/$k.krn \
        > /o/$k.asm 2>/o/$k.err || true
    fi
  done < /o/jobs.txt'
# iga64 exits nonzero on any input it could not fully decode, and a sweep of
# pseudo-random words is nearly all such inputs.  That is the measurement, not
# a harness failure, so it is not allowed to abort the loop; a real failure
# shows up as a missing .asm, which the count below and the report both catch.
echo "disassembled $(ls "$OUT"/*.asm 2>/dev/null | wc -l) sections"
