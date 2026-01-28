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
# See docs/ENCODING.md for the container that provides iga64.
set -eu
SEC=${1:?usage: run_iga.sh <sections-dir> <output-dir> [docker-image]}
OUT=${2:?}
IMG=${3:-igaoracle:full}
mkdir -p "$OUT"
python3 - "$SEC/manifest.json" > "$OUT/jobs.txt" <<'PY'
import json, sys
for m in json.load(open(sys.argv[1])):
    print(m['key'], m['iga'])
PY
docker run --rm -v "$SEC":/s:ro -v "$OUT":/o igaoracle:full bash -c '
  while read k p; do
    iga64 -d -p=$p -Xprint-pc -Xprint-bits -Xprint-hex-floats /s/$k.krn \
      > /o/$k.asm 2>/o/$k.err
  done < /o/jobs.txt'
echo "disassembled $(ls "$OUT"/*.asm 2>/dev/null | wc -l) sections"
