#!/bin/bash
# Decode the corpus with a Ghidra that has this module installed, one headless
# run per language variant.
#
# GHIDRA_INTEL must name the Ghidra install to measure, spelled out rather than
# defaulted: a ${GHIDRA_HOME:-...} style default silently measures a *different*
# install and makes every change look like it had no effect.
set -eu
: "${GHIDRA_INTEL:?set GHIDRA_INTEL to the Ghidra install with this module}"
SEC=${1:?usage: dump_ghidra.sh <sections-dir> <pc-dir> <output-dir>}
PCDIR=${2:?}
OUTDIR=${3:?}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUTDIR"
python3 - "$SEC/manifest.json" "$SEC" "$WORK/byvar" <<'PY'
import json, os, shutil, sys
for m in json.load(open(sys.argv[1])):
    src = os.path.join(sys.argv[2], m['key'] + '.krn')
    if not os.path.exists(src):
        continue
    d = os.path.join(sys.argv[3], m['ghidra'])
    os.makedirs(d, exist_ok=True)
    shutil.copy(src, d)
PY
for d in "$WORK"/byvar/*; do
  var=$(basename "$d")
  mkdir -p "$WORK/proj.$var"
  PCDIR="$PCDIR" OUTDIR="$OUTDIR" "$GHIDRA_INTEL/support/analyzeHeadless" \
     "$WORK/proj.$var" p -import "$d" -processor "IntelGPU:LE:64:$var" \
     -cspec zebin -loader BinaryLoader -loader-baseAddr 0 -noanalysis \
     -scriptPath "$HERE" -postScript DumpAtPcs.java -deleteProject \
     > "$OUTDIR/_$var.log" 2>&1 || echo "$var: headless failed, see $OUTDIR/_$var.log"
done
echo "decoded $(ls "$OUTDIR"/*.txt 2>/dev/null | wc -l) sections"
