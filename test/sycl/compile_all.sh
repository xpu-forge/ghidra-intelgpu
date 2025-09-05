#!/bin/bash
# Compile all SYCL test kernels for Intel DG2 (Xe-HPG / Arc)
# Run inside Intel oneAPI container or with oneAPI installed locally
set -e
DEVICE="dg2"
OUT_DIR="${1:-../kernels}"
mkdir -p "$OUT_DIR"
for f in *.cpp; do
    name="${f%.cpp}"
    echo "Compiling $name for $DEVICE..."
    icpx -fsycl -fsycl-targets=spir64_gen -Xs "-device $DEVICE" "$f" -o "$OUT_DIR/${name}_${DEVICE}.bin" 2>&1 || echo "WARN: $name failed"
done
# OpenCL kernels with ocloc
for f in *.cl; do
    if [ -f "$f" ]; then
        name="${f%.cl}"
        echo "Compiling $name (OpenCL) for $DEVICE..."
        ocloc compile -file "$f" -device "$DEVICE" -out_dir "$OUT_DIR" 2>&1 || echo "WARN: $name failed"
    fi
done
echo "Done. Kernels in $OUT_DIR"
