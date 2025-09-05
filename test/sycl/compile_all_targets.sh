#!/bin/bash
# Compile all SYCL test kernels for multiple Intel GPU targets
# Run inside Intel oneAPI container or with oneAPI installed locally
set -e

TARGETS=(
    "dg2"       # Xe-HPG / Arc (Alchemist)
    "pvc"       # Xe-HPC / Ponte Vecchio
    "mtl-h"     # Xe-LPG / Meteor Lake
    "bmg-g21"   # Xe2 / Battlemage
)

OUT_DIR="${1:-../kernels}"
mkdir -p "$OUT_DIR"

for DEVICE in "${TARGETS[@]}"; do
    echo "=== Target: $DEVICE ==="
    mkdir -p "$OUT_DIR/$DEVICE"

    for f in *.cpp; do
        name="${f%.cpp}"
        echo "  Compiling $name for $DEVICE..."
        icpx -fsycl -fsycl-targets=spir64_gen -Xs "-device $DEVICE" "$f" \
            -o "$OUT_DIR/$DEVICE/${name}_${DEVICE}.bin" 2>&1 || echo "  WARN: $name failed for $DEVICE"
    done

    # OpenCL kernels with ocloc
    for f in *.cl; do
        if [ -f "$f" ]; then
            name="${f%.cl}"
            echo "  Compiling $name (OpenCL) for $DEVICE..."
            ocloc compile -file "$f" -device "$DEVICE" \
                -out_dir "$OUT_DIR/$DEVICE" 2>&1 || echo "  WARN: $name failed for $DEVICE"
        fi
    done

    echo ""
done

echo "Done. Kernels in $OUT_DIR/{$(IFS=,; echo "${TARGETS[*]}")}"
