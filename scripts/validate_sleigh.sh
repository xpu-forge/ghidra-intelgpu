#!/bin/bash
# Validate Sleigh compilation for all Intel GPU language specs.
# Usage: ./scripts/validate_sleigh.sh

set -e

if [ -z "$GHIDRA_INSTALL_DIR" ]; then
    echo "ERROR: GHIDRA_INSTALL_DIR not set"
    exit 1
fi

SLEIGH="$GHIDRA_INSTALL_DIR/support/sleigh"
LANG_DIR="data/languages"
SPECS=(
    intelgpu_gen9
    intelgpu_gen12
    intelgpu_xe_hpg
    intelgpu_xe_hpc
    intelgpu_xe2
)

echo "Validating Sleigh specs..."
PASS=0
FAIL=0

for spec in "${SPECS[@]}"; do
    echo -n "  $spec.slaspec ... "
    if $SLEIGH "$LANG_DIR/${spec}.slaspec" "$LANG_DIR/${spec}.sla" 2>/dev/null; then
        echo "OK"
        ((PASS++))
    else
        echo "FAIL"
        ((FAIL++))
    fi
done

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ] && exit 0 || exit 1
