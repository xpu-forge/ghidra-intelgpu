#!/bin/bash
# CI test runner for the Intel GPU Ghidra extension.
#
# Validates Sleigh files exist, runs Python tests, checks decode coverage,
# and verifies expected test kernel files are present.
#
# Usage:
#     ./scripts/ci_test.sh
#
# Exit codes:
#     0 - All checks passed
#     1 - One or more checks failed

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LANG_DIR="$PROJECT_DIR/data/languages"
KERNEL_DIR="$PROJECT_DIR/test/kernels"

PASS=0
FAIL=0
ERRORS=""

check() {
    local desc="$1"
    shift
    echo -n "  $desc ... "
    if "$@" >/dev/null 2>&1; then
        echo "OK"
        ((PASS++))
    else
        echo "FAIL"
        ((FAIL++))
        ERRORS="$ERRORS\n  - $desc"
    fi
}

file_exists() {
    [ -f "$1" ]
}

echo "========================================"
echo "Intel GPU Ghidra Extension - CI Tests"
echo "========================================"
echo ""

# --- Check Sleigh files ---
echo "[1/4] Checking Sleigh language files..."
EXPECTED_SLASPECS=(
    intelgpu_gen9
    intelgpu_gen12
    intelgpu_xe_hpg
    intelgpu_xe_hpc
    intelgpu_xe2
)
EXPECTED_SINCS=(
    intelgpu_base
    intelgpu_alu
    intelgpu_float
    intelgpu_flow
    intelgpu_int
    intelgpu_memory
    intelgpu_misc
)

for spec in "${EXPECTED_SLASPECS[@]}"; do
    check "$spec.slaspec exists" file_exists "$LANG_DIR/${spec}.slaspec"
done
for sinc in "${EXPECTED_SINCS[@]}"; do
    check "$sinc.sinc exists" file_exists "$LANG_DIR/${sinc}.sinc"
done
echo ""

# --- Run Python tests ---
echo "[2/4] Running Python tests..."
echo -n "  pytest ... "
cd "$PROJECT_DIR"
if python3 -m pytest tests/ -q 2>&1; then
    echo "OK"
    ((PASS++))
else
    echo "FAIL"
    ((FAIL++))
    ERRORS="$ERRORS\n  - pytest failed"
fi
echo ""

# --- Decode coverage ---
echo "[3/4] Running decode coverage check..."
echo -n "  decode_coverage.py ... "
COVERAGE_OUTPUT=$(python3 "$SCRIPT_DIR/decode_coverage.py" "$KERNEL_DIR" 2>&1) || true
if echo "$COVERAGE_OUTPUT" | grep -q "OVERALL"; then
    # Extract the overall rate
    RATE=$(echo "$COVERAGE_OUTPUT" | grep "OVERALL" | grep -oE '[0-9]+\.[0-9]+%' | head -1)
    echo "OK (${RATE:-unknown})"
    ((PASS++))
else
    echo "FAIL (no coverage data)"
    ((FAIL++))
    ERRORS="$ERRORS\n  - decode_coverage.py produced no results"
fi
echo ""

# --- Check expected test kernels ---
echo "[4/4] Checking expected test kernel files..."
EXPECTED_KERNELS=(
    alu_basic_dg2.bin
    float_alu_dg2.bin
    int_alu_dg2.bin
    control_flow_dg2.bin
    memory_send_dg2.bin
    dpas_matrix_dg2.bin
    compact_mix_dg2.bin
    basic_gen9.bin
    basic_pvc.bin
    basic_bmg.bin
)
for kernel in "${EXPECTED_KERNELS[@]}"; do
    check "$kernel exists" file_exists "$KERNEL_DIR/$kernel"
done
echo ""

# --- Summary ---
TOTAL=$((PASS + FAIL))
echo "========================================"
echo "Results: $PASS/$TOTAL passed, $FAIL failed"
echo "========================================"
if [ "$FAIL" -gt 0 ]; then
    echo -e "\nFailures:$ERRORS"
    exit 1
else
    echo "All checks passed."
    exit 0
fi
