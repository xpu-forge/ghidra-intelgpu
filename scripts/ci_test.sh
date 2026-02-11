#!/bin/bash
# CI test runner for the Intel GPU Ghidra extension.
#
# Validates that the Sleigh files exist and are up to date with the generator,
# compiles every variant, runs the Python tests, and checks that the expected
# test kernels are present.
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
        PASS=$((PASS + 1))
    else
        echo "FAIL"
        FAIL=$((FAIL + 1))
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
    intelgpu_gen9_isa
    intelgpu_gen12_isa
    intelgpu_xe_hpg_isa
    intelgpu_xe_hpc_isa
    intelgpu_xe2_isa
)

for spec in "${EXPECTED_SLASPECS[@]}"; do
    check "$spec.slaspec exists" file_exists "$LANG_DIR/${spec}.slaspec"
done
for sinc in "${EXPECTED_SINCS[@]}"; do
    check "$sinc.sinc exists" file_exists "$LANG_DIR/${sinc}.sinc"
done
echo ""

# --- The generated files must match the generator ---
echo "[2/6] Checking the generated Sleigh files are up to date..."
echo -n "  gen_sleigh.py output matches ... "
GEN_TMP=$(mktemp -d)
trap 'rm -rf "$GEN_TMP"' EXIT
cp -a "$LANG_DIR"/*_isa.sinc "$GEN_TMP/" 2>/dev/null || true
GEN_OK=1
python3 "$SCRIPT_DIR/gen_sleigh.py" >/dev/null 2>&1 || GEN_OK=0
for f in "$GEN_TMP"/*_isa.sinc; do
    cmp -s "$f" "$LANG_DIR/$(basename "$f")" || GEN_OK=0
done
if [ "$GEN_OK" = 1 ]; then
    echo "OK"
    PASS=$((PASS + 1))
else
    echo "FAIL"
    FAIL=$((FAIL + 1))
    ERRORS="$ERRORS\n  - data/languages/*_isa.sinc differ from scripts/gen_sleigh.py output"
fi
echo ""

# --- Compile every variant ---
echo "[3/6] Compiling every Sleigh variant..."
SLEIGH=""
if [ -n "${GHIDRA_INSTALL_DIR:-}" ] && [ -x "$GHIDRA_INSTALL_DIR/support/sleigh" ]; then
    SLEIGH="$GHIDRA_INSTALL_DIR/support/sleigh"
elif command -v sleigh >/dev/null 2>&1; then
    SLEIGH="$(command -v sleigh)"
fi
if [ -z "$SLEIGH" ]; then
    echo "  skipped (no sleigh compiler; set GHIDRA_INSTALL_DIR)"
else
    for spec in "${EXPECTED_SLASPECS[@]}"; do
        echo -n "  $spec ... "
        # -l is not optional: without it the compiler accepts overlapping
        # constructor patterns and picks a winner arbitrarily.
        OUT=$("$SLEIGH" -l -e "$LANG_DIR/${spec}.slaspec" 2>&1) && RC=0 || RC=$?
        if [ "$RC" = 0 ] && ! echo "$OUT" | grep -qE 'ERROR|cannot be distinguished'; then
            echo "OK"
            PASS=$((PASS + 1))
        else
            echo "FAIL"
            FAIL=$((FAIL + 1))
            ERRORS="$ERRORS\n  - $spec failed to compile cleanly"
        fi
    done
fi
echo ""

# --- Run Python tests ---
echo "[4/6] Running Python tests..."
echo -n "  pytest ... "
cd "$PROJECT_DIR"
if python3 -m pytest tests/ -q 2>&1; then
    echo "OK"
    PASS=$((PASS + 1))
else
    echo "FAIL"
    FAIL=$((FAIL + 1))
    ERRORS="$ERRORS\n  - pytest failed"
fi
echo ""

# --- Opcode recognition.  NOT an accuracy measure: see docs/ACCURACY.md. ---
echo "[5/6] Counting recognised opcodes (not an accuracy measure)..."
echo -n "  decode_coverage.py ... "
COVERAGE_OUTPUT=$(python3 "$SCRIPT_DIR/decode_coverage.py" "$KERNEL_DIR" 2>&1) || true
if echo "$COVERAGE_OUTPUT" | grep -q "OVERALL"; then
    # Extract the overall rate
    RATE=$(echo "$COVERAGE_OUTPUT" | grep "OVERALL" | grep -oE '[0-9]+\.[0-9]+%' | head -1)
    echo "OK (${RATE:-unknown} of opcodes recognised)"
    PASS=$((PASS + 1))
else
    echo "FAIL (no data)"
    FAIL=$((FAIL + 1))
    ERRORS="$ERRORS\n  - decode_coverage.py produced no results"
fi
echo ""

# --- Check expected test kernels ---
echo "[6/6] Checking expected test kernel files..."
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
