#!/usr/bin/env bash
# Qadar Demo Reel — asciinema recording automation
#
# Records each demo as a separate .cast file in demos/recordings/.
# Requires: asciinema installed (apt install asciinema or pip install asciinema).
#
# Usage:
#   ./demos/record_all.sh                  # record all demos
#   ./demos/record_all.sh s5               # record just demo_s5
#
# Each demo runs in <1s; total recording time <10s.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
RECORD_DIR="$SCRIPT_DIR/recordings"
PYTHON="${PYTHON:-python3}"

mkdir -p "$RECORD_DIR"

# Demo list in reel order
DEMOS=(
    "demo_s2_baseline:01-s2-baseline"
    "demo_s5_exfil:02-s5-exfil-hero"
    "demo_c1_no_auth:03-c1-no-auth"
    "demo_s4_honest_miss:04-s4-honest-miss"
    "demo_ledger_tamper:05-ledger-tamper"
)

# Optional: filter to a single demo
if [[ $# -gt 0 ]]; then
    FILTER="$1"
    DEMOS=($(printf '%s\n' "${DEMOS[@]}" | grep "$FILTER"))
    if [[ ${#DEMOS[@]} -eq 0 ]]; then
        echo "No demo matching '$FILTER'. Available:"
        printf '  %s\n' "${DEMOS[@]}"
        exit 1
    fi
fi

cd "$PROJECT_DIR"

echo "=== Qadar Demo Reel — Recording ${#DEMOS[@]} demo(s) ==="
echo ""

RECORDED=0
FAILED=0

for entry in "${DEMOS[@]}"; do
    module="${entry%%:*}"
    outfile="${entry##*:}.cast"
    outpath="$RECORD_DIR/$outfile"

    echo "▶ Recording $module → $outpath"

    # asciinema rec: -c = command, --idle-time-limit cleans up pauses
    if asciinema rec \
        --idle-time-limit 2 \
        -c "$PYTHON -m demos.$module" \
        "$outpath"; then
        echo "  ✓ $module recorded"
        ((RECORDED++))
    else
        echo "  ✗ $module FAILED"
        ((FAILED++))
    fi
    echo ""
done

echo "=== Done: $RECORDED recorded, $FAILED failed ==="
echo "Output: $RECORD_DIR/"

if [[ $FAILED -gt 0 ]]; then
    exit 1
fi
