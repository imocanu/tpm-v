#!/bin/bash
# Run the real tpm2-tools against the card's command firmware on this computer.
#   scripts/test_tools.sh
# Needs what scripts/test_keys.sh needs, and tpm2-tools with its command TCTI (Debian:
# tpm2-tools and libtss2-tcti-cmd0t64). No card, and no TPM of this computer, is used.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(cd "${TPMV_WORK:-$root/build}" && pwd)
command -v tpm2_getcap > /dev/null || { echo "tpm2-tools is not installed" >&2; exit 1; }
"$root/scripts/test_keys.sh"
python3 -B "$root/sim/tools_test.py" "$work/fake_card"
