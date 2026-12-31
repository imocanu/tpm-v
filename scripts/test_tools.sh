#!/bin/bash
# Run the real tpm2-tools through the bridge, against the card's command firmware on this
# computer, or against a card.
#   scripts/test_tools.sh
#   scripts/test_tools.sh --card    with a running bridge and an unlocked storage
# Needs what scripts/test_keys.sh needs, and tpm2-tools with its command TCTI (Debian:
# tpm2-tools and libtss2-tcti-cmd0t64). Without --card, only this
# computer is used. Its own TPM never is.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
[ "${1:-}" = --card ] || work=$(cd "${TPMV_WORK:-$root/build}" && pwd)
command -v tpm2_getcap > /dev/null || { echo "tpm2-tools is not installed" >&2; exit 1; }
if [ "${1:-}" = --card ]; then exec python3 -B "$root/sim/tools_test.py" --card; fi
"$root/scripts/test_keys.sh"
python3 -B "$root/sim/tools_test.py" "$work/fake_card"
