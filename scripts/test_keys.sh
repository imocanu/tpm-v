#!/bin/bash
# Test the key commands and the host program on this computer: the real firmware
# answers, only flash, OTBN and hash hardware are replaced.
#   scripts/test_keys.sh
# Needs a C compiler, Python 3, and OpenSSL's libcrypto and command line program.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(cd "${TPMV_WORK:-$root/build}" && pwd)
crypto=$(ldconfig -p 2>/dev/null | awk '/libcrypto\.so/ {print $NF; exit}')
gcc -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
  -DFAKE_CARD -I"$root/sw/selftest" -o "$work/fake_card" \
  "$root/sim/fake_card.c" "$root"/sw/selftest/{host,keys,session,sequence,capability,storage}.c "${crypto:--lcrypto}"
python3 -B "$root/sim/keys_test.py" "$work/fake_card"
