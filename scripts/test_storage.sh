#!/bin/bash
# Test the storage firmware on this computer, with power cuts at random moments.
#   scripts/test_storage.sh [<runs per process>]
# Needs a C compiler and OpenSSL's libcrypto.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(cd "${TPMV_WORK:-$root/build}" && pwd)
runs=${1:-250}
crypto=$(ldconfig -p 2>/dev/null | awk '/libcrypto\.so/ {print $NF; exit}')
gcc -O2 -g -Wall -Wextra -fsanitize=address,undefined -I"$root/sw/selftest" -o "$work/storage_test" \
  "$root/sim/storage_test.c" "$root/sw/selftest/storage.c" "${crypto:--lcrypto}"
seq 0 "$runs" $((runs * 15)) | xargs -P 16 -I{} "$work/storage_test" {} "$runs"
