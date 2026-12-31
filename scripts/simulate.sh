#!/bin/bash
# Run the self test on the simulated core with Vivado's simulator.
#
#   scripts/simulate.sh [--host] [--full] [--checks] [NAME=VALUE ...]
#
#   --host        play a PCIe host that sends commands to the firmware
#   --full        include the P-256 self test, which takes minutes
#   --checks      turn on OpenTitan's built-in assertions; OTBN then uses its
#                 flip-flop registers, because its assertions need them
#   NAME=VALUE    core parameters, such as AesMasked=0; with --host, Storage=1 tests
#                 the key storage, Storage=2 what happens when it is interrupted,
#                 Storage=3 a signing key, Storage=4 a damaged one, and
#                 Storage=5 one that is saved and loaded again (minutes)
#
# Needs scripts/prepare.sh first, and the Vivado programs on the PATH.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(cd "${TPMV_WORK:-$root/build}" && pwd)
bench=tb_core
if [ "${1:-}" = --host ]; then
  shift
  bench=tb_host
fi
image=selftest_sim
full=
if [ "${1:-}" = --full ]; then
  shift
  image=selftest_full
  full=-full
fi
defines=(-d SYNTHESIS) # leaves out OpenTitan's assertions
if [ "${1:-}" = --checks ]; then
  shift
  defines=()
  set -- OtbnFpgaRf=0 "$@"
fi
name=$(echo "$bench$full" "$@" | tr ' =' '-_')
out=$work/$name
vivado_data=$(dirname "$(dirname "$(readlink -f "$(command -v xvlog)")")")/data

# Vivado's own compiler does not look in Debian's multiarch folders
arch=$(gcc -print-multiarch 2>/dev/null || true)
export LIBRARY_PATH=/usr/lib/$arch${LIBRARY_PATH:+:$LIBRARY_PATH}
export CPATH=/usr/include/$arch${CPATH:+:$CPATH}

mkdir -p "$out"
cd "$out"
cp "$work/sw/$image.vmem" selftest.vmem
cp "$work/sw/$image.slot" slot.txt

# File list and include folders from the FuseSoC result
proj=$work/core/out/synth-vivado
python3 - "$proj"/tpmv_core_tpmv_core_0.1.tcl > sources.f <<'EOF'
import os, re, sys
tcl = sys.argv[1]
base = os.path.dirname(tcl)
for line in open(tcl):
    m = re.match(r"read_verilog -sv \{(.*)\}", line)
    if m:
        print(os.path.normpath(os.path.join(base, m[1])))
    m = re.match(r"set_property include_dirs \[list (.*?)\]", line)
    if m:
        for d in m[1].split():
            print("-i", os.path.normpath(os.path.join(base, d)))
EOF

generics=()
for g in "$@"; do generics+=(-generic_top "$g"); done

xvlog -sv -d FPGA_XILINX=1 -d PRIM_DEFAULT_IMPL=prim_pkg::ImplXilinx "${defines[@]}" \
  -f sources.f "$root/rtl/tpmv_pcie_tlp.sv" "$root/rtl/tpmv_host_cdc.sv" "$root/sim/flash_model.sv" "$root/sim/$bench.sv" "$vivado_data/verilog/src/glbl.v" > compile.log ||
  { grep -E "^ERROR" compile.log | head -20; exit 1; }
# -O0: with its optimiser on, xelab 2026.1 gets aes_mix_single_column wrong
# --relax: Ibex drives its unused cache alerts with the same constant once per way
xelab -O0 --relax --mt 8 -L unisims_ver --timescale 1ns/1ps --debug off "${generics[@]}" -s tb \
  work.$bench work.glbl > elaborate.log ||
  { grep -E "^ERROR" elaborate.log | head -20; exit 1; }
xsim tb -R > run.log || true
grep -E "^\[|^RESULT|^Fatal|^FATAL" run.log || true
# IbexAlertMajorInternalX: left undriven by Ibex without SecureIbex; not used then
failed=$(grep "ASSERT FAILED" run.log | grep -v IbexAlertMajorInternalX | sed 's/.*\[ASSERT FAILED\]//' | sort | uniq -c || true)
if [ -n "$failed" ]; then
  echo "assertions failed:"
  echo "$failed" | head -30
  exit 1
fi
grep -q "^RESULT PASS" run.log
# What the firmware stored, checked again with Python's own cryptography
if grep -q "^RECORD" run.log; then python3 "$root/sim/check_record.py" run.log; fi
