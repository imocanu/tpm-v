#!/bin/bash
# Simulate the PCIe link itself: the FPGA's PCIe block and transceiver against
# Xilinx's simulated host. Checks link training, device discovery and the mailbox.
#
#   scripts/simulate_pcie.sh
#
# Needs the Vivado programs on the PATH. The first run generates Xilinx's files.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "${TPMV_WORK:-$root/build}"
out=$(cd "${TPMV_WORK:-$root/build}" && pwd)/tb_pcie_link
vivado_data=$(dirname "$(dirname "$(readlink -f "$(command -v xvlog)")")")/data
arch=$(gcc -print-multiarch 2>/dev/null || true)
export LIBRARY_PATH=/usr/lib/$arch${LIBRARY_PATH:+:$LIBRARY_PATH}
export CPATH=/usr/include/$arch${CPATH:+:$CPATH}

mkdir -p "$out"
cd "$out"
host=$out/pcie_ep_ex/imports
if [ ! -f "$host/board.v" ] || [ "$root/boards/k7_480t/pcie_ep.tcl" -nt "$host/board.v" ]; then
  rm -rf ip pcie_ep_ex
  vivado -mode batch -nojournal -log generate.log -source "$root/sim/pcie_example.tcl" -tclargs "$out" > /dev/null
  touch "$host/board.v"
fi
ep=$(dirname "$(find "$out/pcie_ep_ex" -path '*sim/pcie_ep.v' | head -1)")/..
mkdir -p test
cp "$root/sim/pcie_link_test.vh" test/tests.vh # in place of Xilinx's own tests

xvlog -i test -i "$host" "$ep"/source/*.v "$ep/sim/pcie_ep.v" \
  "$host"/{board,sys_clk_gen,sys_clk_gen_ds,pcie_2_1_rport_7x,xilinx_pcie_2_1_rport_7x,pcie_axi_trn_bridge}.v \
  "$host"/{pcie_ep_pipe_clock,pci_exp_usrapp_cfg,pci_exp_usrapp_com,pci_exp_usrapp_pl,pci_exp_usrapp_rx,pci_exp_usrapp_tx}.v \
  "$vivado_data/verilog/src/glbl.v" > compile.log &&
xvlog -sv "$vivado_data/ip/xpm/xpm_cdc/hdl/xpm_cdc.sv" "$root"/rtl/{tpmv_pcie,tpmv_pcie_tlp,tpmv_host_cdc,tpmv_mailbox}.sv \
  "$root/sim/tb_pcie_link.sv" >> compile.log ||
  { grep -E "^ERROR" compile.log | head -20; exit 1; }
xelab --relax --mt 8 -L unisims_ver -L unimacro_ver -L secureip --timescale 1ns/1ps --debug off -s link \
  work.board work.glbl > elaborate.log ||
  { grep -E "^ERROR" elaborate.log | head -20; exit 1; }
xsim link -R --testplusarg TESTNAME=tpmv > run.log || true
grep -E "host:|card:|WRONG|RESULT|Link Is Up|ERROR|TIMEOUT" run.log | head -40 || true
grep -q "^RESULT PASS" run.log
