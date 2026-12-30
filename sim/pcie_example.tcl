# Generates the PCIe block and Xilinx's simulated host for scripts/simulate_pcie.sh:
#   vivado -mode batch -source sim/pcie_example.tcl -tclargs <folder>
set out  [file normalize [lindex $argv 0]]
set root [file dirname [file dirname [file normalize [info script]]]]
create_project -force ip $out/ip -part xc7k480tffg1156-2
set ip_dir $out/ip
source $root/boards/k7_480t/pcie_ep.tcl
generate_target all [get_ips pcie_ep]
open_example_project -force -dir $out [get_ips pcie_ep]
