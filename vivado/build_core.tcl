# Build the shared core for a board, with the self test in its boot ROM:
#   vivado -mode batch -source vivado/build_core.tcl [-tclargs <board>]
# Run scripts/prepare.sh first. TPMV_WORK is the same folder as there.
# Output goes to $TPMV_WORK/<board>/.

set root      [file dirname [file dirname [file normalize [info script]]]]
set board     [expr {[llength $argv] ? [lindex $argv 0] : "k7_480t"}]
set board_dir $root/boards/$board
if {![file exists $board_dir/core_top.sv]} {
    error "no core design for board: $board"
}
source $board_dir/board.tcl

set work [expr {[info exists env(TPMV_WORK)] ? $env(TPMV_WORK) : "$root/build"}]
set work [file normalize $work]
set out  $work/$board
file mkdir $out
set_param general.maxThreads 32
set_param synth.maxThreads 8

# Sources in the order FuseSoC resolved them
create_project -in_memory -part $part
set proj $work/core/out/synth-vivado
set f [open $proj/tpmv_core_tpmv_core_0.1.tcl]
foreach line [split [read $f] "\n"] {
    if {[regexp {^read_verilog -sv \{(.*)\}} $line -> src]} {
        read_verilog -sv [file normalize [file join $proj $src]]
    } elseif {[regexp {^set_property include_dirs \[list (.*?)\]} $line -> dirs]} {
        set include_dirs [lmap d $dirs {file normalize [file join $proj $d]}]
    }
}
close $f
read_verilog -sv [list $root/rtl/tpmv_clkgen.sv $root/rtl/tpmv_jtag_status.sv $board_dir/core_top.sv]
# The PCIe link, on boards that have it
if {[file exists $board_dir/pcie_ep.tcl]} {
    set ip_dir $out/ip
    file delete -force $ip_dir
    file mkdir $ip_dir
    set_property target_language Verilog [current_project]
    source $board_dir/pcie_ep.tcl
    set_property generate_synth_checkpoint false [get_files pcie_ep.xci]
    generate_target all [get_ips pcie_ep]
    foreach f {tpmv_pcie_tlp tpmv_host_cdc tpmv_pcie} { read_verilog -sv $root/rtl/$f.sv }
    lappend constraints $board_dir/pcie.xdc
}
# The flash that keeps the keys
if {[file exists $board_dir/flash.xdc]} { lappend constraints $board_dir/flash.xdc $board_dir/flash_keys.xdc }
# The place of the noise source, on boards where it has been measured
if {[file exists $board_dir/noise.xdc]} { lappend constraints $board_dir/noise.xdc }
read_xdc $constraints
read_xdc $root/rtl/tpmv_jtag_status.xdc

synth_design -top core_top -part $part -include_dirs $include_dirs \
    -verilog_define FPGA_XILINX=1 -verilog_define PRIM_DEFAULT_IMPL=prim_pkg::ImplXilinx \
    -generic RomInitFile=$work/sw/selftest.vmem
write_checkpoint -force $out/synth.dcp
report_utilization -hierarchical -hierarchical_depth 4 -file $out/synth_hier.rpt

if {[info exists pcie_tx_pin] && [get_property PACKAGE_PIN [get_ports pcie_tx_p_o]] ne $pcie_tx_pin} {
    error "PCIe lane 0 is not on pin $pcie_tx_pin"
}

# Without its loops the noise source would be silent or predictable
set rings [llength [get_cells -hierarchical -filter {NAME =~ *gen_ring*u_gate}]]
if {$rings != 64} { error "$rings noise rings left, not 64" }

opt_design
place_design
phys_opt_design
route_design
write_checkpoint -force $out/route.dcp

report_utilization     -file $out/utilization.rpt
report_utilization -hierarchical -hierarchical_depth 4 -file $out/hierarchy.rpt
report_timing_summary  -file $out/timing.rpt
report_route_status    -file $out/route_status.rpt
report_drc             -file $out/drc.rpt
report_cdc -details    -file $out/cdc.rpt
report_design_analysis -congestion -file $out/congestion.rpt

set wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
set whs [get_property SLACK [get_timing_paths -max_paths 1 -hold]]
if {$wns < 0 || $whs < 0} { error "timing not met: setup $wns ns, hold $whs ns" }
write_bitstream -force $out/core.bit
puts "DONE $board_name: $out/core.bit, setup slack $wns ns, hold slack $whs ns"
