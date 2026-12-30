# Build the design that measures the noise source:
#   vivado -mode batch -source noise/build.tcl [-tclargs <board>]
# Output goes to $TPMV_WORK/<board>_noise/.
set root      [file dirname [file dirname [file normalize [info script]]]]
set board     [expr {[llength $argv] ? [lindex $argv 0] : "k7_480t"}]
set board_dir $root/boards/$board
source $board_dir/board.tcl
set work [expr {[info exists env(TPMV_WORK)] ? $env(TPMV_WORK) : "$root/build"}]
set out  [file normalize $work/${board}_noise]
file mkdir $out
set_param general.maxThreads 32

create_project -in_memory -part $part
read_verilog -sv [list $root/rtl/tpmv_ring.sv $root/rtl/tpmv_rings.sv $root/rtl/tpmv_clkgen.sv $root/noise/noise_lab.sv]
read_xdc [list {*}$constraints $board_dir/noise.xdc $root/noise/noise_lab.xdc]
synth_design -top noise_lab -part $part
opt_design
place_design
route_design
write_checkpoint -force $out/route.dcp
report_utilization    -file $out/utilization.rpt
report_timing_summary -file $out/timing.rpt
report_drc            -file $out/drc.rpt
set rings [llength [get_cells -hierarchical -filter {NAME =~ *gen_ring*u_gate}]]
if {$rings != 64} { error "$rings rings left, not 64" }
if {[get_property SLACK [get_timing_paths]] < 0} { error "timing not met" }
write_bitstream -force $out/noise.bit
puts "DONE $out/noise.bit"
