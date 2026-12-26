# Build the bring-up bitstream for a board:
#   vivado -mode batch -source vivado/build.tcl [-tclargs <board>]
# Output goes to build/<board>/.

set root      [file dirname [file dirname [file normalize [info script]]]]
set board     [expr {[llength $argv] ? [lindex $argv 0] : "k7_480t"}]
set board_dir $root/boards/$board
if {![file exists $board_dir/board.tcl]} {
    error "unknown board: $board (no $board_dir/board.tcl)"
}
source $board_dir/board.tcl

set out $root/build/$board
file mkdir $out

read_verilog -sv $root/bringup/bringup_top.sv
read_xdc $constraints
synth_design -top bringup_top -part $part
opt_design
place_design
route_design

report_timing_summary -file $out/timing.rpt
report_utilization    -file $out/utilization.rpt
report_io             -file $out/io.rpt
report_drc            -file $out/drc.rpt

set wns [get_property SLACK [get_timing_paths -max_paths 1]]
if {$wns < 0} { error "timing not met: WNS $wns ns" }
write_bitstream -force $out/bringup.bit
puts "DONE $board_name: $out/bringup.bit, WNS $wns ns"
