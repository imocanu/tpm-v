# Build the design that reads the configuration flash:
#   vivado -mode batch -source flash/build.tcl [-tclargs <board>]
# Output goes to $TPMV_WORK/<board>_flash/.
set root      [file dirname [file dirname [file normalize [info script]]]]
set board     [expr {[llength $argv] ? [lindex $argv 0] : "k7_480t"}]
set board_dir $root/boards/$board
source $board_dir/board.tcl
set work [expr {[info exists env(TPMV_WORK)] ? $env(TPMV_WORK) : "$root/build"}]
set out  [file normalize $work/${board}_flash]
file mkdir $out

create_project -in_memory -part $part
read_verilog -sv $root/flash/flash_reader.sv
read_xdc [list {*}$constraints $board_dir/flash.xdc $root/flash/flash_reader.xdc]
synth_design -top flash_reader -part $part
opt_design
place_design
route_design
write_checkpoint -force $out/route.dcp
report_io             -file $out/io.rpt
report_timing_summary -file $out/timing.rpt
report_drc            -file $out/drc.rpt

# The flash must be safe from this design: write enable high, no data drivers
set we [get_property REF_NAME [get_cells -of_objects [get_pins -leaf -filter {DIRECTION == OUT} \
    -of_objects [get_nets -of_objects [get_pins -of_objects [get_cells -of_objects \
    [get_nets -of_objects [get_ports flash_we_no]]] -filter {REF_PIN_NAME == I}]]]]]
if {$we ne "VCC"} { error "flash write enable is driven by '$we', not tied high" }
foreach p [get_ports flash_dq*] {
    if {[get_property DIRECTION $p] ne "IN"} { error "$p is not an input" }
}
if {[get_property SLACK [get_timing_paths]] < 0} { error "timing not met" }
write_bitstream -force $out/flash_reader.bit
puts "DONE $out/flash_reader.bit"
