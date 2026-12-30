# Load the shared core over JTAG and read the self test result:
#   vivado -mode batch -source vivado/load_core.tcl [-tclargs <board> [<bitstream>]]
#   vivado -mode batch -source vivado/load_core.tcl -tclargs <board> status
# The second form loads nothing and only reads the status.
# Only the FPGA is loaded, never the flash; a power cycle undoes it.

set root      [file dirname [file dirname [file normalize [info script]]]]
set board     [expr {[llength $argv] ? [lindex $argv 0] : "k7_480t"}]
set board_dir $root/boards/$board
source $board_dir/board.tcl
set work [expr {[info exists env(TPMV_WORK)] ? $env(TPMV_WORK) : "$root/build"}]
set bit  [expr {[llength $argv] > 1 ? [lindex $argv 1] : "$work/$board/core.bit"}]
if {$bit ne "status" && ![file exists $bit]} { error "no bitstream: $bit" }

open_hw_manager -quiet
connect_hw_server -quiet
set cable [get_hw_targets -quiet]
if {[llength $cable] != 1} { error "need exactly one JTAG cable, found [llength $cable]" }
current_hw_target $cable
open_hw_target -quiet
set dev [get_hw_devices]
# The part without package and speed grade must be the board's
set want [regexp -inline {^xc7[a-z]\d+t} $part]
if {[llength $dev] != 1 || ![string match "${want}*" [get_property PART $dev]]} {
    error "the cable shows '$dev', not one $want: not loading"
}
current_hw_device $dev
if {$bit ne "status"} {
    set_property PROGRAM.FILE $bit $dev
    program_hw_devices $dev
}
refresh_hw_device -quiet $dev
puts "FPGA [get_property PART $dev], DONE pin [get_property REGISTER.CONFIG_STATUS.BIT14_DONE_PIN $dev]"
set sm [lindex [get_hw_sysmons -quiet -of_objects $dev] 0]
if {$sm ne ""} {
    refresh_hw_sysmon $sm
    puts "SENSORS [get_property TEMPERATURE $sm] C, core [get_property VCCINT $sm] V"
}
close_hw_target -quiet

# Status register: see rtl/tpmv_jtag_status.sv
open_hw_target -quiet -jtag_mode on
set ok 1
set counts {}
for {set i 0} {$i < 5} {incr i} {
    after 200
    run_state_hw_jtag IDLE
    scan_ir_hw_jtag 6 -tdi 02
    set raw [scan_dr_hw_jtag 96 -tdi 000000000000000000000000]
    scan [string range $raw 0 7] %x link
    set raw [string range $raw 8 23]
    scan [string range $raw 0 3] %x magic
    scan [string range $raw 4 7] %x hi
    scan [string range $raw 8 15] %x gpio
    lappend counts [expr {$hi >> 1}]
    puts "STATUS $raw pass=[expr {$gpio & 1}] fail=[expr {($gpio >> 1) & 1}]\
        test=[expr {($gpio >> 8) & 255}] detail=[expr {$gpio >> 16}] alert=[expr {$hi & 1}] count=[expr {$hi >> 1}]"
    if {$magic != 0x7470 || ($gpio & 3) != 1 || ($hi & 1)} { set ok 0 }
}
puts "PCIE link [expr {$link & 1 ? "up" : "down"}], Gen[expr {($link >> 16) & 15}] x[expr {($link >> 20) & 63}]"
if {[llength [lsort -unique $counts]] < 2} { set ok 0; puts "the core clock is not running" }
close_hw_target -quiet
disconnect_hw_server -quiet
if {!$ok} { error "RESULT FAIL" }
puts "RESULT PASS"
